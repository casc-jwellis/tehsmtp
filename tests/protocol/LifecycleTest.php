<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Tls;

/*
 * The connection lifecycle through the public API (§2.5, §3.11): connect() returns info() after
 * AUTH; ping() is NOOP on a Ready session and false once it was discarded; close() is idempotent
 * and never throws; info() contents; the destructor QUITs only when the pid matches and the
 * Mailer is not inert; __debugInfo() masks secrets.
 */

test('lifecycle: connect() opens, authenticates and returns info(); a second connect() keeps the connection', function (): void {
    $io = new ScriptedStream([...MailerHarness::setup(['PIPELINING', 'SIZE 1000000', 'AUTH PLAIN']), 'C: ' . MailerHarness::plain(),
        'S: 235 2.7.0 ok', ...MailerHarness::quit()], new FixedClock(step: 0.001), '192.0.2.1:50123', '127.0.0.1:2525');
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD,
        'plaintextAuth' => PlaintextAuth::LoopbackOnly, 'port' => 2525]);
    Assert::same(['connected' => false, 'host' => 'mx.test', 'port' => 2525, 'mode' => 'none', 'server' => '', 'capabilities' => [],
        'tls' => [], 'authMechanism' => null, 'localAddress' => null], $mailer->info());
    $info = $mailer->connect();
    Assert::same(['connected' => true, 'host' => 'mx.test', 'port' => 2525, 'mode' => 'none', 'server' => 'mx.test greets client.test',
        'capabilities' => ['PIPELINING' => [], 'SIZE' => ['1000000'], 'AUTH' => ['PLAIN']], 'tls' => [], 'authMechanism' => 'PLAIN',
        'localAddress' => '192.0.2.1:50123'], $info);
    Assert::same($info, $mailer->connect());
    Assert::count(1, $connector->calls());
    $mailer->close();
    Assert::false($mailer->info()['connected']);
    $connector->assertDone();
});

test('lifecycle: ping() is NOOP on a Ready session; false without one, and false (then discarded) when NOOP fails', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), 'C: NOOP', 'S: 250 2.0.0 ok', 'C: NOOP', 'S: 421 4.3.2 bye'],
        [...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    Assert::false($mailer->ping(), 'no connection yet: ping() never connects');
    Assert::same([], $connector->calls());
    $mailer->connect();
    Assert::true($mailer->ping());
    Assert::false($mailer->ping());
    Assert::false($mailer->ping(), 'the session was discarded: no I/O');
    Assert::false($mailer->info()['connected']);
    Assert::true($mailer->send(MailerHarness::message())->ok(), 'the next send opens a new connection');
    $mailer->close();
    $connector->assertDone();
});

test('lifecycle: close() is idempotent and never throws: no session, twice, a failed QUIT write, a throwing logger', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->close();
    $mailer->connect();
    $mailer->close();
    $mailer->close();
    $connector->assertDone();

    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), '!write-fail after=0']);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->connect();
    $mailer->close();
    Assert::true($connector->streams()[0]->closed());

    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::quit()]);
    $armed = new \ArrayObject(['on' => false]);
    $mailer = new Mailer('mx.test', port: 25, tls: Tls::None, helo: 'client.test', clock: $clock, connector: $connector,
        logger: static function (string $line) use ($armed): void {
            if ($armed['on']) {
                throw new \RuntimeException('logger broke');
            }
        });
    $mailer->connect();
    $armed['on'] = true;
    $mailer->close();
    Assert::true($connector->streams()[0]->closed());
});

test('lifecycle: the destructor QUITs a Ready connection of this process; never an inert or forked one (§3.11)', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->connect();
    unset($mailer);
    $connector->assertDone();
    Assert::true($connector->streams()[0]->closed());

    [$connector, $clock] = MailerHarness::scripted(MailerHarness::setup());
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->connect();
    MailerHarness::session($mailer)->forgePid(1);
    unset($mailer);
    $connector->assertDone();
    Assert::false($connector->streams()[0]->closed(), 'a forked child never touches the parent\'s socket');

    $inert = \unserialize(\serialize(new Mailer('mx.test', tls: Tls::None)));
    unset($inert);
    Assert::true(true);
});

test('lifecycle: a Broken session is replaced by a new connection at the next send; info() says not connected', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        'C: DATA', 'S: 421 4.3.2 going down'],
        [...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    Assert::throws(\Tehsmtp\SmtpException::class, fn () => $mailer->send(MailerHarness::message()));
    Assert::false($mailer->info()['connected']);
    Assert::true($mailer->send(MailerHarness::message())->ok());
    $mailer->close();
    $connector->assertDone();
});

test('lifecycle: __debugInfo() masks every secret; var_dump, print_r and var_export never show them (§8.4)', function (): void {
    $provider = static fn (bool $force): string => 'T0ken-Value';
    foreach ([['password' => 'S3cr3t-Pw'], ['oauthToken' => 'T0ken-Value'], ['oauthToken' => $provider]] as $credential) {
        $mailer = new Mailer(...['host' => 'mx.test', 'tls' => Tls::None, 'plaintextAuth' => PlaintextAuth::DangerouslyAllowAny,
            'username' => FakeSmtpServer::USER, ...$credential]);
        \ob_start();
        \var_dump($mailer);
        \print_r($mailer);
        \debug_zval_dump($mailer->__debugInfo());
        $dump = (string) \ob_get_clean();
        Assert::notContains('S3cr3t', $dump);
        Assert::notContains('T0ken', $dump);
        Assert::contains('[', $dump);
        Assert::contains(\array_key_exists('password', $credential) ? "'password' => '[redacted]'" : "'oauthToken' => '[",
            \var_export($mailer->__debugInfo(), true));
    }
});

test('lifecycle: a failed connect() closes the connection and reports only its own warnings', function (): void {
    // AUTH 535 leaves the session Ready, but connect() discards it: connectionUsable is false. A
    // send() before left a dsn-dropped warning; the failed connect() carries only the Mailer's own
    // configuration warnings, never the earlier send's.
    $io = new ScriptedStream([...MailerHarness::setup(['PIPELINING', 'AUTH PLAIN']), 'C: ' . MailerHarness::plain(), 'S: 235 ok',
        ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), 'C: NOOP', 'S: 421 4.3.2 bye'],
        new FixedClock(step: 0.001), '192.0.2.1:50123', '127.0.0.1:2525');
    $again = new ScriptedStream([...MailerHarness::setup(['PIPELINING', 'AUTH PLAIN']), 'C: ' . MailerHarness::plain(),
        'S: 535 5.7.8 bad credentials', ...MailerHarness::quit()], $io->clock(), '192.0.2.1:50124', '127.0.0.1:2525');
    $connector = new ScriptedConnector([$io, $again], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD,
        'plaintextAuth' => PlaintextAuth::LoopbackOnly, 'port' => 2525]);
    $result = $mailer->send(MailerHarness::message(), notify: ['FAILURE']);
    Assert::true(\str_starts_with($result->warnings[0] ?? '', 'dsn-dropped: '));
    Assert::false($mailer->ping(), 'the 421 to NOOP discarded the connection');
    $e = Assert::throws(\Tehsmtp\SmtpException::class, fn () => $mailer->connect(), \Tehsmtp\Reason::Auth);
    Assert::false($e->connectionUsable, 'connect() QUIT the session it could not authenticate');
    Assert::false(isset($e->details['warnings']), 'no warning of the earlier send');
    Assert::false($mailer->info()['connected']);
    $connector->assertDone();
});
