<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Secret;
use Tehsmtp\Tls;
use Tehsmtp\UsageException;

/*
 * Misuse (§8.1, §3.8, §3.11, §8.4): each is a UsageException and never touches the socket: a
 * connection used by another process (Session::forgePid(), since Windows cannot fork),
 * re-entrancy (send() from the logger), a clone of a Mailer, an unserialized Mailer, Message,
 * Dkim or Secret.
 */

/** A Mailer connected over a script that ends right after EHLO: any further write is a violation. */
$connected = static function (array $options = []): array {
    [$connector, $clock] = MailerHarness::scripted(MailerHarness::setup());
    [$mailer] = MailerHarness::mailer($connector, $clock, $options);
    $mailer->connect();
    return [$mailer, $connector];
};

test('misuse: a connection opened by another process: send(), connect() and ping() throw; nothing is written (§3.11)', function () use ($connected): void {
    [$mailer, $connector] = $connected();
    MailerHarness::session($mailer)->forgePid(1);
    $writes = \count($connector->streams()[0]->writes());
    foreach (['send' => fn () => $mailer->send(MailerHarness::message()), 'connect' => fn () => $mailer->connect(),
        'ping' => fn () => $mailer->ping()] as $method => $call) {
        Assert::throws(UsageException::class, $call, null, 'belongs to process 1');
    }
    $mailer->close();   // never throws, and leaves the parent's socket alone
    unset($mailer);     // nor does the destructor QUIT it
    Assert::same($writes, \count($connector->streams()[0]->writes()), 'the socket was never touched');
    Assert::false($connector->streams()[0]->closed());
    $connector->assertDone();
});

test('misuse: send() from the logger is re-entrancy: UsageException, and the outer send stops (§3.8, X15)', function (): void {
    [$connector, $clock] = MailerHarness::scripted(['S: 220 mx.test ESMTP ready']);
    $holder = new \ArrayObject();
    $logger = static function (string $line) use ($holder): void {
        $holder['mailer']->send(MailerHarness::message());
    };
    $mailer = new Mailer('mx.test', port: 25, tls: Tls::None, helo: 'client.test', logger: $logger, clock: $clock, connector: $connector);
    $holder['mailer'] = $mailer;
    Assert::throws(UsageException::class, fn () => $mailer->send(MailerHarness::message()), null, 're-entrant');
    Assert::true($connector->streams()[0]->closed(), 'the half-used connection was closed');
    $holder['mailer'] = null;
});

test('misuse: re-entrant calls a logger catches are refused one by one; the outer send completes; close() there is a no-op', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        ...MailerHarness::data(), ...MailerHarness::quit()]);
    $holder = new \ArrayObject(['refused' => []]);
    $logger = static function (string $line) use ($holder): void {
        if (!\str_starts_with($line, 'C: MAIL ')) {
            return;
        }
        foreach (['send' => static fn (Mailer $m) => $m->send(MailerHarness::message()), 'connect' => static fn (Mailer $m) => $m->connect(),
            'ping' => static fn (Mailer $m) => $m->ping()] as $name => $call) {
            try {
                $call($holder['mailer']);
            } catch (UsageException) {
                $holder['refused'] = [...$holder['refused'], $name];
            }
        }
        $holder['mailer']->close();   // busy: nothing happens, nothing is thrown
    };
    $mailer = new Mailer('mx.test', port: 25, tls: Tls::None, helo: 'client.test', logger: $logger, clock: $clock, connector: $connector);
    $holder['mailer'] = $mailer;
    Assert::true($mailer->send(MailerHarness::message())->ok());
    Assert::same(['send', 'connect', 'ping'], $holder['refused']);
    $mailer->close();
    $holder['mailer'] = null;
    $connector->assertDone();
});

test('misuse: clone $mailer is a UsageException; the clone never QUITs the original\'s connection', function () use ($connected): void {
    [$mailer, $connector] = $connected();
    Assert::throws(UsageException::class, fn () => clone $mailer, null, 'cannot be cloned');
    Assert::false($connector->streams()[0]->closed());
    Assert::true($mailer->info()['connected']);
});

test('misuse: an unserialized Mailer is an inert placeholder: every method throws; close() and the destructor do nothing (§8.4)', function () use ($connected): void {
    [$mailer] = $connected();
    Assert::same('O:14:"Tehsmtp\Mailer":1:{s:6:"mailer";s:10:"[redacted]";}', \serialize($mailer));
    $copy = \unserialize(\serialize($mailer));
    foreach (['send' => fn () => $copy->send(MailerHarness::message()), 'connect' => fn () => $copy->connect(),
        'ping' => fn () => $copy->ping(), 'info' => fn () => $copy->info()] as $call) {
        Assert::throws(UsageException::class, $call, null, 'unserialized');
    }
    $copy->close();
    Assert::contains("'inert' => true", \var_export($copy->__debugInfo(), true));
    unset($copy);
});

test('misuse: an unserialized Message, Dkim or Secret is refused with UsageException (§8.4)', function (): void {
    [$connector, $clock] = MailerHarness::scripted([]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $message = \unserialize(\serialize(MailerHarness::message()));
    Assert::throws(UsageException::class, fn () => $mailer->send($message), null, 'unserialized');
    Assert::same([], $connector->calls());
    $poisoned = \unserialize(\serialize(Secret::of('S3cr3t-Pw')));
    Assert::throws(UsageException::class, fn () => new Mailer('mx.test', tls: Tls::None, username: 'u', password: $poisoned,
        plaintextAuth: PlaintextAuth::LoopbackOnly));
    Assert::throws(UsageException::class, fn () => new Mailer('mx.test', tls: Tls::None, username: 'u', oauthToken: $poisoned,
        plaintextAuth: PlaintextAuth::LoopbackOnly));
    if (\extension_loaded('openssl')) {
        $dkim = \unserialize(\serialize(\Tehsmtp\Dkim::rsa('example.com', 's', 'file://' . Runner::rootDir() . '/tests/fixtures/dkim/rsa2048.pem')));
        Assert::throws(UsageException::class, fn () => new Mailer('mx.test', tls: Tls::None, dkim: [$dkim]));
    }
    Assert::instanceOf(Message::class, $message);
});
