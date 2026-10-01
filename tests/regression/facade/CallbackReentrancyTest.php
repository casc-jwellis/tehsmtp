<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Tls;
use Tehsmtp\UsageException;

/*
 * Regression: misuse inside a caller-supplied callback stays a UsageException (§8.1, §3.8, X15).
 * send(), connect() and ping() called again from the XOAUTH2 token provider (§5.2) or from
 * verifyPeer (§4.3) were once turned into a failure of the connection: Auth, Transient, retrySafe
 * for the provider (a retry loop would repeat a programming error forever) and TlsVerify,
 * Permanent for the hook (a certificate problem). The logger already surfaced them as
 * UsageException (MisuseTest). In every case the connection is still closed (QUIT first where the
 * protocol allows it), the Mailer is not left busy, and the guard itself never lets a nested call
 * run.
 */

$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

/** The three entry points, each called on the Mailer the callback finds in the holder. */
$entryPoints = [
    'send()' => static fn (Mailer $m) => $m->send(MailerHarness::message()),
    'connect()' => static fn (Mailer $m) => $m->connect(),
    'ping()' => static fn (Mailer $m) => $m->ping(),
];

/** Implicit TLS with XOAUTH2 offered: the connection a provider runs in. */
$oauthSetup = static fn (): array => ['!tls ok', ...MailerHarness::setup(['PIPELINING', 'AUTH XOAUTH2'])];

/** The rest of a good XOAUTH2 session: AUTH with 'tok', one transaction, QUIT. */
$oauthSend = static fn (): array => ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2('tok'), 'S: 235 2.7.0 ok',
    ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()];

/**
 * A Mailer over implicit TLS whose token provider runs $call on the Mailer in $holder['mailer']
 * while $holder['reenter'] is true, and always answers 'tok'.
 *
 * @return array{Mailer, \ArrayObject}
 */
$oauthMailer = static function (ScriptedConnector $connector, FixedClock $clock, \Closure $call): array {
    $holder = new \ArrayObject(['mailer' => null, 'reenter' => true]);
    $provider = static function (bool $force) use ($holder, $call): string {
        if ($holder['reenter']) {
            $call($holder['mailer']);
        }
        return 'tok';
    };
    $mailer = new Mailer('mx.test', port: 465, tls: Tls::Implicit, username: FakeSmtpServer::USER, helo: 'client.test',
        oauthToken: $provider, clock: $clock, connector: $connector);
    $holder['mailer'] = $mailer;
    return [$mailer, $holder];
};

dataset('callbacks: the token provider calling back into the Mailer is a UsageException, not an Auth failure (§5.2, §8.1)',
    $entryPoints, function (\Closure $call) use ($needsTls, $oauthSetup, $oauthSend, $oauthMailer): void {
        $needsTls();
        [$connector, $clock] = MailerHarness::scripted([...$oauthSetup(), ...MailerHarness::quit()], [...$oauthSetup(), ...$oauthSend()]);
        [$mailer, $holder] = $oauthMailer($connector, $clock, $call);
        Assert::throws(UsageException::class, fn () => $mailer->send(MailerHarness::message()), null, 're-entrant');
        $first = $connector->streams()[0];
        Assert::same(['EHLO client.test', 'QUIT'], \array_map('trim', $first->writes()), 'QUIT, and no AUTH byte');
        Assert::true($first->closed(), 'the half-opened connection was closed');
        Assert::false($mailer->info()['connected']);
        // Nothing is left busy: the next send() opens a new connection and delivers.
        $holder['reenter'] = false;
        Assert::true($mailer->send(MailerHarness::message())->ok());
        $mailer->close();
        $holder['mailer'] = null;
        $connector->assertDone();
    });

test('callbacks: a token provider that catches the refusal itself still gets its send() through', function () use ($needsTls, $oauthSetup, $oauthSend): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...$oauthSetup(), ...$oauthSend()]);
    $holder = new \ArrayObject(['mailer' => null, 'refused' => 0]);
    $provider = static function (bool $force) use ($holder): string {
        try {
            $holder['mailer']->send(MailerHarness::message());
        } catch (UsageException) {
            $holder['refused'] = $holder['refused'] + 1;
        }
        return 'tok';
    };
    $mailer = new Mailer('mx.test', port: 465, tls: Tls::Implicit, username: FakeSmtpServer::USER, helo: 'client.test',
        oauthToken: $provider, clock: $clock, connector: $connector);
    $holder['mailer'] = $mailer;
    Assert::true($mailer->send(MailerHarness::message())->ok());
    Assert::same(1, $holder['refused']);
    $mailer->close();
    $holder['mailer'] = null;
    $connector->assertDone();
});

$modes = [];
foreach (['StartTls' => Tls::StartTls, 'Implicit' => Tls::Implicit] as $modeName => $mode) {
    foreach ($entryPoints as $callName => $call) {
        $modes["{$modeName}, {$callName}"] = [$mode, $call];
    }
}

dataset('callbacks: verifyPeer calling back into the Mailer is a UsageException, not a TlsVerify failure (§4.3, §8.1)', $modes,
    function (Tls $mode, \Closure $call) use ($needsTls): void {
        $needsTls();
        [$leaf, $ca] = SessionHarness::certificates();
        $tlsStep = $mode === Tls::Implicit ? [] : [...MailerHarness::setup(['STARTTLS', 'PIPELINING']), 'C: STARTTLS', 'S: 220 2.0.0 ready'];
        $rest = $mode === Tls::Implicit ? MailerHarness::setup(['PIPELINING']) : SessionHarness::ehlo(['PIPELINING']);
        $clock = new FixedClock(step: 0.001);
        $first = new ScriptedStream([...$tlsStep, '!tls ok', ...($mode === Tls::StartTls ? MailerHarness::quit() : [])], $clock);
        $second = new ScriptedStream([...$tlsStep, '!tls ok', ...$rest, ...MailerHarness::tx(true, MailerHarness::accepted()),
            ...MailerHarness::data(), ...MailerHarness::quit()], $clock);
        foreach ([$first, $second] as $io) {
            $io->setPeer($leaf, [$leaf, $ca]);
        }
        $connector = new ScriptedConnector([$first, $second], $clock);
        $holder = new \ArrayObject(['mailer' => null, 'reenter' => true]);
        $hook = static function (array $chainPem, string $host, array $tlsInfo) use ($holder, $call): bool {
            if ($holder['reenter']) {
                $call($holder['mailer']);
            }
            return true;
        };
        [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => $mode, 'port' => $mode->defaultPort(), 'verifyPeer' => $hook]);
        $holder['mailer'] = $mailer;
        Assert::throws(UsageException::class, fn () => $mailer->send(MailerHarness::message()), null, 're-entrant');
        Assert::same($mode === Tls::StartTls ? ['EHLO client.test', 'STARTTLS', 'QUIT'] : [], \array_map('trim', $first->writes()),
            'QUIT over TLS after STARTTLS; under Implicit nothing is written before the greeting');
        Assert::true($first->closed());
        Assert::false($mailer->info()['connected']);
        Assert::count(1, $connector->calls(), 'a refusal is never retried');
        // Nothing is left busy, and the hook is asked again on the next connection.
        $holder['reenter'] = false;
        Assert::true($mailer->send(MailerHarness::message())->ok());
        $mailer->close();
        $holder['mailer'] = null;
        $connector->assertDone();
    });
