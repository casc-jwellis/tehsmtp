<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Timeouts;
use Tehsmtp\Tls;

/*
 * Port and mode mix-ups against a real server (§4.2, P29, X13): the failures that otherwise look like
 * a five-minute hang. A plaintext client against an implicit-TLS port waits for a greeting that
 * comes only after a handshake it never starts; an implicit-TLS client against a plaintext port
 * reads "220 ..." as a TLS record. The library turns both into a quick, explained error. The
 * construction-time check (465, 587, 25) is covered without sockets in ConstructionTest; here the
 * real behaviour of ports the check cannot know (this server's port is random).
 */

test('port mismatch: Tls::StartTls against an implicit-TLS port: no greeting, Timeout at Greeting, with the hint (§4.2)', function (): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('implicit');
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'timeouts' => new Timeouts(greeting: 0.6)] + IntegrationKit::verified());
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Timeout);
        Assert::same(Stage::Greeting, $e->stage);
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::contains('Tls::Implicit', $e->details['hint']);
        \serialize($e);
        Assert::same([], $server->commandLines(), 'the client wrote nothing while it waited for the greeting (P30)');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('port mismatch: Tls::None against an implicit-TLS port gets the same hint', function (): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('implicit');
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(greeting: 0.6)]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Timeout);
        Assert::same(Stage::Greeting, $e->stage);
        Assert::contains('Tls::Implicit', $e->details['hint']);
        $mailer->close();
    } finally {
        $server->stop();
    }
});

dataset('port mismatch: Tls::Implicit against a plaintext port: "wrong version number" at once, with the hint (§4.3)', [
    'a server with STARTTLS' => ['starttls'], 'a plain server' => ['none'],
], function (string $kind): void {
    CertFactory::require();
    $server = $kind === 'none' ? ServerProcess::start() : IntegrationKit::tlsServer('starttls');
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::Implicit, 'timeouts' => new Timeouts(connect: 2.0, greeting: 2.0)] + IntegrationKit::verified());
        $start = \hrtime(true);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Tls);
        Assert::true((\hrtime(true) - $start) / 1e9 < 1.5, 'the plaintext greeting is recognised at once, no timeout is waited');
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::same(Stage::Tls, $e->stage);
        Assert::contains('Tls::StartTls', $e->details['hint']);
        Assert::true(\str_contains(\implode("\n", $e->details['phpWarnings']), 'wrong version number'));
        \serialize($e);
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('port mismatch: the library never "fixes" a mismatch by itself: no retry in the other mode, no plaintext fallback', function (): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('implicit');
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'timeouts' => new Timeouts(greeting: 0.4)] + IntegrationKit::verified());
        // Each send() is one new attempt in the configured mode, and fails the same way: no retry as Implicit,
        // no retry without TLS. (The server is still waiting for a ClientHello, so it has recorded nothing.)
        foreach ([1, 2] as $attempt) {
            $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Timeout);
            Assert::same(Stage::Greeting, $e->stage, "attempt {$attempt}");
        }
        Assert::same([], $server->commandLines());
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

dataset('port mismatch: the construction-time check on the well-known ports, and its override (§4.2, D14)', [
    '465 with StartTls' => [465, Tls::StartTls, false],
    '465 with None' => [465, Tls::None, false],
    '465 with Opportunistic' => [465, Tls::Opportunistic, false],
    '587 with Implicit' => [587, Tls::Implicit, false],
    '25 with Implicit' => [25, Tls::Implicit, false],
    '465 with Implicit is right' => [465, Tls::Implicit, true],
    '587 with StartTls is right' => [587, Tls::StartTls, true],
    '25 with Opportunistic is right' => [25, Tls::Opportunistic, true],
], function (int $port, Tls $mode, bool $accepted): void {
    CertFactory::require();
    if ($accepted) {
        Assert::instanceOf(Mailer::class, new Mailer('mail.example.test', port: $port, tls: $mode));
        return;
    }
    Assert::throws(\Tehsmtp\ConfigException::class, fn () => new Mailer('mail.example.test', port: $port, tls: $mode));
    Assert::instanceOf(Mailer::class, new Mailer('mail.example.test', port: $port, tls: $mode, allowUnusualPort: true));
});
