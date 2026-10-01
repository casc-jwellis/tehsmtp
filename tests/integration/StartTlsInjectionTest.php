<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * STARTTLS injection with real bytes (I2, §4.4, P2, CVE-2011-0411): a man in the middle appends
 * plaintext to the server's "220 Ready to start TLS", so it sits in the client's buffers when the
 * handshake begins and would be read as a TLS reply. The client must refuse before any handshake:
 * Injection, Permanent, Stage::StartTls, and the server sees no handshake and no credential. The
 * bytes travel over a real TCP socket here, unlike the scripted StartTlsTest, so the own-buffer
 * check, the unread-bytes check and the readable-socket probe all face the real kernel.
 *
 * Also the mirror case: a server that speaks inside TLS before the client's EHLO (a second 220), which
 * must not be accepted as the EHLO reply. Skipped without ext-openssl.
 */

$credentials = ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD];

dataset('injection: plaintext appended to the 220 to STARTTLS (same segment): Injection, Permanent, no handshake, no credential (I2)', [
    'a fake EHLO reply' => ["250-mx.test\r\n250 AUTH PLAIN\r\n"],
    'a fake 220' => ["220 2.0.0 Ready again\r\n"],
    'a single byte' => ['x'],
    'a bare CRLF' => ["\r\n"],
    'a forged failure' => ["454 4.7.0 TLS not available\r\n"],
], function (string $payload) use ($credentials): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', ['profile' => ['injectAfterStartTls' => $payload]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified() + $credentials);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Injection);
        Assert::same(Outcome::Permanent, $e->outcome, 'an integrity problem: needs a human, never retried');
        Assert::same(Stage::StartTls, $e->stage);
        Assert::false($e->retrySafe);
        \serialize($e);
        $mailer->close();
        Assert::same(['EHLO', 'STARTTLS'], IntegrationKit::verbs($server->commandLines()), 'nothing after STARTTLS: no EHLO, no AUTH');
        // The server starts its handshake after the 220 and finds the client gone: it records a failure, never a completed one.
        Assert::same([], \array_filter($server->events(), static fn (string $e): bool => \str_contains($e, ': TLS TLSv')), 'no handshake completed');
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('injection: the same bytes in a write of their own right after the 220: refused, or the handshake fails: never a session (I2)', function () use ($credentials): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', ['faults' => [['on' => '^STARTTLS', 'do' => 'inject', 'bytes' => "250 injected\r\n"]]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified() + $credentials);
        // The second write usually arrives before the client's check (Injection); if it arrives a moment
        // later, the client's ClientHello meets the server's plaintext and the handshake fails (Tls).
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()));
        Assert::contains($e->reason, [Reason::Injection, Reason::Tls]);
        Assert::same($e->reason === Reason::Injection ? Outcome::Permanent : Outcome::Transient, $e->outcome);
        \serialize($e);
        $mailer->close();
        Assert::same([], \array_intersect(IntegrationKit::verbs($server->commandLines()), ['AUTH', 'MAIL', 'RCPT', 'DATA']));
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('injection: a server that speaks inside TLS before the EHLO: its second 220 is not taken for the EHLO reply (§3.3, I11)', function () use ($credentials): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', ['faults' => [['on' => 'tls', 'do' => 'inject', 'bytes' => "220 2.0.0 welcome again\r\n"]]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified() + $credentials);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Protocol);
        Assert::same(Stage::Ehlo, $e->stage);
        \serialize($e);
        $mailer->close();
        Assert::same([], \array_intersect(IntegrationKit::verbs($server->commandLines()), ['AUTH', 'MAIL', 'RCPT', 'DATA']));
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('injection: Tls::Opportunistic refuses injected bytes the same way: no plaintext fallback (I2, §4.1)', function (): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', ['profile' => ['injectAfterStartTls' => "250 injected\r\n"]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::Opportunistic]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Injection);
        Assert::same(Outcome::Permanent, $e->outcome);
        \serialize($e);
        $mailer->close();
        Assert::same(['EHLO', 'STARTTLS'], IntegrationKit::verbs($server->commandLines()), 'no MAIL in plaintext after the refusal');
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('injection: a clean STARTTLS right after the same flow is fine: the guard has no false positive on TLS 1.3 tickets', function () use ($credentials): void {
    CertFactory::require();
    foreach (['1.2', '1.3'] as $versions) {
        $server = IntegrationKit::tlsServer('starttls', ['tlsVersions' => $versions]);
        try {
            $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified() + $credentials);
            Assert::true($mailer->send(IntegrationKit::message())->ok(), $versions);
            $mailer->close();
        } finally {
            $server->stop();
        }
    }
});
