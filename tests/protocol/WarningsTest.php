<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Mailer;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Result;
use Tehsmtp\Tls;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * Warnings (§9.4, D24): one trigger per stable code, each reaching Result->warnings exactly once
 * as "<code>: <message>". Session-level warnings (tls-unauthenticated, ...) are on every Result
 * sent over that connection, once.
 */

/** The warnings with this code. */
$with = static fn (Result $r, string $code): array => \array_values(\array_filter($r->warnings,
    static fn (string $w): bool => \str_starts_with($w, "{$code}: ")));

/** Asserts exactly one warning with $code, and the "<code>: <message>" shape of every warning. */
$once = static function (Result $r, string $code) use ($with): void {
    foreach ($r->warnings as $w) {
        Assert::matches('/\A[a-z0-9]+(?:-[a-z0-9]+)*: \S/', $w);
    }
    Assert::count(1, $with($r, $code), "exactly one {$code} warning in: " . Assert::export($r->warnings));
};

/** A send through a FakeSmtpServer with $profile and Mailer $options. */
$served = static function (array $profile, array $options, ?\Tehsmtp\Message $message = null, array $arguments = []): Result {
    $server = new FakeSmtpServer($profile);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer] = MailerHarness::mailer($connector, $clock, $options);
    $result = $mailer->send($message ?? MailerHarness::message(), ...$arguments);
    $server->assertClean();
    return $result;
};

/** A scripted send (plaintext unless $options says otherwise); QUIT is appended and closes it. */
$scripted = static function (array $script, array $options = [], ?\Tehsmtp\Message $message = null, ?ScriptedStream $io = null): Result {
    $clock = $io?->clock() ?? new FixedClock(step: 0.001);
    $connector = new ScriptedConnector([$io ?? new ScriptedStream([...$script, ...MailerHarness::quit()], $clock)], $clock);
    [$mailer] = MailerHarness::mailer($connector, $clock, $options);
    $result = $mailer->send($message ?? MailerHarness::message());
    $mailer->close();
    $connector->assertDone();
    return $result;
};

$needsOpenssl = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

$plainSend = [...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data()];

test('warning envelope-misaligned: the reverse path aligns with neither From nor a DKIM d= (§6.4)', function () use ($served, $once, $with): void {
    $once($served([], [], null, ['from' => 'bounce@other.example']), 'envelope-misaligned');
    Assert::same([], $with($served([], [], null, ['from' => 'bounce@mail.example.test']), 'envelope-misaligned'), 'a subdomain aligns');
    Assert::same([], $with($served([], [], null, ['from' => '<>']), 'envelope-misaligned'), 'the null sender has no domain');
});

test('warning dkim-misaligned and dkim-weak-key: a 1024-bit signer whose d= is not the From domain (§7.8, §7.9)', function () use ($served, $once, $needsOpenssl): void {
    $needsOpenssl();
    $result = $served([], ['dkim' => DkimKit::rsa('rsa1024.pem')]);
    $once($result, 'dkim-misaligned');
    $once($result, 'dkim-weak-key');
});

test('warning display-name-at-sign: a display name holding "@" (§6.3)', function () use ($served, $once): void {
    $message = MailerHarness::message()->to(new Address('bob@example.test', 'support@bank.example'));
    $once($served([], [], $message), 'display-name-at-sign');
});

test('warning idn-not-normalized: without ext-intl a U-label is converted by the fallback (§6.4)', function () use ($served, $once): void {
    if (\extension_loaded('intl')) {
        skip('ext-intl is loaded: UTS #46 normalises, so there is nothing to warn about');
    }
    $once($served([], [], MailerHarness::message('bob@bücher.example')), 'idn-not-normalized');
});

test('warning legacy-tls: tlsMin 1.1 (§4.3)', function () use ($scripted, $once, $needsOpenssl, $plainSend): void {
    $needsOpenssl();
    $once($scripted(['!tls ok', ...MailerHarness::setup(), ...$plainSend], ['tls' => Tls::Implicit, 'port' => 465, 'tlsMin' => '1.1']),
        'legacy-tls');
});

test('warning long-plain-credential and auth-long-initial-response: a 400-octet password in one PLAIN step (§5.3)', function () use ($scripted, $once, $plainSend): void {
    $password = \str_repeat('p', 400);   // "AUTH PLAIN " + 540 base64 characters: over 512 octets
    $io = new ScriptedStream([...MailerHarness::setup(['PIPELINING', 'AUTH PLAIN']), 'C: ' . MailerHarness::plain('u', $password),
        'S: 235 ok', ...$plainSend, ...MailerHarness::quit()], new FixedClock(step: 0.001), '127.0.0.1:50000', '127.0.0.1:1025');
    $result = $scripted([], ['username' => 'u', 'password' => $password, 'plaintextAuth' => PlaintextAuth::LoopbackOnly,
        'authInitialResponse' => 'always'], null, $io);
    $once($result, 'long-plain-credential');
    $once($result, 'auth-long-initial-response');
});

test('warning helo-fallback: EHLO 502 without credentials (§3.3)', function () use ($served, $once): void {
    $once($served(['ehloReply' => '502 5.5.1 no EHLO'], []), 'helo-fallback');
});

test('warning plaintext-session: Tls::Opportunistic without STARTTLS (§4.1)', function () use ($served, $once, $needsOpenssl): void {
    $needsOpenssl();
    $once($served([], ['tls' => Tls::Opportunistic]), 'plaintext-session');
});

test('warning plaintext-session: credentials over plaintext with PlaintextAuth::DangerouslyAllowAny, on every Result (§5.1)', function () use ($once): void {
    $server = new FakeSmtpServer(['peer' => '192.0.2.25:25']);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD,
        'plaintextAuth' => PlaintextAuth::DangerouslyAllowAny]);
    $once($mailer->send(MailerHarness::message()), 'plaintext-session');
    $once($mailer->send(MailerHarness::message()), 'plaintext-session');
    Assert::contains('*  AUTH over plaintext (PlaintextAuth::DangerouslyAllowAny)', MailerHarness::logText($log));
    $server->assertClean();
});

test('warning tls-unauthenticated: insecureSkipVerify, once on every Result of the connection; "* TLS ... NOT VERIFIED" logged (§4.3)', function () use ($once, $needsOpenssl): void {
    $needsOpenssl();
    $server = new FakeSmtpServer(['starttls' => true]);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 587, 'insecureSkipVerify' => true]);
    $once($mailer->send(MailerHarness::message()), 'tls-unauthenticated');
    $once($mailer->send(MailerHarness::message()), 'tls-unauthenticated');
    Assert::contains('NOT VERIFIED', MailerHarness::logText($log));
    Assert::same(1, $server->connections());
    $server->assertClean();
});

test('warning dsn-dropped: DSN asked for, not offered (§3.4, D28)', function () use ($served, $once): void {
    $once($served(['extensions' => ['PIPELINING']], [], null, ['notify' => ['FAILURE']]), 'dsn-dropped');
});

test('warning per-connection-limit: a 452 to MAIL again after the reconnect (§3.8)', function () use ($once): void {
    $server = new FakeSmtpServer(['hooks' => ['mail' => static fn (array $ctx): ?string
        => $ctx['connection'] >= 2 ? '452 4.5.3 not now' : ($ctx['messages'] >= 1 ? '452 4.5.3 enough' : null)]]);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->send(MailerHarness::message('carol@example.test'));
    $e = Assert::throws(\Tehsmtp\SmtpException::class, fn () => $mailer->send(MailerHarness::message()));
    $once($e->result, 'per-connection-limit');
});

test('warning cid-dangling and cid-unreferenced: the HTML and the inline parts disagree (§6.5)', function () use ($served, $once): void {
    $message = MailerHarness::message();
    $message->embedData('GIF89a', 'dot.gif', 'image/gif');
    $message->html('<img src="cid:nothing-here@cid.invalid">');
    $result = $served([], [], $message);
    $once($result, 'cid-dangling');
    $once($result, 'cid-unreferenced');
});

test('warning bare-lf-from-server, enhanced-code-mismatch, enhanced-code-inconsistent: odd server replies (§3.6)', function () use ($scripted, $once): void {
    $result = $scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, [['MAIL FROM:<ann@example.test>', '250 5.1.0 odd class'],
        ['RCPT TO:<bob@example.test>', '250 2.1.5 ok']]), 'C: DATA', 'S: 354 go', '!body', 'C: .',
        'S| 250-2.0.0 queued\n|250 2.6.0 as 42\r\n']);
    $once($result, 'bare-lf-from-server');
    $once($result, 'enhanced-code-mismatch');
    $once($result, 'enhanced-code-inconsistent');
});

test('warning php-deprecation: a deprecation raised inside a Guard frame during the send (§8.5)', function () use ($scripted, $once): void {
    $result = $scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()), 'C: DATA', 'S: 354 go', '!body',
        'C: .', '!deprecation scripted deprecation for the test', 'S: 250 ok']);
    $once($result, 'php-deprecation');
    Assert::contains('scripted deprecation for the test', $result->warnings[0]);
    Assert::count(1, Runner::takeDeprecations(), 'the sink saw it too');
});

test('warnings: a clean send has none', function () use ($served): void {
    Assert::same([], $served([], [])->warnings);
});
