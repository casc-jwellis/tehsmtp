<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Mailer;
use Tehsmtp\Outcome;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * I1 (§5.1): a credential is sent only over TLS whose chain and name were verified; or in
 * plaintext to a CONNECTED loopback peer IP with PlaintextAuth::LoopbackOnly; or with an explicit
 * "dangerously" opt-in. Every cell of the §5.1 table, with the credential bytes checked against
 * every write. A refusal is Capability, Permanent, Stage::Auth, Scope::Session, and nothing
 * credential-related is written (the connection is QUIT). A passing verifyPeer never opens the
 * gate (D30).
 */

const GATE_PASSWORD = 'G4te-Passw0rd';

/**
 * Runs connect() over one scripted connection with $peer as the peer name; returns
 * [exception or null, every byte written].
 */
$attempt = static function (array $script, ?string $peer, array $options): array {
    $io = new ScriptedStream($script, new FixedClock(step: 0.001), '192.0.2.1:50000', $peer);
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), $options + ['username' => 'gate-user', 'password' => GATE_PASSWORD]);
    $error = null;
    try {
        $mailer->connect();
        $mailer->close();
    } catch (SmtpException $e) {
        $error = $e;
    }
    $connector->assertDone();
    return [$error, \implode('', $io->writes())];
};

$authOk = ['C: AUTH PLAIN ' . \base64_encode("\0gate-user\0" . GATE_PASSWORD), 'S: 235 2.7.0 ok', ...MailerHarness::quit()];
$ext = ['AUTH PLAIN'];

/** Asserts a §5.1 refusal with nothing credential-related written. */
$refused = static function (?SmtpException $e, string $written, string $needle): void {
    Assert::instanceOf(SmtpException::class, $e);
    Assert::same([Reason::Capability, Outcome::Permanent, Stage::Auth, Scope::Session, null],
        [$e->reason, $e->outcome, $e->stage, $e->scope, $e->command]);
    Assert::contains($needle, $e->getMessage());
    Assert::notContains('AUTH', $written);
    Assert::notContains(GATE_PASSWORD, $written);
    Assert::notContains(\base64_encode("\0gate-user\0" . GATE_PASSWORD), $written);
    Assert::true(\str_ends_with($written, "QUIT\r\n"), 'the unusable connection is QUIT');
};

$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

dataset('auth gate: TLS active and verified: AUTH is sent (StartTls and Implicit)', [
    'StartTls' => [Tls::StartTls, 587], 'Implicit' => [Tls::Implicit, 465],
], function (Tls $tls, int $port) use ($attempt, $authOk, $ext, $needsTls): void {
    $needsTls();
    $script = $tls === Tls::Implicit
        ? ['!tls ok', ...MailerHarness::setup($ext), ...$authOk]
        : [...MailerHarness::setup(['STARTTLS']), ...MailerHarness::starttls($ext), ...$authOk];
    [$e] = $attempt($script, '192.0.2.25:25', ['tls' => $tls, 'port' => $port]);
    Assert::same(null, $e);
});

test('auth gate: TLS active but unverified (insecureSkipVerify): refused without the second opt-in', function () use ($attempt, $ext, $refused, $needsTls): void {
    $needsTls();
    [$e, $written] = $attempt(['!tls ok', ...MailerHarness::setup($ext), ...MailerHarness::quit()], '192.0.2.25:25',
        ['tls' => Tls::Implicit, 'port' => 465, 'insecureSkipVerify' => true]);
    $refused($e, $written, 'insecureAuthOverUnverifiedTls');
});

test('auth gate: TLS active but unverified, with insecureAuthOverUnverifiedTls: AUTH is sent', function () use ($attempt, $authOk, $ext, $needsTls): void {
    $needsTls();
    [$e] = $attempt(['!tls ok', ...MailerHarness::setup($ext), ...$authOk], '192.0.2.25:25',
        ['tls' => Tls::Implicit, 'port' => 465, 'insecureSkipVerify' => true, 'insecureAuthOverUnverifiedTls' => true]);
    Assert::same(null, $e);
});

test('auth gate: a passing verifyPeer on an unverified session never opens the gate (D30)', function () use ($attempt, $ext, $refused, $needsTls): void {
    $needsTls();
    $called = new \ArrayObject();
    [$e, $written] = $attempt(['!tls ok', ...MailerHarness::setup($ext), ...MailerHarness::quit()], '127.0.0.1:465', ['tls' => Tls::Implicit,
        'port' => 465, 'insecureSkipVerify' => true, 'verifyPeer' => static function (array $chain, string $host, array $info) use ($called): bool {
            $called[] = $info['verified'];
            return true;
        }]);
    $refused($e, $written, 'not verified');
    Assert::same([false], $called->getArrayCopy());
});

test('auth gate: Tls::Opportunistic never takes credentials; Tls::None with PlaintextAuth::Never neither (construction)', function () use ($needsTls): void {
    $needsTls();
    Assert::throws(ConfigException::class, fn () => new Mailer('mx.test', tls: Tls::Opportunistic, username: 'u', password: GATE_PASSWORD));
    Assert::throws(ConfigException::class, fn () => new Mailer('mx.test', tls: Tls::None, username: 'u', password: GATE_PASSWORD));
});

dataset('auth gate: plaintext with PlaintextAuth::LoopbackOnly is judged by the CONNECTED peer IP (§5.1, D13)', [
    '127.0.0.1' => ['127.0.0.1:1025', true],
    '127.255.0.9' => ['127.255.0.9:25', true],
    '[::1]' => ['[::1]:25', true],
    '::1 without brackets' => ['::1:25', true],
    '::ffff:127.0.0.1' => ['[::ffff:127.0.0.1]:25', true],
    'a LAN address' => ['192.168.1.10:25', false],
    '::ffff:10.0.0.1' => ['[::ffff:10.0.0.1]:25', false],
    '::2' => ['[::2]:25', false],
    'no peer name (fail closed)' => [null, false],
    'an unparsable peer name' => ['localhost:25', false],
    'a peer name without a port' => ['127.0.0.1', false],
], function (?string $peer, bool $allowed) use ($attempt, $authOk, $ext, $refused): void {
    $script = [...MailerHarness::setup($ext), ...($allowed ? $authOk : MailerHarness::quit())];
    [$e, $written] = $attempt($script, $peer, ['plaintextAuth' => PlaintextAuth::LoopbackOnly]);
    if ($allowed) {
        Assert::same(null, $e);
        Assert::contains('AUTH PLAIN', $written);
    } else {
        $refused($e, $written, 'not a loopback IP');
    }
});

test('auth gate: "localhost" as host proves nothing: the peer IP decides', function () use ($attempt, $ext, $refused): void {
    [$e, $written] = $attempt([...MailerHarness::setup($ext), ...MailerHarness::quit()], '203.0.113.7:25',
        ['host' => 'localhost', 'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
    $refused($e, $written, 'never the host name');
});

test('auth gate: plaintext with PlaintextAuth::DangerouslyAllowAny: AUTH is sent to any peer, logged and warned', function () use ($attempt, $authOk, $ext): void {
    [$e, $written] = $attempt([...MailerHarness::setup($ext), ...$authOk], '203.0.113.7:25', ['plaintextAuth' => PlaintextAuth::DangerouslyAllowAny]);
    Assert::same(null, $e);
    Assert::contains('AUTH PLAIN', $written);
});

test('auth gate: nothing but EHLO and QUIT precedes the credentials under StartTls (I2 with I1)', function () use ($needsTls, $ext): void {
    $needsTls();
    $io = new ScriptedStream([...MailerHarness::setup(['STARTTLS']), ...MailerHarness::starttls($ext),
        'C: ' . MailerHarness::plain('gate-user', GATE_PASSWORD), 'S: 235 ok', ...MailerHarness::quit()], new FixedClock(step: 0.001));
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['tls' => Tls::StartTls, 'port' => 587, 'username' => 'gate-user',
        'password' => GATE_PASSWORD]);
    $mailer->connect();
    $mailer->close();
    Assert::same(["EHLO client.test\r\n", "STARTTLS\r\n", "EHLO client.test\r\n"], \array_slice($io->writes(), 0, 3));
    $connector->assertDone();
});
