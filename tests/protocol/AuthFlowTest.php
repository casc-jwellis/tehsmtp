<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * AUTH through the Mailer (§5.2, §5.3): the mechanism selection, the 504/534 fallback, no
 * fallback after 535, the single XOAUTH2 refresh after a JSON status 401, the three
 * initial-response modes and the token-provider rules. The flows run over implicit TLS (verified),
 * so the §5.1 gate is open; AuthGateTest covers the gate. Successful flows go on to send, pipelined
 * and serial.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];
const AUTH_FLOW_USER = FakeSmtpServer::USER;
const AUTH_FLOW_PASSWORD = FakeSmtpServer::PASSWORD;

/** Implicit TLS, the greeting and EHLO advertising $ext, then $script. */
$over = static function (array $ext, array $script): array {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    return MailerHarness::scripted(['!tls ok', ...MailerHarness::setup($ext), ...$script]);
};

/** A Mailer over implicit TLS with the test account (a password unless $options says otherwise). */
$mailer = static function ($connector, FixedClock $clock, array $options = []): array {
    return MailerHarness::mailer($connector, $clock, $options + ['tls' => Tls::Implicit, 'port' => 465, 'username' => AUTH_FLOW_USER,
        'password' => AUTH_FLOW_PASSWORD]);
};

$plain = 'C: ' . MailerHarness::plain();
$login = ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: ' . \base64_encode(AUTH_FLOW_USER), 'S: 334 UGFzc3dvcmQ6',
    'C: ' . \base64_encode(AUTH_FLOW_PASSWORD)];

dataset('auth flow: the mechanism is chosen XOAUTH2 > PLAIN > LOGIN among those offered, then the message is sent (§5.2)', [
    'PLAIN before LOGIN, pipelined' => [['PIPELINING', 'AUTH LOGIN PLAIN'], [$plain, 'S: 235 2.7.0 ok'], [], 'PLAIN', true],
    'PLAIN before LOGIN, serial' => [['PIPELINING', 'AUTH LOGIN PLAIN'], [$plain, 'S: 235 2.7.0 ok'], [], 'PLAIN', false],
    'only LOGIN' => [['PIPELINING', 'AUTH LOGIN'], [...$login, 'S: 235 2.7.0 ok'], [], 'LOGIN', true],
    'legacy AUTH=' => [['PIPELINING', 'AUTH=LOGIN PLAIN'], [$plain, 'S: 235 2.7.0 ok'], [], 'PLAIN', false],
    'authMethod forces LOGIN' => [['PIPELINING', 'AUTH PLAIN LOGIN'], [...$login, 'S: 235 2.7.0 ok'],
        ['authMethod' => AuthMethod::Login], 'LOGIN', true],
    'PLAIN in two steps under authInitialResponse never' => [['PIPELINING', 'AUTH PLAIN'],
        ['C: AUTH PLAIN', 'S: 334 ', 'C: ' . \base64_encode("\0" . AUTH_FLOW_USER . "\0" . AUTH_FLOW_PASSWORD), 'S: 235 ok'],
        ['authInitialResponse' => 'never'], 'PLAIN', false],
], function (array $ext, array $exchange, array $options, string $mechanism, bool $pipelined) use ($over, $mailer): void {
    [$connector, $clock] = $over($ext, [...$exchange, ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$m, $log] = $mailer($connector, $clock, $options + ['pipelining' => $pipelined]);
    $result = $m->send(MailerHarness::message());
    Assert::true($result->ok());
    Assert::same($mechanism, $m->info()['authMechanism']);
    Assert::notContains(\base64_encode(AUTH_FLOW_PASSWORD), MailerHarness::logText($log));
    $m->close();
    $connector->assertDone();
});

test('auth flow: 504 (not supported although advertised) moves to the next candidate (§5.2, research item 103)', function () use ($over, $mailer, $plain, $login): void {
    [$connector, $clock] = $over(['AUTH PLAIN LOGIN'], [$plain, 'S: 504 5.5.4 not really', ...$login, 'S: 235 ok', ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock);
    Assert::same('LOGIN', $m->connect()['authMechanism']);
    $m->close();
    $connector->assertDone();
});

dataset('auth flow: 504 or 534 with no candidate left is final (Capability for 504, Auth for 534)', [
    '504' => ['504 5.5.4 no', Reason::Capability], '534' => ['534 5.7.9 too weak', Reason::Auth],
], function (string $reply, Reason $reason) use ($over, $mailer, $plain, $login): void {
    [$connector, $clock] = $over(['AUTH PLAIN LOGIN'], [$plain, "S: {$reply}", ...$login, "S: {$reply}", ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), $reason);
    Assert::same([Outcome::Permanent, Stage::Auth, Scope::Session, 'AUTH LOGIN'], [$e->outcome, $e->stage, $e->scope, $e->command]);
    Assert::false($e->connectionUsable, 'the Mailer QUIT the session it cannot use');
    $connector->assertDone();
});

dataset('auth flow: 535, 530 and 538 are final: no fallback with the same credentials (lockout risk), QUIT, no MAIL', [
    '535' => ['535 5.7.8 bad credentials'], '535 5.7.139' => ['535 5.7.139 SmtpClientAuthentication is disabled'],
    '530' => ['530 5.7.0 no'], '538' => ['538 5.7.11 encryption required'],
], function (string $reply) use ($over, $mailer, $plain): void {
    [$connector, $clock] = $over(['AUTH PLAIN LOGIN'], [$plain, "S: {$reply}", ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth);
    Assert::same([Outcome::Permanent, 'AUTH PLAIN [redacted]', $reply], [$e->outcome, $e->command, (string) $e->reply]);
    Assert::false($e->retrySafe);
    $connector->assertDone();
});

dataset('auth flow: 4yz is Auth, Transient (432 with a hint); 421 breaks the session without QUIT', [
    '454' => ['454 4.7.0 try later', true, null], '432' => ['432 4.7.12 password transition needed', true, 'password change required'],
    '421' => ['421 4.7.0 closing', false, null],
], function (string $reply, bool $quit, ?string $hint) use ($over, $mailer, $plain): void {
    [$connector, $clock] = $over(['AUTH PLAIN'], [$plain, "S: {$reply}", ...($quit ? MailerHarness::quit() : [])]);
    [$m] = $mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth);
    Assert::same([Outcome::Transient, true, $hint], [$e->outcome, $e->retrySafe, $e->details['hint'] ?? null]);
    $connector->assertDone();
});

dataset('auth flow: credentials but nothing usable offered: Capability, Permanent, QUIT, nothing sent (P43)', [
    'no AUTH at all' => [['PIPELINING'], [], 'no AUTH advertised'],
    'only CRAM-MD5' => [['AUTH CRAM-MD5'], [], 'CRAM-MD5'],
    'authMethod LOGIN, only PLAIN offered' => [['AUTH PLAIN'], ['authMethod' => AuthMethod::Login], 'LOGIN'],
    'a token, only PLAIN offered' => [['AUTH PLAIN'], ['password' => null, 'oauthToken' => FakeSmtpServer::TOKEN], 'XOAUTH2'],
], function (array $ext, array $options, string $needle) use ($over, $mailer): void {
    [$connector, $clock] = $over($ext, MailerHarness::quit());
    [$m] = $mailer($connector, $clock, $options);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Capability, $needle);
    Assert::same([Outcome::Permanent, Stage::Auth, Scope::Session, null], [$e->outcome, $e->stage, $e->scope, $e->command]);
    $connector->assertDone();
});

$token = FakeSmtpServer::TOKEN;
$long = \str_repeat('t', 600);

dataset('auth flow: XOAUTH2 in the three initial-response modes (§5.3, research item 122)', [
    'auto: one step when it fits' => ['auto', $token, ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2($token), 'S: 235 ok'], false],
    'auto: two steps for a long token' => ['auto', $long, ['C: AUTH XOAUTH2', 'S: 334 ', 'C: ' . MailerHarness::xoauth2($long),
        'S: 235 ok'], false],
    'never: always two steps' => ['never', $token, ['C: AUTH XOAUTH2', 'S: 334 ', 'C: ' . MailerHarness::xoauth2($token), 'S: 235 ok'], false],
    'always: one step, even over 512 octets (warned)' => ['always', $long, ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2($long),
        'S: 235 ok'], true],
], function (string $mode, string $tok, array $exchange, bool $warned) use ($over, $mailer): void {
    [$connector, $clock] = $over(['PIPELINING', 'AUTH XOAUTH2 PLAIN'], [...$exchange, ...MailerHarness::tx(true, MailerHarness::accepted()),
        ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$m, $log] = $mailer($connector, $clock, ['password' => null, 'oauthToken' => $tok, 'authInitialResponse' => $mode]);
    $result = $m->send(MailerHarness::message());
    Assert::same('XOAUTH2', $m->info()['authMechanism']);
    Assert::same($warned, \count(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'auth-long-initial-response: '))) === 1);
    Assert::notContains($tok, MailerHarness::logText($log));
    $m->close();
    $connector->assertDone();
});

test('auth flow: XOAUTH2 334 <JSON>, an empty line, 535: Auth, Permanent, the JSON in details; a fixed token is not refreshed (P25)', function () use ($over, $mailer, $token): void {
    $json = \base64_encode('{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}');
    [$connector, $clock] = $over(['AUTH XOAUTH2'], ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2($token), "S: 334 {$json}", 'C: ',
        'S: 535 5.7.8 Username and Password not accepted', ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock, ['password' => null, 'oauthToken' => $token]);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth);
    Assert::same(['status' => '401', 'schemes' => 'bearer', 'scope' => 'https://mail.google.com/'], $e->details['oauthError']);
    Assert::same(Outcome::Permanent, $e->outcome);
    $connector->assertDone();
});

test('auth flow: a JSON status 401 makes the provider refresh once, and the same mechanism succeeds (§5.2)', function () use ($over, $mailer): void {
    $json = \base64_encode('{"status":"401","schemes":"bearer"}');
    $calls = new \ArrayObject();
    $provider = static function (bool $force) use ($calls): string {
        $calls[] = $force;
        return $force ? 'fresh-token' : 'stale-token';
    };
    [$connector, $clock] = $over(['PIPELINING', 'AUTH XOAUTH2'], ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2('stale-token'), "S: 334 {$json}",
        'C: ', 'S: 535 5.7.8 no', 'C: AUTH XOAUTH2 ' . MailerHarness::xoauth2('fresh-token'), 'S: 235 2.7.0 ok',
        ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock, ['password' => null, 'oauthToken' => $provider]);
    Assert::true($m->send(MailerHarness::message())->ok());
    Assert::same([false, true], $calls->getArrayCopy());
    $m->close();
    $connector->assertDone();
});

test('auth flow: a second 401 after the refresh is final: Auth, Permanent, the status still in details', function () use ($over, $mailer): void {
    $json = \base64_encode('{"status":"401"}');
    $calls = new \ArrayObject();
    $provider = static function (bool $force) use ($calls): string {
        $calls[] = $force;
        return 'token' . \count($calls);
    };
    [$connector, $clock] = $over(['AUTH XOAUTH2'], ['C: AUTH XOAUTH2 ' . MailerHarness::xoauth2('token1'), "S: 334 {$json}", 'C: ',
        'S: 535 5.7.8 no', 'C: AUTH XOAUTH2 ' . MailerHarness::xoauth2('token2'), "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 no',
        ...MailerHarness::quit()]);
    [$m] = $mailer($connector, $clock, ['password' => null, 'oauthToken' => $provider]);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth);
    Assert::same('401', $e->details['oauthError']['status']);
    Assert::same([false, true], $calls->getArrayCopy());
    $connector->assertDone();
});

test('auth flow: a provider \Exception: QUIT, Auth, Transient, retrySafe, previous is the provider\'s exception, no AUTH (§5.2)', function () use ($over): void {
    [$connector, $clock] = $over(['AUTH XOAUTH2'], MailerHarness::quit());
    $thrown = new \RuntimeException('token endpoint down');
    $m = new \Tehsmtp\Mailer('mx.test', port: 465, tls: Tls::Implicit, username: AUTH_FLOW_USER, helo: 'client.test',
        oauthToken: static function (bool $force) use ($thrown): string {
            throw $thrown;
        }, clock: $clock, connector: $connector);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth, 'token endpoint down');
    Assert::same([Outcome::Transient, true, Scope::Session, null], [$e->outcome, $e->retrySafe, $e->scope, $e->command]);
    Assert::true($e->getPrevious() === $thrown);
    $connector->assertDone();
});

dataset('auth flow: a broken provider is Auth, Permanent after QUIT: an \Error, a non-string, a malformed token', [
    'TypeError' => [static fn (bool $f): string => \strlen([]), true],
    'returns an int' => [static fn (bool $f) => 42, false],
    'returns a token with a space' => [static fn (bool $f): string => 'two words', false],
    'returns an empty string' => [static fn (bool $f): string => '', false],
], function (\Closure $provider, bool $previous) use ($over, $mailer): void {
    [$connector, $clock] = $over(['AUTH XOAUTH2'], MailerHarness::quit());
    [$m] = $mailer($connector, $clock, ['password' => null, 'oauthToken' => $provider]);
    $e = Assert::throws(SmtpException::class, fn () => $m->send(MailerHarness::message()), Reason::Auth);
    Assert::same([Outcome::Permanent, false], [$e->outcome, $e->retrySafe]);
    Assert::same($previous, $e->getPrevious() instanceof \Error);
    $connector->assertDone();
});
