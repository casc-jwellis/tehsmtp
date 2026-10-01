<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Sasl;
use Tehsmtp\Scope;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Wire;

/*
 * Sasl (§5.3): the credential builders, the initial-response modes and the 512-octet rule, the
 * per-mechanism challenge rules, cancellation with "*", the XOAUTH2 JSON error step, the
 * redaction window, and the shape of every exception (Stage::Auth, Scope::Session, the AUTH
 * command). Run directly on a Wire over a ScriptedStream.
 */

/**
 * @return array{Wire, ScriptedStream, \ArrayObject}
 */
$wire = static function (array $script): array {
    $io = new ScriptedStream($script, new FixedClock(step: 0.001));
    $log = new \ArrayObject();
    return [new Wire($io, $io->clock(), static function (string $line) use ($log): void {
        $log[] = $line;
    }), $io, $log];
};

/** base64 of the PLAIN message for user/password (empty authzid). */
$plain = static fn (string $user, string $password): string => \base64_encode("\0{$user}\0{$password}");

/** base64 of the XOAUTH2 message. */
$xoauth2 = static fn (string $user, string $token): string => \base64_encode("user={$user}\x01auth=Bearer {$token}\x01\x01");

test('plain(): "\0user\0password" in base64, the caller\'s bytes unchanged (no SASLprep, D15)', function () use ($plain): void {
    Assert::same($plain('ann', 'pässword'), Sasl::plain('ann', Secret::of('pässword'))->reveal());
    Assert::same(\base64_encode("\0\0x"), Sasl::plain('', Secret::of('x'))->reveal(), 'empty values are the Mailer\'s to refuse');
});

test('plain(): a NUL in the user name or password is a library bug that never shows the value (P27)', function (): void {
    foreach ([["us\0er-s3cr3t", 'pw'], ['user', "s3cr3t\0word"]] as [$user, $password]) {
        $e = Assert::throws(\LogicException::class, fn () => Sasl::plain($user, Secret::of($password)));
        Assert::notContains('s3cr3t', $e->getMessage());
    }
});

test('xoauth2(): "user=U ^A auth=Bearer T ^A ^A" as one base64 line', function () use ($xoauth2): void {
    Assert::same($xoauth2('me@example.com', 'ya29.token-_~+/='), Sasl::xoauth2('me@example.com', Secret::of('ya29.token-_~+/='))->reveal());
    Assert::false(\str_contains(Sasl::xoauth2('me@example.com', Secret::of(\str_repeat('t', 3000)))->reveal(), "\n"),
        'never wrapped, however long');
});

dataset('xoauth2(): a user name that is empty or holds ^A, CR, LF or NUL is a library bug', [
    'empty' => [''], '^A' => ["a\x01b"], 'CR' => ["a\rb"], 'LF' => ["a\nb"], 'NUL' => ["a\0b"],
], function (string $user): void {
    Assert::throws(\LogicException::class, fn () => Sasl::xoauth2($user, Secret::of('token')));
});

dataset('bearerToken(): the RFC 6750 §2.1 syntax, checked when a token is fetched', [
    'a Google token' => ['ya29.a0AfH6SMBx-_~+/', true], 'padding' => ['abc==', true], 'one character' => ['a', true],
    'empty' => ['', false], 'only padding' => ['==', false], 'a space' => ['ya29 x', false], 'a trailing LF' => ["abc\n", false],
    'padding inside' => ['ab=c', false], 'non-ASCII' => ['tökén', false], 'a ^A' => ["a\x01", false], 'a quote' => ['a"b', false],
], function (string $token, bool $valid): void {
    Assert::same($valid, Sasl::bearerToken(Secret::of($token)));
    if (!$valid) {
        Assert::throws(\LogicException::class, fn () => Sasl::xoauth2('me@example.com', Secret::of($token)));
    }
});

test('run: PLAIN with a short response sends it inline; the reply that is not 334 is returned', function () use ($wire, $plain): void {
    [$w, $io, $log] = $wire(['C: AUTH PLAIN ' . $plain('ann', 'pw'), 'S: 235 2.7.0 Authentication successful']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::same(235, $out['reply']->code);
    Assert::same('AUTH PLAIN [redacted]', $out['command']);
    Assert::same(null, $out['oauthError']);
    Assert::same([], $out['warnings']);
    Assert::same(['C: AUTH PLAIN [redacted]', 'S: 235 2.7.0 Authentication successful'], $log->getArrayCopy());
    Assert::same([[Wire::READ_CHUNK, 30.0]], \array_map(static fn (array $r): array => [$r[0], \round($r[1], 1)], $io->reads()));
    $io->assertDone();
});

test('run: the 512-octet rule for \'auto\' (RFC 4954 §4): 508 octets inline, 512 + 1 in two steps', function () use ($wire, $plain): void {
    // "AUTH PLAIN " + base64 + CRLF: 372 message bytes give 496 base64 characters, 509 octets.
    $password = \str_repeat('p', 372 - 2 - 3);
    Assert::same(509, \strlen('AUTH PLAIN ' . $plain('ann', $password) . "\r\n"));
    [$w, $io] = $wire(['C: AUTH PLAIN ' . $plain('ann', $password), 'S: 235 ok']);
    Assert::same('AUTH PLAIN [redacted]', (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of($password), 'auto')['command']);
    $io->assertDone();

    $password .= 'ppp';   // 375 bytes: 500 base64 characters, a 513-octet line
    Assert::same(513, \strlen('AUTH PLAIN ' . $plain('ann', $password) . "\r\n"));
    [$w, $io, $log] = $wire(['C: AUTH PLAIN', 'S: 334 ', 'C: ' . $plain('ann', $password), 'S: 235 ok']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of($password), 'auto');
    Assert::same('AUTH PLAIN', $out['command']);
    Assert::same(['C: AUTH PLAIN', 'S: 334 [challenge 0 bytes]', 'C: [redacted 500 octets]', 'S: 235 ok'], $log->getArrayCopy());
    $io->assertDone();
});

test('run: \'never\' always takes two steps; a bare "334" is an empty challenge too', function () use ($wire, $plain): void {
    [$w, $io] = $wire(['C: AUTH PLAIN', 'S: 334', 'C: ' . $plain('ann', 'pw'), 'S: 235 ok']);
    Assert::same(235, (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never')['reply']->code);
    $io->assertDone();
});

test('run: \'always\' sends the initial response even over 512 octets, with warning auth-long-initial-response', function () use ($wire, $xoauth2): void {
    $token = \str_repeat('T', 1500);
    [$w, $io] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', $token), 'S: 235 ok']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of($token), 'always');
    Assert::count(1, $out['warnings']);
    Assert::matches('/\Aauth-long-initial-response: the AUTH XOAUTH2 line .* is \d+ octets, over the 512/', $out['warnings'][0]);
    $io->assertDone();
});

test('run: an unknown initial-response mode is a library bug', function () use ($wire): void {
    [$w, $io] = $wire([]);
    Assert::throws(\LogicException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'a', Secret::of('b'), 'sometimes'));
    Assert::same([], $io->writes());
});

test('run: PLAIN refuses a non-empty challenge before the credentials: "*", then Protocol (§5.3)', function () use ($wire): void {
    [$w, $io, $log] = $wire(['C: AUTH PLAIN', 'S: 334 aGVsbG8=', 'C: *', 'S: 501 5.0.0 cancelled']);
    $e = Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never'),
        Reason::Protocol);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Auth, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same('AUTH PLAIN', $e->command);
    Assert::same(501, $e->reply?->code);
    Assert::false($e->connectionUsable);
    Assert::true($e->retrySafe);
    Assert::contains('C: *', $log->getArrayCopy());
    Assert::contains('S: 501 5.0.0 cancelled', $e->transcript, 'the window closed at the 501');
    $io->assertDone();
});

test('run: a 334 after the PLAIN credentials is cancelled too', function () use ($wire, $plain): void {
    [$w, $io] = $wire(['C: AUTH PLAIN ' . $plain('ann', 'pw'), 'S: 334 ', 'C: *', 'S: 501 cancelled']);
    Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'),
        Reason::Protocol);
    $io->assertDone();
});

dataset('run: a challenge that is not one line of strict base64 is cancelled, then Protocol (P41)', [
    'bad characters' => [['S: 334 not*base64!']], 'bad padding' => [['S: 334 YWJj=']],
    'two lines' => [['S: 334-VXNlcm5hbWU6', 'S: 334 VXNlcm5hbWU6']],
], function (array $challenge) use ($wire): void {
    [$w, $io] = $wire(\array_merge(['C: AUTH LOGIN'], $challenge, ['C: *', 'S: 501 5.5.2 cancelled']));
    Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'),
        Reason::Protocol);
    $io->assertDone();
});

test('run: LOGIN answers by step number, whatever the prompts say (P26); never an initial response', function () use ($wire): void {
    [$w, $io, $log] = $wire(['C: AUTH LOGIN', 'S: 334 ' . \base64_encode('Benutzername:'), 'C: ' . \base64_encode('ann'),
        'S: 334 ', 'C: ' . \base64_encode('pässword'), 'S: 235 2.7.0 ok']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::Login, 'ann', Secret::of('pässword'), 'always');
    Assert::same(235, $out['reply']->code);
    Assert::same('AUTH LOGIN', $out['command']);
    Assert::same(['C: AUTH LOGIN', 'S: 334 [challenge 20 bytes]', 'C: [redacted 4 octets]', 'S: 334 [challenge 0 bytes]',
        'C: [redacted 12 octets]', 'S: 235 2.7.0 ok'], $log->getArrayCopy());
    $io->assertDone();
});

test('run: a third LOGIN challenge is cancelled: Auth, Permanent, the session still usable', function () use ($wire): void {
    [$w, $io] = $wire(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: YW5u', 'S: 334 UGFzc3dvcmQ6', 'C: cHc=', 'S: 334 T1RQOg==',
        'C: *', 'S: 501 5.7.0 cancelled']);
    $e = Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'),
        Reason::Auth);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::true($e->connectionUsable);
    Assert::false($e->retrySafe);
    Assert::contains('third LOGIN question', $e->getMessage());
    $io->assertDone();
});

test('run: a cancellation answered with 421 or another 334 leaves the session unusable', function () use ($wire): void {
    foreach (['S: 421 4.7.0 bye', 'S: 334 again'] as $answer) {
        [$w] = $wire(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: YW5u', 'S: 334 UGFzc3dvcmQ6', 'C: cHc=', 'S: 334 T1RQOg==', 'C: *', $answer]);
        $e = Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'));
        Assert::false($e->connectionUsable, $answer);
    }
});

test('run: XOAUTH2 in one step, and in two steps with \'never\'', function () use ($wire, $xoauth2): void {
    [$w, $io] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'tok'), 'S: 235 2.7.0 Accepted']);
    Assert::same('AUTH XOAUTH2 [redacted]', (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('tok'), 'auto')['command']);
    $io->assertDone();
    [$w, $io, $log] = $wire(['C: AUTH XOAUTH2', 'S: 334 ', 'C: ' . $xoauth2('me@x.test', 'tok'), 'S: 235 2.7.0 Accepted']);
    Assert::same('AUTH XOAUTH2', (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('tok'), 'never')['command']);
    Assert::same('C: [redacted ' . \strlen($xoauth2('me@x.test', 'tok')) . ' octets]', $log[2]);
    $io->assertDone();
});

test('run: the XOAUTH2 error step: an empty line (never "*"), the final reply, and the decoded JSON (§5.3, P25)', function () use ($wire, $xoauth2): void {
    $json = \base64_encode('{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}');
    [$w, $io, $log] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'old'), "S: 334 {$json}", 'C: ',
        'S: 535-5.7.8 Username and Password not accepted.', 'S: 535 5.7.8 https://support.google.com/mail']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto');
    Assert::same(535, $out['reply']->code);
    Assert::same(['status' => '401', 'schemes' => 'bearer', 'scope' => 'https://mail.google.com/'], $out['oauthError']);
    Assert::same(['C: AUTH XOAUTH2 [redacted]', 'S: 334 [challenge ' . \strlen($json) . ' bytes]', 'C: [empty line]',
        'S: 535-5.7.8 Username and Password not accepted.', 'S: 535 5.7.8 https://support.google.com/mail'], $log->getArrayCopy());
    $io->assertDone();
});

dataset('run: unparseable XOAUTH2 JSON is not fatal: the empty line is still sent', [
    'not base64' => ['not base64!'], 'not JSON' => [\base64_encode('status=401')], 'a JSON string' => [\base64_encode('"401"')],
    'empty' => [''],
], function (string $challenge) use ($wire, $xoauth2): void {
    [$w, $io] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'old'), "S: 334 {$challenge}", 'C: ', 'S: 535 5.7.8 no']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto');
    Assert::same(null, $out['oauthError']);
    Assert::same(535, $out['reply']->code);
    $io->assertDone();
});

test('run: XOAUTH2 JSON values are shown as sanitised strings; unknown keys are dropped', function () use ($wire, $xoauth2): void {
    $json = \base64_encode('{"status":401,"scope":"a\u001b[31mb","extra":"x","schemes":["bearer"]}');
    [$w] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'old'), "S: 334 {$json}", 'C: ', 'S: 535 no']);
    Assert::same(['status' => '401', 'scope' => 'a\x1B[31mb'],
        (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto')['oauthError']);
});

test('run: a 12 KiB challenge reaches the decoder intact (raw texts, research item 39)', function () use ($wire, $xoauth2): void {
    $scope = \str_repeat('https://example.test/scope ', 330);
    $json = \base64_encode(\json_encode(['status' => '400', 'scope' => $scope]));
    Assert::true(\strlen($json) > 12288);
    [$w] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'old'), "S: 334 {$json}", 'C: ', 'S: 535 no']);
    $out = (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto');
    Assert::same('400', $out['oauthError']['status']);
    Assert::true(\str_starts_with($out['oauthError']['scope'], 'https://example.test/scope https://'), 'decoded, then cut for display');
});

test('run: a second 334 after the XOAUTH2 error step is cancelled: Protocol', function () use ($wire, $xoauth2): void {
    [$w, $io] = $wire(['C: AUTH XOAUTH2 ' . $xoauth2('me@x.test', 'old'), 'S: 334 e30=', 'C: ', 'S: 334 e30=', 'C: *', 'S: 501 no']);
    Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto'),
        Reason::Protocol);
    $io->assertDone();
});

test('run: warning long-plain-credential above 255 octets for PLAIN only (RFC 4616 §2)', function () use ($wire, $plain): void {
    $long = \str_repeat('u', 256);
    [$w] = $wire(['C: AUTH PLAIN ' . $plain($long, 'pw'), 'S: 235 ok']);
    $warnings = (new Sasl($w, 30.0))->run(AuthMethod::Plain, $long, Secret::of('pw'), 'auto')['warnings'];
    Assert::count(1, $warnings);
    Assert::matches('/\Along-plain-credential: /', $warnings[0]);

    [$w] = $wire(['C: AUTH PLAIN ' . $plain('u', \str_repeat('p', 255)), 'S: 235 ok']);
    Assert::same([], (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'u', Secret::of(\str_repeat('p', 255)), 'auto')['warnings']);

    [$w] = $wire(['C: AUTH LOGIN', 'S: 334 ', 'C: ' . \base64_encode($long), 'S: 334 ', 'C: cHc=', 'S: 235 ok']);
    Assert::same([], (new Sasl($w, 30.0))->run(AuthMethod::Login, $long, Secret::of('pw'), 'auto')['warnings']);
});

dataset('run: a Wire failure inside the exchange names the AUTH command, not a response line', [
    'EOF after the credentials' => [['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$', '!eof'], Reason::ConnectionLost],
    'timeout on the first reply' => [['C: AUTH PLAIN', '!timeout'], Reason::Timeout],
    'the credential write fails' => [['C: AUTH PLAIN', 'S: 334 ', '!write-fail after=5'], Reason::ConnectionLost],
    'a stray 354' => [['C: AUTH PLAIN', 'S: 354 go'], Reason::Protocol],
], function (array $script, Reason $reason) use ($wire): void {
    [$w, , $log] = $wire($script);
    $e = Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never'), $reason);
    Assert::same('AUTH PLAIN', $e->command);
    Assert::same(Stage::Auth, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::true($e->retrySafe);
    Assert::false($e->connectionUsable);
    Assert::same($w->transcript(), $e->transcript);
});

test('run: the redaction window closes on every exit, so later lines are shown again', function () use ($wire): void {
    [$w, , $log] = $wire(['C: AUTH PLAIN', '!timeout', 'C: QUIT']);
    Assert::throws(SmtpException::class, fn () => (new Sasl($w, 30.0))->run(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never'));
    $w->writeLine('QUIT', 5.0);
    Assert::same('C: QUIT', $log[\count($log) - 1]);
});

test('run: the replies carry the enhancedAdvertised mark it was given', function () use ($wire, $plain): void {
    [$w] = $wire(['C: AUTH PLAIN ' . $plain('a', 'b'), 'S: 535 5.7.8 bad']);
    $reply = (new Sasl($w, 30.0, false))->run(AuthMethod::Plain, 'a', Secret::of('b'), 'auto')['reply'];
    Assert::same('5.7.8', $reply->enhanced);
    Assert::false($reply->enhancedAdvertised);
});
