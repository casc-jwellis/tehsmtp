<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\State;

/*
 * Session::hello (§3.3): the EHLO reply table, the HELO fallback (D29: EHLO 500 or 502 only, only
 * when allowHelo, the same identity), and capabilities built from the RAW reply texts (§3.4).
 */

/** A Greeted session whose script continues with $script. */
$greeted = static function (array $script, array $options = []): array {
    [$s, $io, $log] = SessionHarness::session(\array_merge(SessionHarness::greeting(), $script), $options);
    SessionHarness::open($s);
    return [$s, $io, $log];
};

test('hello: 250 builds the capabilities of epoch 0 from the raw texts and leaves the session Ready', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S| 250-mx.test Hello \x1B[31m\r\n', 'S: 250-PIPELINING', 'S: 250-SIZE 35882577',
        'S: 250-AUTH=LOGIN', 'S: 250-auth plain login', 'S: 250 8BITMIME']);
    $caps = $s->hello('client.test', false);
    Assert::same(State::Ready, $s->state());
    Assert::same($caps, $s->caps());
    Assert::same(0, $caps->epoch());
    Assert::false($caps->tls());
    Assert::true($caps->has('PIPELINING'));
    Assert::same(35882577, $caps->sizeLimit());
    Assert::same(['LOGIN', 'PLAIN'], $caps->authMechanisms());
    Assert::same('mx.test Hello \x1B[31m', $caps->server(), 'line 1 is sanitised display text only');
    $io->assertDone();
});

test('hello: the EHLO line and its reply use Timeouts->command', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 250 mx.test'], ['timeouts' => new \Tehsmtp\Timeouts(command: 17.0)]);
    $s->hello('client.test', false);
    Assert::true(\abs($io->reads()[1][1] - 17.0) < 0.01);
});

test('hello: a bare "250" EHLO reply is valid and gives no extensions', function () use ($greeted): void {
    [$s] = $greeted(['C: EHLO client.test', 'S: 250']);
    $caps = $s->hello('client.test', false);
    Assert::same([], $caps->authMechanisms());
    Assert::same('', $caps->server());
});

test('hello: a 12 KiB capability line reaches the parser untruncated (raw texts, §3.4)', function () use ($greeted): void {
    $long = 'X-LONG ' . \str_repeat('a', 12288);
    [$s] = $greeted(['C: EHLO client.test', 'S: 250-mx.test', "S: 250 {$long}"]);
    Assert::same([\str_repeat('a', 12288)], $s->hello('client.test', false)->params('X-LONG'));
});

dataset('hello: EHLO 500 or 502 with allowHelo falls back to HELO with the same identity', [
    '500' => ['500 5.5.2 unrecognized'], '502' => ['502 5.5.1 not implemented'],
], function (string $ehlo) use ($greeted): void {
    [$s, $io, $log] = $greeted(['C: EHLO [192.0.2.1]', "S: {$ehlo}", 'C: HELO [192.0.2.1]', 'S: 250 mx.test']);
    $caps = $s->hello('[192.0.2.1]', true);
    Assert::true($caps->viaHelo());
    Assert::same([], $caps->authMechanisms());
    Assert::false($caps->has('PIPELINING'));
    Assert::same(State::Ready, $s->state());
    $warnings = $s->takeWarnings();
    Assert::count(1, $warnings);
    Assert::matches('/\Ahelo-fallback: EHLO was refused \(50[02]\)/', $warnings[0]);
    Assert::same([], $s->takeWarnings(), 'taken once');
    $io->assertDone();
});

dataset('hello: EHLO 500 or 502 without allowHelo is QUIT, Capability, Permanent (D29: never with credentials or before TLS)', [
    '500' => ['500 5.5.2 unrecognized'], '502' => ['502 5.5.1 not implemented'],
], function (string $ehlo) use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', "S: {$ehlo}", 'C: QUIT', 'S: 221 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', false), Reason::Capability);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::Ehlo, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same('EHLO client.test', $e->command);
    Assert::contains('HELO fallback is not allowed', $e->getMessage());
    Assert::notContains('C: HELO client.test', $e->transcript);
    Assert::same(State::Closed, $s->state());
    $io->assertDone();
});

test('hello: EHLO 501 is QUIT, Rejected, Permanent with the "set helo:" hint', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 501 5.5.4 invalid domain', 'C: QUIT', 'S: 221 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same('EHLO identity rejected; set helo:', $e->details['hint']);
    Assert::same(501, $e->reply?->code);
    $io->assertDone();
});

dataset('hello: any other EHLO 5yz is QUIT, Rejected, Permanent, never a HELO fallback', [
    '503' => ['503'], '504' => ['504'], '530' => ['530'], '550' => ['550'], '552' => ['552'], '554' => ['554'],
], function (string $code) use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', "S: {$code} no", 'C: QUIT', 'S: 221 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::false($e->retrySafe);
    Assert::false(isset($e->details['hint']));
    $io->assertDone();
});

test('hello: EHLO 421 is Transient and closes without QUIT', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 421 4.3.2 shutting down']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::true($e->retrySafe);
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('hello: any other EHLO 4yz is QUIT, then Rejected, Transient', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 450 4.7.1 try later', 'C: QUIT', 'S: 221 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(State::Closed, $s->state());
    $io->assertDone();
});

dataset('hello: any other EHLO 2yz is a Protocol error and Broken, with no QUIT', [
    'a second 220' => ['220 mx.test ESMTP'], 'a 251' => ['251 ok'], 'a 221' => ['221 bye'],
], function (string $reply) use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', "S: {$reply}"]);
    Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Protocol);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('hello: HELO replies other than 250 follow the EHLO table with no further fallback', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 502 no', 'C: HELO client.test', 'S: 502 no either', 'C: QUIT', 'S: 221 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::Helo, $e->stage);
    Assert::same('HELO client.test', $e->command);
    $io->assertDone();

    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 500 no', 'C: HELO client.test', 'S: 421 bye']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Rejected);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();

    [$s, $io] = $greeted(['C: EHLO client.test', 'S: 500 no', 'C: HELO client.test', 'S: 251 odd']);
    Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Protocol);
    $io->assertDone();
});

test('hello: HELO gets the quiescence check: unsolicited bytes after the EHLO reply are a Protocol error', function () use ($greeted): void {
    [$s, $io] = $greeted(['C: EHLO client.test', 'S| 502 no\r\n250 injected\r\n']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Protocol);
    Assert::same(Stage::Idle, $e->stage);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('hello: bytes already buffered after the greeting are never read as the EHLO reply', function (): void {
    [$s, $io] = SessionHarness::session(['S| 220 mx.test\r\n250 early\r\n']);
    SessionHarness::open($s);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', true), Reason::Protocol);
    Assert::contains('before EHLO', $e->getMessage());
    Assert::same([], $io->writes(), 'EHLO was never written');
    Assert::same(State::Broken, $s->state());
});

test('hello: capabilities that exceed the caps are a Protocol error, with the transcript attached', function () use ($greeted): void {
    $lines = ['C: EHLO client.test'];
    for ($i = 0; $i < 256; $i++) {
        $lines[] = "S: 250-K{$i}";
    }
    $lines[] = 'S: 250 LAST';
    [$s] = $greeted($lines);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', false), Reason::Protocol);
    Assert::same(State::Broken, $s->state());
    Assert::count(50, $e->transcript);
});

test('hello: an EHLO timeout is Timeout, Transient, retrySafe, and Broken', function () use ($greeted): void {
    [$s] = $greeted(['C: EHLO client.test', '!timeout']);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello('client.test', false), Reason::Timeout);
    Assert::same(Stage::Ehlo, $e->stage);
    Assert::same('EHLO client.test', $e->command);
    Assert::true($e->retrySafe);
    Assert::same(State::Broken, $s->state());
});

test('hello: an identity that is not one printable token is a library bug (I3)', function () use ($greeted): void {
    [$s, $io] = $greeted([]);
    foreach (['', 'two words', "a\r\nMAIL FROM:<x>", \str_repeat('a', 256), "caf\xC3\xA9.test"] as $name) {
        Assert::throws(\LogicException::class, fn () => $s->hello($name, true));
    }
    Assert::same(State::Greeted, $s->state());
    Assert::same([], $io->writes());
});

test('hello: only Greeted or NeedEhlo sessions may send EHLO', function (): void {
    [$s] = SessionHarness::ready([]);
    Assert::throws(\LogicException::class, fn () => $s->hello('client.test', true));
    [$s] = SessionHarness::session([]);
    Assert::throws(\LogicException::class, fn () => $s->hello('client.test', true));
});
