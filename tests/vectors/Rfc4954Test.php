<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;
use Tehsmtp\State;

/*
 * RFC 4954 (SMTP AUTH) as the exchanges of its §4 and §9 look on the wire, and the §6 reply codes.
 * tehsmtp never sends an authzid, so the §9 examples appear with the RFC's server lines and an
 * empty-authzid client response.
 */

const RFC4954_EHLO = ['AUTH GSSAPI DIGEST-MD5 PLAIN', 'ENHANCEDSTATUSCODES'];

test('RFC 4954 §9: AUTH PLAIN with an initial response, then 235 2.7.0', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN AHRlc3QAMTIzNA==', 'S: 235 2.7.0 Authentication successful'], RFC4954_EHLO);
    $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'auto');
    Assert::true($s->authenticated());
    $io->assertDone();
});

test('RFC 4954 §9: AUTH PLAIN, an empty "334 " challenge, then the response on its own line', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN', 'S: 334 ', 'C: AHRlc3QAMTIzNA==', 'S: 235 2.7.0 Authentication successful'],
        RFC4954_EHLO);
    $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'never');
    $io->assertDone();
});

test('RFC 4954 §4: a mechanism the server did not list is never sent', function (): void {
    [$s, $io] = SessionHarness::ready([], RFC4954_EHLO);
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Login, 'test', Secret::of('1234'), 'auto'));
    Assert::count(1, $io->writes());
});

test('RFC 4954 §4: "*" cancels the exchange and the server answers 501', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN', 'S: 334 bm90IGVtcHR5', 'C: *', 'S: 501 5.7.0 Authentication cancelled'],
        RFC4954_EHLO);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'never'), Reason::Protocol);
    Assert::same(501, $e->reply?->code);
    $io->assertDone();
});

test('RFC 4954 §4: an AUTH line that would exceed 512 octets goes in two steps', function (): void {
    $password = \str_repeat('x', 400);
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN', 'S: 334 ', 'C: ' . \base64_encode("\0test\0{$password}"), 'S: 235 ok'], RFC4954_EHLO);
    $s->auth(AuthMethod::Plain, 'test', Secret::of($password), 'auto');
    Assert::true(\strlen($io->writes()[2]) > 512, 'response lines are not bound by 512 octets');
    $io->assertDone();
});

test('RFC 4954 §4: no AUTH after a successful AUTH (the server would answer 503)', function (): void {
    [$s] = SessionHarness::ready(['C: AUTH PLAIN AHRlc3QAMTIzNA==', 'S: 235 ok'], RFC4954_EHLO);
    $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'auto');
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'auto'));
});

dataset('RFC 4954 §6: the reply codes', [
    '432 4.7.12 password transition' => ['432 4.7.12 A password transition is needed', Reason::Auth, Outcome::Transient],
    '454 4.7.0 temporary failure' => ['454 4.7.0 Temporary authentication failure', Reason::Auth, Outcome::Transient],
    '534 5.7.9 too weak' => ['534 5.7.9 Authentication mechanism is too weak', Reason::Auth, Outcome::Permanent],
    '535 5.7.8 invalid' => ['535 5.7.8 Authentication credentials invalid', Reason::Auth, Outcome::Permanent],
    '530 5.7.0 required' => ['530 5.7.0 Authentication required', Reason::Auth, Outcome::Permanent],
    '538 5.7.11 encryption' => ['538 5.7.11 Encryption required for requested authentication mechanism', Reason::Auth, Outcome::Permanent],
    '500 5.5.6 too long' => ['500 5.5.6 Authentication Exchange line is too long', Reason::Auth, Outcome::Permanent],
    '504 5.5.4 unrecognised' => ['504 5.5.4 Unrecognized authentication type', Reason::Capability, Outcome::Permanent],
], function (string $reply, Reason $reason, Outcome $outcome): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN AHRlc3QAMTIzNA==', "S: {$reply}"], RFC4954_EHLO);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Plain, 'test', Secret::of('1234'), 'auto'), $reason);
    Assert::same($outcome, $e->outcome);
    Assert::same(\substr($reply, 4, \strpos($reply, ' ', 4) - 4), $e->reply?->enhanced);
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});
