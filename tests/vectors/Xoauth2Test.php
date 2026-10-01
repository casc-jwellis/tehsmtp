<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Reason;
use Tehsmtp\Sasl;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;

/*
 * XOAUTH2 vectors: Google's documented SMTP exchange (one step, and the JSON error step) and
 * Microsoft's two-step exchange, byte for byte (research items 119-127, §5.3).
 */

const XOAUTH2_GOOGLE_USER = 'someuser@example.com';
const XOAUTH2_GOOGLE_TOKEN = 'ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg';
const XOAUTH2_GOOGLE_RESPONSE = 'dXNlcj1zb21ldXNlckBleGFtcGxlLmNvbQFhdXRoPUJlYXJlciB5YTI5LnZGOWRmdDRxbVRjMk52YjNSbGNrQmhkSFJoZG1semRHRXVZMjl0Q2cBAQ==';
const XOAUTH2_GOOGLE_ERROR = 'eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiYmVhcmVyIG1hYyIsInNjb3BlIjoiaHR0cHM6Ly9tYWlsLmdvb2dsZS5jb20vIn0K';
const XOAUTH2_MS_USER = 'test@contoso.onmicrosoft.com';
const XOAUTH2_MS_TOKEN = 'EwBAAl3BAAUFFpUAo7J3Ve0bjLBWZWCclRC3EoAA';
const XOAUTH2_MS_RESPONSE = 'dXNlcj10ZXN0QGNvbnRvc28ub25taWNyb3NvZnQuY29tAWF1dGg9QmVhcmVyIEV3QkFBbDNCQUFVRkZwVUFvN0ozVmUwYmpMQldaV0NjbFJDM0VvQUEBAQ==';

const XOAUTH2_GOOGLE_EHLO = ['mx.google.com at your service, [172.31.135.47]', 'SIZE 35651584', '8BITMIME', 'AUTH LOGIN PLAIN XOAUTH XOAUTH2',
    'ENHANCEDSTATUSCODES', 'PIPELINING'];

test('XOAUTH2: the Google response vector', function (): void {
    Assert::same(XOAUTH2_GOOGLE_RESPONSE, Sasl::xoauth2(XOAUTH2_GOOGLE_USER, Secret::of(XOAUTH2_GOOGLE_TOKEN))->reveal());
    Assert::same("user=" . XOAUTH2_GOOGLE_USER . "\x01auth=Bearer " . XOAUTH2_GOOGLE_TOKEN . "\x01\x01", \base64_decode(XOAUTH2_GOOGLE_RESPONSE, true));
});

test('XOAUTH2: the Microsoft response vector', function (): void {
    Assert::same(XOAUTH2_MS_RESPONSE, Sasl::xoauth2(XOAUTH2_MS_USER, Secret::of(XOAUTH2_MS_TOKEN))->reveal());
});

test('XOAUTH2: Google\'s documented exchange, in one step (the initial response fits in 512 octets)', function (): void {
    [$s, $io, $log] = SessionHarness::ready(['C: AUTH XOAUTH2 ' . XOAUTH2_GOOGLE_RESPONSE, 'S: 235 2.7.0 Accepted'], XOAUTH2_GOOGLE_EHLO);
    Assert::same(['LOGIN', 'PLAIN', 'XOAUTH', 'XOAUTH2'], $s->caps()->authMechanisms());
    $s->auth(AuthMethod::XOAuth2, XOAUTH2_GOOGLE_USER, Secret::of(XOAUTH2_GOOGLE_TOKEN), 'auto');
    Assert::true($s->authenticated());
    Assert::same('C: AUTH XOAUTH2 [redacted]', $log[\count($log) - 2]);
    $io->assertDone();
});

test('XOAUTH2: Microsoft\'s documented two-step exchange ("334" with no text, then the response)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH XOAUTH2', 'S: 334', 'C: ' . XOAUTH2_MS_RESPONSE, 'S: 235 2.7.0 Authentication successful'],
        ['AUTH LOGIN XOAUTH2', 'ENHANCEDSTATUSCODES']);
    $s->auth(AuthMethod::XOAuth2, XOAUTH2_MS_USER, Secret::of(XOAUTH2_MS_TOKEN), 'never');
    Assert::true($s->authenticated());
    $io->assertDone();
});

test('XOAUTH2: a Microsoft-size token takes two steps under \'auto\' (research item 122)', function (): void {
    $token = \str_repeat('EwBAAl3BAAUFFpUAo7J3Ve0bjLBWZWCclRC3EoAA', 40);   // 1600 characters, typical for Entra
    $response = Sasl::xoauth2(XOAUTH2_MS_USER, Secret::of($token))->reveal();
    [$s, $io] = SessionHarness::ready(['C: AUTH XOAUTH2', 'S: 334 ', "C: {$response}", 'S: 235 2.7.0 ok'], ['AUTH XOAUTH2']);
    $s->auth(AuthMethod::XOAuth2, XOAUTH2_MS_USER, Secret::of($token), 'auto');
    Assert::true(\strlen($io->writes()[2]) > 512, 'the response line is not bound by 512 octets');
    $io->assertDone();
});

test('XOAUTH2: Google\'s error step: 334 <JSON>, an empty line, 535; the JSON reaches details (P25)', function (): void {
    Assert::same("{\"status\":\"401\",\"schemes\":\"bearer mac\",\"scope\":\"https://mail.google.com/\"}\n", \base64_decode(XOAUTH2_GOOGLE_ERROR, true));
    [$s, $io] = SessionHarness::ready(['C: AUTH XOAUTH2 ' . XOAUTH2_GOOGLE_RESPONSE, 'S: 334 ' . XOAUTH2_GOOGLE_ERROR, 'C: ',
        'S: 535-5.7.8 Username and Password not accepted. Learn more at', 'S: 535 5.7.8 https://support.google.com/mail/?p=BadCredentials'],
        XOAUTH2_GOOGLE_EHLO);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::XOAuth2, XOAUTH2_GOOGLE_USER, Secret::of(XOAUTH2_GOOGLE_TOKEN), 'auto'),
        Reason::Auth);
    Assert::same(['status' => '401', 'schemes' => 'bearer mac', 'scope' => 'https://mail.google.com/'], $e->details['oauthError']);
    Assert::same('5.7.8', $e->reply?->enhanced);
    Assert::same("\r\n", $io->writes()[2], 'an empty line, never "*"');
    Assert::true($e->connectionUsable, 'the one refresh may follow on this session');
    $io->assertDone();
});
