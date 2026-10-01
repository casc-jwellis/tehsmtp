<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Reason;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;

/*
 * LOGIN (draft-murchison-sasl-login): the draft's example exchange, answered by step number
 * whatever the prompts say (research items 113-118, P26).
 */

const LOGIN_DRAFT_EHLO = ['AUTH LOGIN', 'ENHANCEDSTATUSCODES'];

test('LOGIN: the draft\'s example ("User Name\0", "Password\0" prompts)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH LOGIN', 'S: 334 VXNlciBOYW1lAA==', 'C: dGlt', 'S: 334 UGFzc3dvcmQA',
        'C: dGFuc3RhYWZ0YW5zdGFhZg==', 'S: 235 2.7.0 Authentication successful'], LOGIN_DRAFT_EHLO);
    $s->auth(AuthMethod::Login, 'tim', Secret::of('tanstaaftanstaaf'), 'auto');
    Assert::true($s->authenticated());
    $io->assertDone();
});

dataset('LOGIN: the prompt text never matters, only the step', [
    'the common "Username:"/"Password:"' => ['VXNlcm5hbWU6', 'UGFzc3dvcmQ6'],
    'swapped prompts' => ['UGFzc3dvcmQ6', 'VXNlcm5hbWU6'],
    'localised' => [\base64_encode('Benutzername:'), \base64_encode('Passwort:')],
    'empty prompts' => ['', ''],
], function (string $first, string $second): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH LOGIN', "S: 334 {$first}", 'C: dGlt', "S: 334 {$second}", 'C: dGFuc3RhYWZ0YW5zdGFhZg==',
        'S: 235 ok'], LOGIN_DRAFT_EHLO);
    $s->auth(AuthMethod::Login, 'tim', Secret::of('tanstaaftanstaaf'), 'auto');
    $io->assertDone();
});

test('LOGIN: never an initial response, whatever authInitialResponse says (research item 116)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: dGlt', 'S: 334 UGFzc3dvcmQ6', 'C: cHc=', 'S: 235 ok'], LOGIN_DRAFT_EHLO);
    $s->auth(AuthMethod::Login, 'tim', Secret::of('pw'), 'always');
    $io->assertDone();
});

test('LOGIN: a third challenge is cancelled with "*" and fails (research item 117)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: dGlt', 'S: 334 UGFzc3dvcmQ6', 'C: cHc=',
        'S: 334 RG9tYWluOg==', 'C: *', 'S: 501 5.7.0 cancelled'], LOGIN_DRAFT_EHLO);
    Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Login, 'tim', Secret::of('pw'), 'auto'), Reason::Auth);
    $io->assertDone();
});
