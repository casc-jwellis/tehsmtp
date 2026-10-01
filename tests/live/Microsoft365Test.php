<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Message;

/*
 * Live test against Microsoft 365 / Exchange Online (opt-in; §9.2 live/): XOAUTH2 over STARTTLS on
 * smtp.office365.com:587, where the access token is a long JWT. A one-step "AUTH XOAUTH2 <token>" line
 * over 512 octets is not allowed (RFC 4954 §4), so with authInitialResponse 'auto' tehsmtp uses the
 * two-step form Microsoft documents: "AUTH XOAUTH2", an empty 334, then the response line. Skipped
 * unless these are set:
 *
 *   TEHSMTP_LIVE_M365_USER    the mailbox that sends, e.g. me@contoso.onmicrosoft.com (SMTP AUTH must be enabled for it)
 *   TEHSMTP_LIVE_M365_TOKEN   a current OAuth 2.0 access token for the scope https://outlook.office.com/SMTP.Send
 *   TEHSMTP_LIVE_M365_TO      where the test message goes
 *
 * Example:  TEHSMTP_LIVE_M365_USER=... TEHSMTP_LIVE_M365_TOKEN=eyJ0... TEHSMTP_LIVE_M365_TO=... \
 *           php tests/run.php tests/live/Microsoft365Test.php
 */

/** @return array{user: string, token: string, to: string} or skips */
$live = static function (): array {
    $values = [];
    foreach (['user' => 'USER', 'token' => 'TOKEN', 'to' => 'TO'] as $key => $name) {
        $value = \getenv("TEHSMTP_LIVE_M365_{$name}");
        if (!\is_string($value) || $value === '') {
            skip("live test: set TEHSMTP_LIVE_M365_{$name} (see the docblock of tests/live/Microsoft365Test.php)");
        }
        $values[$key] = $value;
    }
    CertFactory::require();
    return $values;
};

dataset('live Microsoft 365: XOAUTH2 works in the one-step and the two-step form; a JWT-size token takes two steps under auto (§5.3)', [
    'authInitialResponse auto' => ['auto'],
    'authInitialResponse never (always two steps)' => ['never'],
], function (string $mode) use ($live): void {
    $m365 = $live();
    $log = [];
    $mailer = new Mailer('smtp.office365.com', username: $m365['user'], oauthToken: fn (bool $forceRefresh): string => $m365['token'],
        authInitialResponse: $mode, logger: static function (string $line) use (&$log): void {
            $log[] = $line;
        });
    $info = $mailer->connect();
    Assert::same('XOAUTH2', $info['authMechanism']);
    Assert::same(true, $info['tls']['verified']);
    $text = \implode("\n", $log);
    Assert::false(\str_contains($text, $m365['token']), 'the token is never logged');
    if ($mode === 'never' || \strlen($m365['token']) > 400) {
        Assert::true(\in_array('C: AUTH XOAUTH2', $log, true), 'two steps: the AUTH line carries no credentials');
    }
    $mailer->close();
});

test('live Microsoft 365: a message is accepted over XOAUTH2', function () use ($live): void {
    $m365 = $live();
    $mailer = new Mailer('smtp.office365.com', username: $m365['user'], oauthToken: fn (bool $forceRefresh): string => $m365['token']);
    $result = $mailer->send((new Message)->from($m365['user'])->to($m365['to'])->subject('tehsmtp live test ' . \date('c'))
        ->text("Sent by tests/live/Microsoft365Test.php.\nUmlauts: äöü ✔\n"));
    Assert::true($result->ok());
    Assert::true($result->tls['verified']);
    $mailer->close();
});
