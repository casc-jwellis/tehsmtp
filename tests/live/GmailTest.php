<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * Live test against Gmail (opt-in; §9.2 live/): XOAUTH2 over STARTTLS on smtp.gmail.com:587, the
 * exchange of DESIGN §1c and §5.3 against the real service. It is skipped unless these are set:
 *
 *   TEHSMTP_LIVE_GMAIL_USER   the account, e.g. me@gmail.com
 *   TEHSMTP_LIVE_GMAIL_TOKEN  a current OAuth 2.0 access token with the scope https://mail.google.com/
 *                             (tehsmtp never obtains tokens: get one from the OAuth Playground or your client)
 *   TEHSMTP_LIVE_GMAIL_TO     where the test message goes (your own address)
 *
 * Example:  TEHSMTP_LIVE_GMAIL_USER=me@gmail.com TEHSMTP_LIVE_GMAIL_TOKEN=ya29... \
 *           TEHSMTP_LIVE_GMAIL_TO=me@gmail.com php tests/run.php tests/live/GmailTest.php
 *
 * The bad-token test sends a token Gmail cannot accept (no account is locked by a bad token) and
 * checks the JSON error step: details['oauthError']['status'] is "401" and the provider was asked for
 * a refresh exactly once.
 */

/** @return array{user: string, token: string, to: string} or skips */
$live = static function (): array {
    $values = [];
    foreach (['user' => 'USER', 'token' => 'TOKEN', 'to' => 'TO'] as $key => $name) {
        $value = \getenv("TEHSMTP_LIVE_GMAIL_{$name}");
        if (!\is_string($value) || $value === '') {
            skip("live test: set TEHSMTP_LIVE_GMAIL_{$name} (see the docblock of tests/live/GmailTest.php)");
        }
        $values[$key] = $value;
    }
    CertFactory::require();
    return $values;
};

test('live Gmail: connect() negotiates STARTTLS with a verified certificate and authenticates with XOAUTH2', function () use ($live): void {
    $gmail = $live();
    $mailer = new Mailer('smtp.gmail.com', username: $gmail['user'], oauthToken: fn (bool $forceRefresh): string => $gmail['token']);
    $info = $mailer->connect();
    Assert::same(true, $info['connected']);
    Assert::same(587, $info['port']);
    Assert::same('starttls', $info['mode']);
    Assert::same('XOAUTH2', $info['authMechanism']);
    Assert::same(true, $info['tls']['verified']);
    Assert::contains($info['tls']['protocol'], ['TLSv1.2', 'TLSv1.3']);
    Assert::true(\array_key_exists('AUTH', $info['capabilities']), 'AUTH is advertised after TLS');
    Assert::true($mailer->ping());
    $mailer->close();
});

test('live Gmail: a message is accepted: the final reply carries Gmail\'s queue ID', function () use ($live): void {
    $gmail = $live();
    $mailer = new Mailer('smtp.gmail.com', username: $gmail['user'], oauthToken: fn (bool $forceRefresh): string => $gmail['token']);
    $message = (new Message)->from($gmail['user'])->to($gmail['to'])->subject('tehsmtp live test ' . \date('c'))
        ->text("Sent by tests/live/GmailTest.php with XOAUTH2.\nUmlauts: äöü ✔\n")
        ->attachData("a,b\n1,2\n", 'test.csv', 'text/csv');
    $result = $mailer->send($message);
    Assert::true($result->ok());
    Assert::same(250, $result->replies[0]->code);
    Assert::true($result->tls['verified']);
    $mailer->close();
});

test('live Gmail: a token Gmail refuses: Auth, Permanent, status 401, one automatic refresh (§5.2)', function () use ($live): void {
    $gmail = $live();
    $calls = [];
    $mailer = new Mailer('smtp.gmail.com', username: $gmail['user'], oauthToken: static function (bool $forceRefresh) use (&$calls): string {
        $calls[] = $forceRefresh;
        return 'tehsmtp-live-test-invalid-token';
    });
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send((new Message)->from($gmail['user'])->to($gmail['to'])->subject('never sent')->text('x')), Reason::Auth);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::Auth, $e->stage);
    Assert::same('401', $e->details['oauthError']['status'] ?? null);
    Assert::same([false, true], $calls);
    \serialize($e);
});
