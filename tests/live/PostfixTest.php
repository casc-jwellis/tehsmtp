<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Outcome;
use Tehsmtp\Tls;

/*
 * Live test against a local Postfix (opt-in; §9.2 live/): a real MTA's EHLO, pipelining, SIZE,
 * ENHANCEDSTATUSCODES, recipient verdicts and queue IDs. Skipped unless TEHSMTP_LIVE_POSTFIX_HOST
 * is set. Variables:
 *
 *   TEHSMTP_LIVE_POSTFIX_HOST      e.g. 127.0.0.1
 *   TEHSMTP_LIVE_POSTFIX_PORT      default 25
 *   TEHSMTP_LIVE_POSTFIX_TLS       none | opportunistic (default) | starttls | implicit
 *   TEHSMTP_LIVE_POSTFIX_CAFILE    the CA file for starttls or implicit, when not in the platform store
 *   TEHSMTP_LIVE_POSTFIX_FROM      envelope sender, default tehsmtp@localhost.example (must be acceptable)
 *   TEHSMTP_LIVE_POSTFIX_TO        a recipient the server accepts (a local user or an alias)
 *   TEHSMTP_LIVE_POSTFIX_BAD       optional: a recipient the server rejects with a 5yz at RCPT
 *                                  (e.g. nosuchuser@<a local domain> under local_recipient_maps)
 *
 * Example:  TEHSMTP_LIVE_POSTFIX_HOST=127.0.0.1 TEHSMTP_LIVE_POSTFIX_TO=root@localhost \
 *           php tests/run.php tests/live/PostfixTest.php
 *
 * The suite's own fake server can stand in for Postfix to exercise these tests: start a
 * ServerProcess (tests/support/ServerProcess.php) and point HOST and PORT at it.
 */

/** @return array{host: string, port: int, tls: Tls, caFile: ?string, from: string, to: string, bad: ?string} or skips */
$live = static function (): array {
    $host = \getenv('TEHSMTP_LIVE_POSTFIX_HOST');
    $to = \getenv('TEHSMTP_LIVE_POSTFIX_TO');
    if (!\is_string($host) || $host === '' || !\is_string($to) || $to === '') {
        skip('live test: set TEHSMTP_LIVE_POSTFIX_HOST and TEHSMTP_LIVE_POSTFIX_TO (see the docblock of tests/live/PostfixTest.php)');
    }
    $port = \getenv('TEHSMTP_LIVE_POSTFIX_PORT');
    $tls = \Tehsmtp\Tls::from(\getenv('TEHSMTP_LIVE_POSTFIX_TLS') ?: 'opportunistic');
    if ($tls !== Tls::None) {
        CertFactory::require();
    }
    return [
        'host' => $host, 'port' => \is_string($port) && $port !== '' ? (int) $port : 25, 'tls' => $tls,
        'caFile' => \getenv('TEHSMTP_LIVE_POSTFIX_CAFILE') ?: null,
        'from' => \getenv('TEHSMTP_LIVE_POSTFIX_FROM') ?: 'tehsmtp@localhost.example', 'to' => $to,
        'bad' => \getenv('TEHSMTP_LIVE_POSTFIX_BAD') ?: null,
    ];
};

/** A Mailer for the configured server; $options are Mailer named arguments. */
$mailer = static function (array $live, array $options = []): Mailer {
    return new Mailer(...($options + ['host' => $live['host'], 'port' => $live['port'], 'tls' => $live['tls'], 'caFile' => $live['caFile'],
        'allowUnusualPort' => true]));
};

test('live Postfix: connect() shows the server identity and the extensions Postfix really advertises', function () use ($live, $mailer): void {
    $server = $live();
    $info = $mailer($server)->connect();
    Assert::same(true, $info['connected']);
    Assert::true($info['server'] !== '', 'the EHLO greeting line: ' . $info['server']);
    foreach (['PIPELINING', '8BITMIME'] as $keyword) {
        Assert::true(\array_key_exists($keyword, $info['capabilities']), "Postfix advertises {$keyword}: " . \implode(' ', \array_keys($info['capabilities'])));
    }
    if ($server['tls'] === Tls::None) {
        Assert::same([], $info['tls']);
    }
});

test('live Postfix: a message is queued and the final reply names the queue ID', function () use ($live, $mailer): void {
    $server = $live();
    $client = $mailer($server);
    $result = $client->send((new Message)->from($server['from'])->to($server['to'])->subject('tehsmtp live test ' . \date('c'))
        ->text("Sent by tests/live/PostfixTest.php.\nA line with a dot next:\n.\nUmlauts: äöü ✔\n"));
    Assert::true($result->ok());
    Assert::matches('/queued as [0-9A-Za-z]+/i', (string) $result->replies[0]);
    $client->close();
});

test('live Postfix: HTML, an inline image and an attachment go through', function () use ($live, $mailer): void {
    $server = $live();
    $client = $mailer($server);
    $message = (new Message)->from($server['from'])->to($server['to'])->subject('tehsmtp live test with parts ' . \date('c'));
    $logo = $message->embedData(\file_get_contents(__DIR__ . '/../../examples/assets/logo.png'), 'logo.png', 'image/png');
    $message->html("<p>Hello <img src=\"{$logo}\" alt=\"logo\"></p>")->text('Hello')
        ->attach(__DIR__ . '/../../examples/assets/invoice-1042.pdf');
    $result = $client->send($message);
    Assert::true($result->ok());
    Assert::same([], \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'cid-')), 'the image is referenced');
    $client->close();
});

test('live Postfix: one good and one bad recipient: the bad one is Permanent, the good one delivered, pipelined or not', function () use ($live, $mailer): void {
    $server = $live();
    if ($server['bad'] === null) {
        skip('set TEHSMTP_LIVE_POSTFIX_BAD to a recipient the server rejects at RCPT');
    }
    $seen = [];
    foreach ([true, false] as $pipelining) {
        $client = $mailer($server, ['pipelining' => $pipelining]);
        $result = $client->send((new Message)->from($server['from'])->to($server['to'], $server['bad'])->subject('tehsmtp live test, one bad recipient')->text('x'));
        Assert::same(1, \count($result->accepted()));
        Assert::same(1, \count($result->rejected()));
        Assert::same($server['bad'], $result->rejected()[0]->address->email);
        Assert::same(Outcome::Permanent, $result->for($server['bad'])->outcome);
        $seen[(int) $pipelining] = [$result->rejected()[0]->reply->code, $result->rejected()[0]->reply->enhanced];
        $client->close();
    }
    Assert::same($seen[1], $seen[0], 'pipelining never changes the outcome (§3.7)');
});

test('live Postfix: several messages on one connection (RSET after idle, no reconnect unless the server closes)', function () use ($live, $mailer): void {
    $server = $live();
    $client = $mailer($server);
    foreach ([1, 2, 3] as $n) {
        Assert::true($client->send((new Message)->from($server['from'])->to($server['to'])->subject("tehsmtp live test batch {$n}")->text("n={$n}"))->ok());
    }
    Assert::true($client->ping());
    $client->close();
    $client->close();   // idempotent
});
