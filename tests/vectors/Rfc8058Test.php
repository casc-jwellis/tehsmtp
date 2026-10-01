<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;
use Tehsmtp\Message;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * RFC 8058 signing rules (§7.4, message item 2.26): a one-click message (it has
 * List-Unsubscribe-Post) must carry a valid DKIM signature whose h= includes BOTH List-Unsubscribe
 * and List-Unsubscribe-Post (RFC 8058 §3.1, §4). Each signer checks this for itself before
 * signing and throws ConfigException otherwise, so a misconfigured signer fails before anything
 * is sent. List-* is signed by default but never oversigned by default (M14).
 *
 * The URI rules of listUnsubscribe() (https required for one-click, no ">" or ",") belong to the
 * Message tests; the end-to-end case here runs once Message is there.
 */

$oneClick = "List-Unsubscribe: <https://news.example.com/u/0f3a9c>, <mailto:unsubscribe@news.example.com>\r\n"
    . "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n";

test('RFC 8058 §4: the default signer lists List-Unsubscribe and List-Unsubscribe-Post in h=, and the oracle verifies', function () use ($oneClick): void {
    $headers = DkimKit::HEADERS . $oneClick;
    foreach (\array_filter([DkimKit::rsa(), \extension_loaded('sodium') ? DkimKit::ed25519() : null]) as $dkim) {
        $field = DkimKit::sign($dkim, $headers, DkimKit::BODY);
        $h = \explode(':', DkimKit::tag($field, 'h'));
        Assert::same([1, 1], [\count(\array_keys($h, 'list-unsubscribe', true)), \count(\array_keys($h, 'list-unsubscribe-post', true))],
            "{$dkim->algorithm}: each listed once (signed, not oversigned)");
        Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . DkimKit::BODY, DkimKit::keys($dkim)), $dkim->algorithm);
    }
});

dataset('RFC 8058 §4: a changed List-Unsubscribe or List-Unsubscribe-Post breaks the signature', [
    'another URI' => ['0f3a9c', '0f3a9d'],
    'another post argument' => ['List-Unsubscribe=One-Click', 'List-Unsubscribe=One-Klick'],
    'a URI dropped' => [', <mailto:unsubscribe@news.example.com>', ''],
], function (string $search, string $replace) use ($oneClick): void {
    $dkim = DkimKit::rsa();
    $headers = DkimKit::HEADERS . $oneClick;
    $field = DkimKit::sign($dkim, $headers, DkimKit::BODY);
    $changed = \str_replace($search, $replace, $headers);
    Assert::notSame($headers, $changed);
    Assert::false(DkimVerifier::allValid($field . $changed . "\r\n" . DkimKit::BODY, DkimKit::keys($dkim)));
});

test('RFC 8058: List-* is not oversigned by default; oversign: can add it', function () use ($oneClick): void {
    $headers = DkimKit::HEADERS . $oneClick;
    $added = "List-Unsubscribe: <https://evil.example/u>\r\n";
    $default = DkimKit::rsa();
    $field = DkimKit::sign($default, $headers, DkimKit::BODY);
    Assert::true(DkimVerifier::allValid($field . $added . $headers . "\r\n" . DkimKit::BODY, DkimKit::keys($default)),
        'default: a List-Unsubscribe added on top leaves the bottom one signed');

    $strict = DkimKit::rsa(oversign: [...Dkim::OVERSIGN_SET, 'List-Unsubscribe', 'List-Unsubscribe-Post']);
    $field = DkimKit::sign($strict, $headers, DkimKit::BODY);
    Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . DkimKit::BODY, DkimKit::keys($strict)));
    Assert::false(DkimVerifier::allValid($field . $added . $headers . "\r\n" . DkimKit::BODY, DkimKit::keys($strict)),
        'oversigned: an added field breaks it');
});

dataset('RFC 8058 §4: a signer whose h= would miss either field refuses a one-click message (ConfigException)', [
    'headers: without list-unsubscribe-post' => [['headers' => ['from', 'to', 'subject', 'list-unsubscribe']], ''],
    'headers: without list-unsubscribe' => [['headers' => ['from', 'to', 'subject', 'list-unsubscribe-post']], ''],
    'headers: without either' => [['headers' => ['from', 'to', 'subject']], ''],
    'field names in another case' => [['headers' => ['from', 'list-unsubscribe']], 'upper'],
    'the Post field alone' => [['headers' => ['from', 'list-unsubscribe-post']], 'post only'],
], function (array $options, string $variant) use ($oneClick): void {
    $fields = match ($variant) {
        'upper' => \strtoupper($oneClick),
        'post only' => "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        default => $oneClick,
    };
    $dkim = DkimKit::rsa(...$options);
    $e = Assert::throws(ConfigException::class, fn () => DkimKit::sign($dkim, DkimKit::HEADERS . $fields, DkimKit::BODY), null,
        'signer d=example.com; s=rsa does not sign List-Unsubscribe/List-Unsubscribe-Post');
    Assert::contains('RFC 8058 §4', $e->getMessage());
    Assert::same(null, $e->extension);
});

test('RFC 8058: the rule applies only to one-click messages; List-Unsubscribe alone (RFC 2369) needs no signature', function (): void {
    $dkim = DkimKit::rsa(headers: ['from', 'to', 'subject']);
    $headers = DkimKit::HEADERS . "List-Unsubscribe: <mailto:unsubscribe@news.example.com>\r\n";
    $field = DkimKit::sign($dkim, $headers, DkimKit::BODY);
    Assert::notContains('list-unsubscribe', DkimKit::tag($field, 'h'));
    Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . DkimKit::BODY, DkimKit::keys($dkim)));
});

test('RFC 8058: every signer checks for itself; a compliant second signer does not excuse the first', function () use ($oneClick): void {
    $headers = DkimKit::HEADERS . $oneClick;
    $good = DkimKit::rsa();
    $bad = Dkim::rsa('example.com', 'other', DkimKit::fixture('rsa2048.pem'), headers: ['from', 'to']);
    Assert::true(\is_string(DkimKit::sign($good, $headers, DkimKit::BODY)));
    Assert::throws(ConfigException::class, fn () => DkimKit::sign($bad, $headers, DkimKit::BODY), null, 'signer d=example.com; s=other');
});

test('RFC 8058 end to end: listUnsubscribe(oneClick: true) renders both fields, and the default signer covers both', function (): void {
    if (!\class_exists(Message::class) || !\method_exists(Message::class, 'listUnsubscribe') || !\method_exists(Message::class, 'toString')) {
        skip('Message (src/Message.php) is not there yet');
    }
    $eml = (new Message(new SeededRandom('rfc8058')))
        ->from('News <news@example.com>')
        ->to('ann@example.org')
        ->subject('September news')
        ->listUnsubscribe(['https://news.example.com/u/0f3a9c', 'mailto:unsubscribe@news.example.com'], oneClick: true)
        ->text("Hello.\n")
        ->toString(new FixedClock(), new SeededRandom('rfc8058-renderer'));
    $end = \strpos($eml, "\r\n\r\n");
    $headers = \substr($eml, 0, $end + 2);
    $body = \substr($eml, $end + 4);
    Assert::matches('/^List-Unsubscribe: <https:\/\/news\.example\.com\/u\/0f3a9c>/m', $headers);
    Assert::contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", $headers);
    $dkim = DkimKit::rsa();
    $field = DkimKit::sign($dkim, $headers, $body);
    $h = \explode(':', DkimKit::tag($field, 'h'));
    Assert::true(\in_array('list-unsubscribe', $h, true) && \in_array('list-unsubscribe-post', $h, true), 'both in h=');
    Assert::true(DkimVerifier::allValid($field . $eml, DkimKit::keys($dkim)));
    Assert::throws(ConfigException::class, fn () => DkimKit::sign(DkimKit::rsa(headers: ['from', 'to', 'subject']), $headers, $body), null, 'RFC 8058');
});
