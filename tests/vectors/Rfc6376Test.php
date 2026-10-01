<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Dkim;
use Tehsmtp\DkimCanon;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * RFC 6376 vectors: the canonicalisation examples of §3.4.5 (numbered §3.4.6 in RFC 4871) for
 * both algorithms, headers and body; the empty-body hashes of §3.4.3 and §3.4.4; a trailing line
 * of spaces under simple versus relaxed; and the §3.7 header hash input. Each result is checked
 * against the RFC's text AND the independent oracle (DkimVerifier), and the example message is
 * signed under all four c= combinations and verified by the oracle.
 */

/**
 * §3.4.5 Example 1, the bracketed notation decoded ("<SP>", "<HTAB>", "<CRLF>"; the other
 * whitespace in the RFC is only for clarity). The header section is followed by the body.
 */
$exampleHeader = "A: X\r\n"
    . "B : Y\t\r\n"
    . "\tZ  \r\n";
$exampleBody = " C \r\n"
    . "D \t E\r\n"
    . "\r\n"
    . "\r\n";

/** The fields of a header section as the signer parses them (§7.1). */
$fields = static fn (string $section): array => DkimKit::bound(DkimKit::rsa(), fn (): array => \array_column(self::fields($section), 1));

$bodyHash = static function (string $body, bool $relaxed): string {
    $canon = new DkimCanon($relaxed);
    $canon->push($body);
    return \base64_encode($canon->digest());
};

dataset('RFC 6376 §3.4.5: header canonicalisation of Example 1', [
    'Example 1 (relaxed)' => [true, "a:X\r\nb:Y Z\r\n"],
    'Example 2 (simple)' => [false, "A: X\r\nB : Y\t\r\n\tZ  \r\n"],
], function (bool $relaxed, string $expected) use ($fields, $exampleHeader): void {
    $canonical = '';
    $oracle = '';
    foreach ($fields($exampleHeader) as $field) {
        $canonical .= DkimCanon::header($field, $relaxed) . "\r\n";
        $oracle .= DkimVerifier::canonicalHeader($field, $relaxed ? 'relaxed' : 'simple') . "\r\n";
    }
    Assert::bytes($expected, $canonical);
    Assert::bytes($expected, $oracle, 'the oracle agrees');
});

dataset('RFC 6376 §3.4.5: body canonicalisation of Example 1', [
    'Example 1 (relaxed)' => [true, " C\r\nD E\r\n"],
    'Examples 2 and 3 (simple)' => [false, " C \r\nD \t E\r\n"],
], function (bool $relaxed, string $expected) use ($bodyHash, $exampleBody): void {
    Assert::bytes($expected, DkimVerifier::canonicalBody($exampleBody, $relaxed ? 'relaxed' : 'simple'), 'the oracle');
    $digest = \base64_encode(\hash('sha256', $expected, true));
    Assert::same($digest, $bodyHash($exampleBody, $relaxed));
    foreach (Prop::everySplit($exampleBody) as $at => $chunks) {
        $canon = new DkimCanon($relaxed);
        foreach ($chunks as $chunk) {
            $canon->push($chunk);
        }
        Assert::same($digest, \base64_encode($canon->digest()), "split at {$at}");
    }
});

dataset('RFC 6376 §3.4.3, §3.4.4: the empty-body hashes', [
    'simple, empty body' => [false, '', 'frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=', 'uoq1oCgLlTqpdDX/iUbLy7J1Wic='],
    'relaxed, empty body' => [true, '', '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', '2jmj7l5rSw0yVb/vlWAYkK/YBwk='],
    'simple, only empty lines' => [false, "\r\n\r\n\r\n", 'frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=', 'uoq1oCgLlTqpdDX/iUbLy7J1Wic='],
    'relaxed, only blank lines' => [true, "\r\n \r\n\t \r\n", '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', '2jmj7l5rSw0yVb/vlWAYkK/YBwk='],
], function (bool $relaxed, string $body, string $sha256, string $sha1) use ($bodyHash): void {
    Assert::same($sha256, $bodyHash($body, $relaxed));
    $canonical = DkimVerifier::canonicalBody($body, $relaxed ? 'relaxed' : 'simple');
    Assert::same($sha256, \base64_encode(\hash('sha256', $canonical, true)), 'the oracle');
    Assert::same($sha1, \base64_encode(\hash('sha1', $canonical, true)), "the RFC's SHA-1 value confirms the canonical form " . Assert::export($canonical));
});

test('RFC 6376 §3.4.3 vs §3.4.4: a trailing line of spaces is kept by simple and dropped by relaxed', function () use ($bodyHash): void {
    $body = "Hi.\r\n   \r\n";
    Assert::same(\base64_encode(\hash('sha256', "Hi.\r\n   \r\n", true)), $bodyHash($body, false), 'simple: not an empty line');
    Assert::same(\base64_encode(\hash('sha256', "Hi.\r\n", true)), $bodyHash($body, true), 'relaxed: an empty line once its WSP is gone');
    Assert::notSame($bodyHash($body, false), $bodyHash("Hi.\r\n", false));
    Assert::same($bodyHash($body, true), $bodyHash("Hi.\r\n", true));

    // The same distinction in signatures: removing the line breaks only the simple one.
    $headers = "From: joe@football.example.com\r\nSubject: spaces\r\n";
    foreach (['simple' => false, 'relaxed' => true] as $c => $survives) {
        $dkim = DkimKit::rsa(canonicalization: "relaxed/{$c}");
        $field = DkimKit::sign($dkim, $headers, $body);
        Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . $body, DkimKit::keys($dkim)), "{$c}: as signed");
        Assert::same($survives, DkimVerifier::allValid($field . $headers . "\r\nHi.\r\n", DkimKit::keys($dkim)), "{$c}: line removed");
    }
});

test('RFC 6376 §3.7: the header hash input is each selected field with CRLF, then the signature field without one', function (): void {
    $dkim = DkimKit::rsa();
    $section = "From: Joe <joe@football.example.com>\r\nSubject:  Is dinner\r\n ready? \r\n";
    $input = DkimKit::bound($dkim, fn (): string => self::hashInput(self::fields($section), ['subject', 'from', 'to'], "DKIM-Signature: v=1;\r\n\th=subject:from:to; b=", true));
    Assert::bytes("subject:Is dinner ready?\r\nfrom:Joe <joe@football.example.com>\r\ndkim-signature:v=1; h=subject:from:to; b=", $input,
        'relaxed, in h= order; the absent To contributes nothing, not even CRLF');
    $simple = DkimKit::bound($dkim, fn (): string => self::hashInput(self::fields($section), ['subject'], 'DKIM-Signature: b=', false));
    Assert::bytes("Subject:  Is dinner\r\n ready? \r\nDKIM-Signature: b=", $simple, 'simple: byte for byte');
});

dataset('RFC 6376: the §3.4.5 message signed under each c= verifies with the oracle, and survives only what its algorithms allow', [
    'relaxed/relaxed' => ['relaxed/relaxed', true, true],
    'relaxed/simple' => ['relaxed/simple', true, false],
    'simple/relaxed' => ['simple/relaxed', false, true],
    'simple/simple' => ['simple/simple', false, false],
], function (string $c, bool $relaxedHeader, bool $relaxedBody) use ($exampleHeader, $exampleBody): void {
    $headers = "From: joe@football.example.com\r\n" . $exampleHeader;
    $dkim = Dkim::rsa('football.example.com', 'test', DkimKit::fixture('rfc8463-rsa.pem'), canonicalization: $c, headers: ['from', 'a', 'b']);
    $keys = DkimKit::keys($dkim);
    $field = DkimKit::sign($dkim, $headers, $exampleBody);
    Assert::same('from:a:b:from', DkimKit::tag($field, 'h'));
    Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . $exampleBody, $keys));

    // Example 1's canonical forms, sent instead of the original: equivalent under relaxed only.
    $relaxedFields = "From: joe@football.example.com\r\na:X\r\nb:Y Z\r\n";
    Assert::same($relaxedHeader, DkimVerifier::allValid($field . $relaxedFields . "\r\n" . $exampleBody, $keys), 'relaxed header form');
    Assert::same($relaxedBody, DkimVerifier::allValid($field . $headers . "\r\n" . " C\r\nD E\r\n", $keys), 'relaxed body form');
    Assert::true(DkimVerifier::allValid($field . $headers . "\r\n" . " C \r\nD \t E\r\n", $keys), 'the simple body form (trailing empty lines dropped) verifies under both');
});
