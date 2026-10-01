<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;

require_once __DIR__ . '/DkimKit.php';

/*
 * Signing (§7.1, §7.4-§7.6): the template and its folding, the h= list (bottom-up selection,
 * oversigning, custom lists), what each canonicalisation tolerates, signatures from every signer
 * type verified by the independent oracle, and mutation: changing any byte of a signed field or
 * of the body must make the oracle fail, while unsigned fields stay free to change.
 */

/** Every signer configuration worth covering, each taking more named options; Ed25519 ones skip without ext-sodium. */
$signers = static function (): \Generator {
    foreach (['relaxed/relaxed', 'relaxed/simple', 'simple/relaxed', 'simple/simple'] as $c) {
        yield "rsa-2048 {$c}" => static fn (mixed ...$options): Dkim => DkimKit::rsa(...['canonicalization' => $c, ...$options]);
        yield "ed25519 {$c}" => static fn (mixed ...$options): Dkim => DkimKit::ed25519(...['canonicalization' => $c, ...$options]);
    }
    yield 'rsa-1024 relaxed/relaxed' => static fn (mixed ...$options): Dkim => DkimKit::rsa('rsa1024.pem', ...$options);
};

/** Replaces the byte at $at by one that no canonicalisation treats as equivalent. */
$flip = static fn (string $s, int $at): string => \substr_replace($s, \strtolower($s[$at]) === 'x' ? 'Y' : 'X', $at, 1);

test('Signing: the template has the fixed tag order, folds at 78, and ends in "b=" followed by the value (§7.5)', function (): void {
    $field = DkimKit::sign(DkimKit::rsa(), DkimKit::HEADERS, DkimKit::BODY);
    $template = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=rsa;\r\n"
        . "\tt=1767323045; h=from:subject:date:to:message-id:mime-version:content-type:\r\n"
        . "\tcontent-transfer-encoding:from:sender:reply-to:subject:date:to:cc:message-id:\r\n"
        . "\tin-reply-to:references:mime-version:content-type:content-transfer-encoding;\r\n"
        . "\tbh=" . \base64_encode(\hash('sha256', DkimVerifier::canonicalBody(DkimKit::BODY, 'relaxed'), true)) . '; b=';
    Assert::bytes($template, \substr($field, 0, \strlen($template)));
    $b = \substr($field, \strlen($template));
    Assert::matches('~\A[A-Za-z0-9+/]+(?:\r\n\t[A-Za-z0-9+/]+)*=*\r\n\z~', $b, 'the b= value, folded with CRLF + TAB, then CRLF');
    Assert::same(256, \strlen((string) \base64_decode(DkimKit::tag($field, 'b'), true)), 'a 2048-bit RSA signature');
});

dataset('Signing: every line of the field is at most 78 characters, continuations start with TAB, and no l=, i=, q= or z=', $signers(), function (\Closure $make): void {
    $field = DkimKit::sign($make(expireAfter: 604800), DkimKit::HEADERS, DkimKit::BODY);
    Assert::true(\str_ends_with($field, "\r\n"));
    $lines = \explode("\r\n", \substr($field, 0, -2));
    foreach ($lines as $i => $line) {
        Assert::true(\strlen($line) <= 78, "line {$i} is " . \strlen($line) . ' characters');
        if ($i > 0) {
            Assert::same("\t", $line[0], "line {$i} is a continuation");
        }
    }
    $tags = \array_keys(DkimVerifier::parseTags(\substr($field, \strlen('DKIM-Signature:'), -2)));
    Assert::same(['v', 'a', 'c', 'd', 's', 't', 'x', 'h', 'bh', 'b'], $tags);
});

test('Signing: a long d= or s= stays on its own line, and the field still verifies', function (): void {
    $label = \str_repeat('d', 63);
    $dkim = Dkim::rsa("{$label}.{$label}.example", \str_repeat('s', 63), DkimKit::fixture('rsa2048.pem'));
    $message = DkimKit::signed($dkim, DkimKit::HEADERS, DkimKit::BODY);
    Assert::contains("\r\n\td={$label}.{$label}.example;\r\n", $message);
    Assert::true(DkimVerifier::allValid($message, DkimKit::keys($dkim)));
});

dataset('Signing: the oracle verifies the signature (header and body canonicalisation both ways)', $signers(), function (\Closure $make): void {
    $dkim = $make();
    Assert::true(DkimVerifier::allValid(DkimKit::signed($dkim, DkimKit::HEADERS, DkimKit::BODY), DkimKit::keys($dkim)));
    Assert::true(DkimVerifier::allValid(DkimKit::signed($dkim, DkimKit::HEADERS, ''), DkimKit::keys($dkim)), 'empty body');
});

test('Signing (property): random header sections and bodies verify under every canonicalisation', function (): void {
    $dkims = [];
    foreach (['relaxed/relaxed', 'relaxed/simple', 'simple/relaxed', 'simple/simple'] as $c) {
        $dkims[] = DkimKit::rsa(canonicalization: $c, headers: ['from', 'to', 'subject', 'x-a']);
    }
    Prop::forAll(
        static function (Prop $p): array {
            $headers = 'From: ' . $p->ascii(1, 20) . "\r\n";
            for ($i = $p->int(0, 8); $i > 0; $i--) {
                $headers .= $p->pick(['To', 'Subject', 'X-A', 'x-a', 'X-Other', 'SUBJECT']) . $p->from(" \t", 0, 1) . ':';
                for ($j = $p->int(1, 3); $j > 0; $j--) {
                    $headers .= $p->from(" \t", 0, 2) . $p->ascii(1, 15) . ($p->chance(25) ? "\r\n" . $p->from(" \t", 1, 2) : '');
                }
                $headers .= "\r\n";
            }
            return [$p->int(0, 3), $headers, $p->from("ab \t\r\n\r\n.", 0, 80)];
        },
        static fn (array $case): bool => DkimVerifier::allValid(DkimKit::signed($dkims[$case[0]], $case[1], $case[2]), DkimKit::keys($dkims[$case[0]])),
        120,
    );
});

dataset('Signing (mutation): changing any byte of a signed field or of the body fails the oracle; unsigned fields may change', (static function () use ($signers): \Generator {
    foreach ($signers() as $name => $make) {
        if (!\str_starts_with($name, 'rsa-1024')) {
            yield $name => [$make];
        }
    }
})(), function (\Closure $make) use ($flip): void {
    $dkim = $make();
    $keys = DkimKit::keys($dkim);
    $field = DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY);
    $message = $field . DkimKit::HEADERS . "\r\n" . DkimKit::BODY;
    Assert::true(DkimVerifier::allValid($message, $keys));
    $signed = \explode(':', DkimKit::tag($field, 'h'));
    $offset = \strlen($field);
    foreach (DkimVerifier::headerFields(DkimKit::HEADERS) as $header) {
        $name = \strtolower(\strstr($header, ':', true));
        $isSigned = \in_array($name, $signed, true);
        // A signed field's final CRLF too; an unsigned field's CRLF would merge the next (signed) field into it.
        for ($i = 0, $n = \strlen($header) + ($isSigned ? 2 : 0); $i < $n; $i++) {
            $valid = DkimVerifier::allValid($flip($message, $offset + $i), $keys);
            Assert::same(!$isSigned, $valid, "byte {$i} of the {$name} field");
        }
        $offset += \strlen($header) + 2;
    }
    $bodyStart = \strlen($message) - \strlen(DkimKit::BODY);
    for ($i = $bodyStart; $i < \strlen($message); $i++) {
        Assert::false(DkimVerifier::allValid($flip($message, $i), $keys), 'body byte ' . ($i - $bodyStart));
    }
    Assert::false(DkimVerifier::allValid($message . 'x', $keys), 'appended body text');
});

test('Signing: relaxed header canonicalisation survives refolding and case changes; simple does not', function (): void {
    $refold = static fn (string $m): string => \str_replace(["Subject: Hello there\r\n", "From: Ann"], ["subject:\tHello\r\n  there \r\n", 'FROM :  Ann'], $m);
    foreach (['relaxed/simple' => true, 'simple/simple' => false] as $c => $survives) {
        $dkim = DkimKit::rsa(canonicalization: $c);
        $message = DkimKit::signed($dkim, DkimKit::HEADERS, DkimKit::BODY);
        Assert::same($survives, DkimVerifier::allValid($refold($message), DkimKit::keys($dkim)), $c);
    }
});

test('Signing: relaxed body canonicalisation survives WSP changes and extra trailing lines; simple only the latter', function (): void {
    foreach (['simple/relaxed' => [true, true], 'simple/simple' => [false, true]] as $c => [$wsp, $trailing]) {
        $dkim = DkimKit::rsa(canonicalization: $c);
        $message = DkimKit::signed($dkim, DkimKit::HEADERS, DkimKit::BODY);
        Assert::same($wsp, DkimVerifier::allValid(\str_replace('the plan  is', "the \tplan is ", $message), DkimKit::keys($dkim)), "{$c}: WSP");
        Assert::same($trailing, DkimVerifier::allValid($message . "\r\n\r\n", DkimKit::keys($dkim)), "{$c}: trailing empty lines");
    }
});

test('Signing: repeated fields are selected bottom-up (RFC 6376 §5.4.2)', function (): void {
    $dkim = DkimKit::rsa(headers: ['from', 'x-a']);
    $headers = "From: a@example.com\r\nX-A: first\r\nX-B: other\r\nX-A: second\r\n";
    $field = DkimKit::sign($dkim, $headers, '');
    Assert::same('from:x-a:x-a:from', DkimKit::tag($field, 'h'), 'each occurrence listed; from oversigned');
    $input = DkimKit::bound($dkim, fn (): string => self::hashInput(self::fields($headers), ['x-a', 'x-a'], 'DKIM-Signature: b=', true));
    Assert::bytes("x-a:second\r\nx-a:first\r\ndkim-signature:b=", $input, 'the bottom instance first');
    $keys = DkimKit::keys($dkim);
    Assert::true(DkimVerifier::allValid($field . $headers . "\r\n", $keys));
    $swapped = "From: a@example.com\r\nX-A: second\r\nX-B: other\r\nX-A: first\r\n";
    Assert::false(DkimVerifier::allValid($field . $swapped . "\r\n", $keys), 'reordering the instances breaks it');
});

test('Signing: oversigned names block added fields; List-* is not oversigned by default', function (): void {
    $dkim = DkimKit::rsa();
    $keys = DkimKit::keys($dkim);
    $field = DkimKit::sign($dkim, DkimKit::HEADERS . "List-Id: <news.example.com>\r\n", DkimKit::BODY);
    $message = static fn (string $extra): string => $field . $extra . DkimKit::HEADERS . "List-Id: <news.example.com>\r\n\r\n" . DkimKit::BODY;
    Assert::true(DkimVerifier::allValid($message(''), $keys));
    Assert::contains(':list-id:', DkimKit::tag($field, 'h') . ':', 'a present List-Id is signed');
    foreach (["From: evil@example.net\r\n", "Subject: changed\r\n", "Sender: evil@example.net\r\n", "Reply-To: evil@example.net\r\n", "Cc: evil@example.net\r\n"] as $added) {
        Assert::false(DkimVerifier::allValid($message($added), $keys), 'adding ' . \trim($added));
    }
    foreach (["List-Id: <other.example>\r\n", "List-Unsubscribe: <https://x.example/u>\r\n", "Received: from relay\r\n", "X-Other: added\r\n"] as $added) {
        Assert::true(DkimVerifier::allValid($message($added), $keys), 'adding ' . \trim($added));
    }
});

test('Signing: custom headers: and oversign: lists are lower-cased and de-duplicated; oversign defaults to OVERSIGN_SET within headers', function (): void {
    $dkim = DkimKit::rsa(headers: ['From', 'SUBJECT', 'x-a', 'from', 'X-A']);
    $info = $dkim->__debugInfo();
    Assert::same(['from', 'subject', 'x-a'], $info['headers']);
    Assert::same(['from', 'subject'], $info['oversign']);
    Assert::same('from:subject:from:subject', DkimKit::tag(DkimKit::sign($dkim, DkimKit::HEADERS, ''), 'h'));

    $none = DkimKit::rsa(oversign: []);
    Assert::same('from:subject:date:to:message-id:mime-version:content-type:content-transfer-encoding',
        DkimKit::tag(DkimKit::sign($none, DkimKit::HEADERS, ''), 'h'), 'no oversigning at all');

    $lists = DkimKit::rsa(oversign: [...Dkim::OVERSIGN_SET, 'List-Unsubscribe']);
    Assert::contains(':list-unsubscribe', DkimKit::tag(DkimKit::sign($lists, DkimKit::HEADERS, ''), 'h'), 'List-* oversigning on request');
    Assert::same(Dkim::SIGN_SET, DkimKit::rsa()->__debugInfo()['headers']);
});

dataset('Signing: refused and invalid header-list entries are ConfigExceptions (§7.4)', [
    'headers without from' => [['headers' => ['to', 'subject']], 'must include "from"'],
    'dkim-signature in headers' => [['headers' => ['from', 'DKIM-Signature']], 'dkim-signature must not be signed'],
    'arc-seal in headers' => [['headers' => ['from', 'arc-seal']], 'arc-seal must not be signed'],
    'ARC-Message-Signature in oversign' => [['oversign' => ['from', 'ARC-Message-Signature']], 'arc-message-signature must not be signed'],
    'Authentication-Results in headers' => [['headers' => ['from', 'Authentication-Results']], 'authentication-results must not be signed'],
    'received in headers' => [['headers' => ['from', 'received']], 'received must not be signed'],
    'return-path in oversign' => [['oversign' => ['return-path']], 'return-path must not be signed'],
    'dkim-signature in oversign' => [['oversign' => ['DKIM-SIGNATURE']], 'dkim-signature must not be signed'],
    'Comments in headers' => [['headers' => ['from', 'Comments']], 'comments must not be signed'],
    'keywords in oversign' => [['oversign' => ['keywords']], 'keywords must not be signed'],
    'ARC-Authentication-Results in headers' => [['headers' => ['from', 'ARC-Authentication-Results']], 'arc-authentication-results must not be signed'],
    'a name with SP' => [['headers' => ['from', 'x y']], 'is not a header field name'],
    'a name with a colon' => [['headers' => ['from', 'x:y']], 'is not a header field name'],
    'an empty name' => [['headers' => ['from', '']], 'is not a header field name'],
    'a name with CRLF' => [['headers' => ['from', "x\r\ny"]], 'is not a header field name'],
    'a non-string entry' => [['headers' => ['from', 42]], 'expected a header field name, got int'],
    'oversign outside headers' => [['headers' => ['from', 'to'], 'oversign' => ['from', 'subject']], 'subject, which headers does not sign'],
], function (array $options, string $message): void {
    $e = Assert::throws(ConfigException::class, fn () => DkimKit::rsa(...$options), null, $message);
    Assert::same(null, $e->extension);
});

test('Signing: two signers each sign the unsigned header section; both verify once prepended (§7.1)', function (): void {
    DkimKit::needSodium();
    $rsa = DkimKit::rsa();
    $ed = DkimKit::ed25519();
    $first = DkimKit::sign($ed, DkimKit::HEADERS, DkimKit::BODY);
    $second = DkimKit::sign($rsa, DkimKit::HEADERS, DkimKit::BODY);
    $results = DkimVerifier::verify($first . $second . DkimKit::HEADERS . "\r\n" . DkimKit::BODY, DkimKit::keys($rsa, $ed));
    Assert::same([['ed25519-sha256', true], ['rsa-sha256', true]], \array_map(static fn (array $r): array => [$r['algorithm'], $r['ok']], $results));
});

test('Signing: RSA and Ed25519 signatures are deterministic (I10)', function (): void {
    Assert::same(DkimKit::sign(DkimKit::rsa(), DkimKit::HEADERS, DkimKit::BODY), DkimKit::sign(DkimKit::rsa(), DkimKit::HEADERS, DkimKit::BODY));
    if (\extension_loaded('sodium')) {
        Assert::same(DkimKit::sign(DkimKit::ed25519(), DkimKit::HEADERS, DkimKit::BODY), DkimKit::sign(DkimKit::ed25519(), DkimKit::HEADERS, DkimKit::BODY));
    }
});

dataset('Signing: t= outside 0..999999999999 (or an x= past it) is a ConfigException', [
    'negative' => [-1, null],
    'thirteen digits' => [1000000000000, null],
    'x= overflows' => [999999999000, 86400 * 7],
], function (int $time, ?int $expireAfter): void {
    $dkim = DkimKit::rsa(expireAfter: $expireAfter);
    Assert::throws(ConfigException::class, fn () => DkimKit::sign($dkim, DkimKit::HEADERS, '', $time), null, 't= and x= must be 0 to 999999999999');
});

test('Signing: t=0 and the largest t= are accepted', function (): void {
    $dkim = DkimKit::rsa();
    Assert::same('0', DkimKit::tag(DkimKit::sign($dkim, DkimKit::HEADERS, '', 0), 't'));
    Assert::same('999999999999', DkimKit::tag(DkimKit::sign($dkim, DkimKit::HEADERS, '', 999999999999), 't'));
});

dataset('Signing: a header section that is not CRLF-terminated fields is a library bug (\LogicException)', [
    'bare LF' => ["From: a@example.com\nTo: b@example.org\r\n"],
    'bare CR' => ["From: a@example.com\rX\r\n"],
    'no final CRLF' => ['From: a@example.com'],
    'a blank line' => ["From: a@example.com\r\n\r\nTo: b@example.org\r\n"],
    'a leading CRLF' => ["\r\nFrom: a@example.com\r\n"],
    'a continuation first' => [" folded\r\nFrom: a@example.com\r\n"],
    'a line without a colon' => ["From: a@example.com\r\nnot a field\r\n"],
    'no From field' => ["To: b@example.org\r\n"],
], function (string $headers): void {
    Assert::throws(\LogicException::class, fn () => DkimKit::sign(DkimKit::rsa(), $headers, ''), null, 'tehsmtp bug');
});
