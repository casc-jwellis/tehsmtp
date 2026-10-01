<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DkimCanon;

require_once __DIR__ . '/../Dkim/DkimKit.php';

/*
 * DkimCanon (§7.2, §7.3): header canonicalisation, and the streaming body canonicaliser in both
 * modes against the independent oracle (DkimVerifier, whole-string), including the
 * chunk-invariance harness (§9.4): every split point for small bodies, random splits with ''
 * chunks for large ones, and 65536*k-byte bodies.
 */

/** The library's digest when $body is pushed as $chunks. */
$digest = static function (bool $relaxed, iterable $chunks): string {
    $canon = new DkimCanon($relaxed);
    foreach ($chunks as $chunk) {
        $canon->push($chunk);
    }
    return \base64_encode($canon->digest());
};

/** The oracle's digest of the whole body. */
$oracle = static fn (bool $relaxed, string $body): string
    => \base64_encode(\hash('sha256', DkimVerifier::canonicalBody($body, $relaxed ? 'relaxed' : 'simple'), true));

/** Bodies that exercise every rule and every place a chunk boundary can fall. */
$corpus = [
    'empty' => '',
    'one CRLF' => "\r\n",
    'CRLF runs only' => "\r\n\r\n\r\n",
    'no final CRLF' => 'abc',
    'final CRLF' => "abc\r\n",
    'trailing empty lines' => "abc\r\n\r\n\r\n",
    'trailing blank lines' => "abc\r\n \r\n\t\r\n  \t \r\n",
    'blank lines only' => " \r\n\t\r\n",
    'spaces only, no CRLF' => '   ',
    'internal empty lines kept' => "a\r\n\r\n\r\nb\r\n",
    'leading WSP run' => " \t a\r\n",
    'inner WSP runs' => "a \t  b\t\tc\r\n",
    'trailing WSP' => "a  \r\nb\t\r\n",
    'trailing WSP, no CRLF' => 'a b  ',
    'bare CR' => "a\rb\r\n",
    'bare LF' => "a\nb\r\n",
    'CR CR LF' => "a\r\r\nb",
    'final bare CR' => "abc\r",
    'final CR after WSP' => "abc \r",
    'CR after CRLFs' => "a\r\n\r\n\r",
    'LF CR' => "a\n\rb\r\n",
    'dots and From' => ".\r\n..\r\nFrom x\r\n",
    '8-bit bytes' => "caf\xC3\xA9 \xFF\x00\r\n",
];

dataset('DkimCanon body: equals the oracle', (static function () use ($corpus): \Generator {
    foreach ($corpus as $name => $body) {
        yield "{$name}, simple" => [false, $body];
        yield "{$name}, relaxed" => [true, $body];
    }
})(), function (bool $relaxed, string $body) use ($digest, $oracle): void {
    Assert::same($oracle($relaxed, $body), $digest($relaxed, [$body]));
});

dataset('DkimCanon body: known canonical forms', [
    'empty, simple (RFC 6376 §3.4.3)' => [false, '', "\r\n"],
    'empty, relaxed (§3.4.4)' => [true, '', ''],
    'no final CRLF gets one, simple' => [false, 'abc', "abc\r\n"],
    'no final CRLF gets one, relaxed' => [true, 'abc', "abc\r\n"],
    'trailing CRLF runs collapse, simple' => [false, "abc\r\n\r\n\r\n", "abc\r\n"],
    'a line of spaces is not empty in simple' => [false, "a\r\n \r\n", "a\r\n \r\n"],
    'a line of spaces is empty in relaxed' => [true, "a\r\n \r\n", "a\r\n"],
    'leading WSP run becomes one SP and is kept' => [true, " \t x \t y \t\r\n", " x y\r\n"],
    'all blank body is empty, relaxed' => [true, " \r\n\t\r\n", ''],
    'a lone CR is content' => [true, "a \r b\r\n", "a \r b\r\n"],
    'a final CR is content' => [false, "a\r", "a\r\r\n"],
], function (bool $relaxed, string $body, string $canonical) use ($digest): void {
    Assert::same(\base64_encode(\hash('sha256', $canonical, true)), $digest($relaxed, [$body]));
    Assert::same($canonical, DkimVerifier::canonicalBody($body, $relaxed ? 'relaxed' : 'simple'), 'the oracle agrees');
});

dataset('DkimCanon body: every split point gives the same digest (with an empty chunk at the split)', (static function () use ($corpus): \Generator {
    foreach ($corpus as $name => $body) {
        yield "{$name}, simple" => [false, $body];
        yield "{$name}, relaxed" => [true, $body];
    }
})(), function (bool $relaxed, string $body) use ($digest): void {
    $whole = $digest($relaxed, [$body]);
    foreach (Prop::everySplit($body) as $at => $chunks) {
        Assert::same($whole, $digest($relaxed, $chunks), "split at {$at}");
    }
    Assert::same($whole, $digest($relaxed, $body === '' ? [] : \str_split($body)), 'byte by byte');
});

test('DkimCanon body (property): random bodies in random chunks with "" chunks equal the oracle', function () use ($digest, $oracle): void {
    Prop::forAll(
        static fn (Prop $p): array => [
            $p->chance(50),
            $p->from(" \t\r\n\r\n\r\nab.", 0, 120) . ($p->chance(20) ? $p->bytes(0, 8) : ''),
            $p->next(),
        ],
        static function (array $case) use ($digest, $oracle): void {
            [$relaxed, $body, $seed] = $case;
            $chunks = (new Prop((string) $seed))->split($body, 7, 20);
            Assert::same($oracle($relaxed, $body), $digest($relaxed, $chunks), 'chunks: ' . Assert::export($chunks));
        },
        400,
    );
});

dataset('DkimCanon body: 65536*k-byte bodies, fed as 64 KiB chunks and at random splits', (static function (): \Generator {
    foreach ([1, 2, 3] as $k) {
        $size = 65536 * $k;
        $line = "a line  with\tspace \r\n";
        $plain = \str_repeat($line, \intdiv($size, \strlen($line)));
        $plain .= \str_repeat('z', $size - \strlen($plain) - 2) . "\r\n";
        $boundary = $k === 1 ? 65000 : 65535;   // the last byte of the first 64 KiB chunk (or near it, for k = 1)
        $variants = [
            'plain' => $plain,
            'CR and LF on either side of a chunk boundary' => \substr_replace($plain, "\r\n", $boundary, 2),
            'a WSP run across a chunk boundary' => \substr_replace($plain, \str_repeat(" \t", 8), $boundary - 7, 16),
            'CRLF runs at the end' => \substr_replace($plain, " \r\n\r\n\r\n", -7),
        ];
        foreach ($variants as $name => $body) {
            foreach ([false, true] as $relaxed) {
                yield "k={$k}, {$name}, " . ($relaxed ? 'relaxed' : 'simple') => [$relaxed, $body, $size];
            }
        }
    }
})(), function (bool $relaxed, string $body, int $size) use ($digest, $oracle): void {
    Assert::same($size, \strlen($body));
    $expected = $oracle($relaxed, $body);
    Assert::same($expected, $digest($relaxed, \str_split($body, 65536)), '64 KiB chunks');
    $rng = new Prop('dkim-canon-large-' . \strlen($body));
    $chunks = [];
    for ($at = 0; $at < \strlen($body); $at += $n) {
        $n = $rng->int(1, 70000);
        $chunks[] = \substr($body, $at, $n);
        if ($rng->chance(20)) {
            $chunks[] = '';
        }
    }
    Assert::same($expected, $digest($relaxed, $chunks), 'random chunks with empty ones');
});

test('DkimCanon body: long runs (1 MiB of one token, of spaces, of CRLFs) canonicalise without a PCRE failure', function () use ($digest, $oracle): void {
    foreach (['x' => \str_repeat('x', 1 << 20), 'spaces' => 'a' . \str_repeat(' ', 1 << 20) . "b\r\n", 'CRLFs' => 'a' . \str_repeat("\r\n", 1 << 19) . 'b'] as $name => $body) {
        foreach ([false, true] as $relaxed) {
            Assert::same($oracle($relaxed, $body), $digest($relaxed, [$body]), $name);
        }
    }
});

test('DkimCanon: push() after digest() and a second digest() are library bugs', function (): void {
    $canon = new DkimCanon(true);
    $canon->push("x\r\n");
    Assert::same(32, \strlen($canon->digest()), 'a raw SHA-256');
    Assert::throws(\LogicException::class, fn () => $canon->push('y'), null, 'after digest');
    Assert::throws(\LogicException::class, fn () => $canon->digest(), null, 'already');
});

dataset('DkimCanon::header relaxed (RFC 6376 §3.4.2)', [
    'lower-cases the name only' => ["SUBJect: AbC", 'subject:AbC'],
    'deletes WSP around the colon' => ["B \t:\t Y", 'b:Y'],
    'unfolds, and the WSP around the fold becomes one SP' => ["X-A: one \r\n\t two\r\n  three", 'x-a:one two three'],
    'collapses inner runs' => ["X-A: a \t\t b", 'x-a:a b'],
    'deletes trailing WSP' => ["X-A: a \t", 'x-a:a'],
    'an empty value' => ['X-A:', 'x-a:'],
    'a value of WSP only' => ["X-A: \t ", 'x-a:'],
    'keeps other bytes' => ["X-A: caf\xC3\xA9 \"q\" (c)", "x-a:caf\xC3\xA9 \"q\" (c)"],
    'only the first colon separates' => ['Date: Fri, 11 Jul 2003 21:00:37', 'date:Fri, 11 Jul 2003 21:00:37'],
    'non-ASCII letters in a value are not lower-cased' => ["X-A: \xC3\x84B", "x-a:\xC3\x84B"],
], function (string $field, string $canonical): void {
    Assert::same($canonical, DkimCanon::header($field, true));
    Assert::same($canonical, DkimVerifier::canonicalHeader($field, 'relaxed'), 'the oracle agrees');
});

test('DkimCanon::header simple (§3.4.1) returns the field byte for byte', function (): void {
    $field = "SUBJect :  AbC \r\n\t folded  ";
    Assert::bytes($field, DkimCanon::header($field, false));
});

test('DkimCanon::header (property): relaxed agrees with the oracle on random fields', function (): void {
    Prop::forAll(
        static function (Prop $p): string {
            $field = $p->pick(['From', 'SUBJECT', 'x-Y', 'Content-Type']) . $p->from(" \t", 0, 2) . ':';
            for ($i = $p->int(0, 5); $i > 0; $i--) {
                $field .= $p->from(" \t", 0, 3) . $p->ascii(0, 12) . ($p->chance(30) ? "\r\n" . $p->from(" \t", 1, 3) : '');
            }
            return $field;
        },
        static fn (string $field): bool => DkimCanon::header($field, true) === DkimVerifier::canonicalHeader($field, 'relaxed'),
        500,
    );
});

test('DkimCanon::header: a field without a colon is a library bug', function (): void {
    Assert::throws(\LogicException::class, fn () => DkimCanon::header('no colon here', true));
});
