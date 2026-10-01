<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * Encoder::qp (§6.6) as properties; the rule-by-rule vectors are in tests/vectors/Rfc2045QpTest.
 * Every output goes through the strict QpDecoder oracle, which enforces RFC 2045 §6.7 rules
 * 1-5 (upper-case hex, literal ranges, no trailing SP or TAB, CRLF only, 76 characters).
 */

/** The QP-output checks beyond the decoder: RFC 2049 §3 line starts, whole characters, no "=_". */
$assertQp = static function (string $in, string $qp): void {
    Assert::bytes($in, QpDecoder::decode($qp), 'decode(qp(x)) === x');
    Assert::notContains('=_', $qp, 'the boundary prefix never occurs (§6.5)');
    foreach (\explode("\r\n", $qp) as $i => $line) {
        Assert::false(\str_starts_with($line, '.'), "line {$i} starts with a dot");
        Assert::false(\str_starts_with($line, 'From '), "line {$i} starts with \"From \"");
    }
};

test('qp property: random UTF-8 text with CRLF lines, trailing whitespace, dots and "From "', function () use ($assertQp): void {
    Prop::forAll(
        function (Prop $r): string {
            $lines = [];
            for ($i = $r->int(0, 12); $i > 0; $i--) {
                $lines[] = match ($r->int(1, 8)) {
                    1 => '.' . $r->utf8(0, 5),
                    2 => 'From ' . $r->utf8(0, 5),
                    3 => $r->utf8(0, 40) . $r->from(" \t", 1, 4),
                    4 => $r->from('a.= F', 60, 200),
                    5 => '',
                    default => $r->utf8(0, 120),
                };
            }
            return \implode("\r\n", $lines);
        },
        function (string $text) use ($assertQp): void {
            $qp = Encoder::qp($text);
            $assertQp($text, $qp);
            Assert::same([], QpDecoder::splitCharacters($qp), 'no soft break splits a UTF-8 sequence');
            Assert::same(\substr_count($text, "\r\n"), \substr_count(\str_replace("=\r\n", '', $qp), "\r\n"), 'hard breaks are kept 1:1');
        },
    );
});

test('qp property: arbitrary bytes, bare CR and LF included, round-trip', function () use ($assertQp): void {
    Prop::forAll(
        fn (Prop $r): string => $r->chance(50) ? $r->bytes(0, 300) : $r->from("\r\n. \t=Fromx\x00\xFF", 0, 300),
        function (string $bytes) use ($assertQp): void {
            $assertQp($bytes, Encoder::qp($bytes));
        },
    );
});

test('qp: long lines of every length from 70 to 160 wrap at 76 with the "=" counted', function () use ($assertQp): void {
    foreach (['a', 'é', '=', ' ', "\u{1F600}"] as $unit) {
        for ($n = 70; $n <= 160; $n++) {
            $text = \str_repeat('x', $n % 7) . \str_repeat($unit, \intdiv($n, \strlen($unit) === 1 ? 1 : 3));
            $qp = Encoder::qp($text);
            $assertQp($text, $qp);
            Assert::same([], QpDecoder::splitCharacters($qp));
        }
    }
});
