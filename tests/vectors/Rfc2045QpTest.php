<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 2045 §6.7 quoted-printable, rule by rule, plus the RFC 2049 §3 "." and "From " rules
 * (§6.6). Every output is also decoded by the independent QpDecoder, which enforces the rules.
 */

$a = static fn (int $n): string => \str_repeat('a', $n);

test('RFC 2045 §6.7 (oracle): the soft-break example decodes to one line', function (): void {
    Assert::same(
        "Now's the time for all folk to come to the aid of their country.",
        QpDecoder::decode("Now's the time =\r\nfor all folk to come=\r\n to the aid of their country."),
    );
});

dataset('RFC 2045 §6.7 (oracle): malformed QP is rejected', [
    'lower-case hex' => ['=c3=a9'],
    'bare =' => ['a=b'],
    'line of 77' => [\str_repeat('a', 77)],
    'trailing space' => ["a \r\nb"],
    'trailing TAB at the end' => ["a\t"],
    'literal 8-bit octet' => ["caf\xE9"],
    'bare LF' => ["a\nb"],
    'soft break at the end of the data' => ['abc='],
], function (string $qp): void {
    Assert::throws(\UnexpectedValueException::class, fn () => QpDecoder::decode($qp));
});

$vectors = static fn () => [
    // rule 1: general 8-bit representation, upper-case hex
    'rule 1: non-ASCII' => ['é', '=C3=A9'],
    'rule 1: upper-case hex' => ["\xAB\xCD\xEF", '=AB=CD=EF'],
    'rule 1: "=" is always =3D' => ['a=b', 'a=3Db'],
    'rule 1: NUL and DEL' => ["\x00\x7F", '=00=7F'],
    // rule 2: literal representation
    'rule 2: printable ASCII is literal' => ['Hello, world! <a@b> [x] {y} ~^_`|', 'Hello, world! <a@b> [x] {y} ~^_`|'],
    'rule 2: empty' => ['', ''],
    // rule 3: white space
    'rule 3: inner SP and TAB are literal' => ["a b\tc", "a b\tc"],
    'rule 3: SP before a hard break' => ["trailing \r\nnext", "trailing=20\r\nnext"],
    'rule 3: TAB before a hard break' => ["tab\t\r\nnext", "tab=09\r\nnext"],
    'rule 3: SP at the end of the input' => ['end ', 'end=20'],
    'rule 3: TAB at the end of the input' => ["end\t", 'end=09'],
    'rule 3: only the last one of a run is encoded' => ['a   ', 'a  =20'],
    'rule 3: a line of spaces' => ["   \r\nx", "  =20\r\nx"],
    // rule 4: line breaks
    'rule 4: CRLF is a hard break and none is added' => ["a\r\nb\r\n", "a\r\nb\r\n"],
    'rule 4: empty lines' => ["\r\n\r\n", "\r\n\r\n"],
    'rule 4: a bare LF is data' => ["a\nb", 'a=0Ab'],
    'rule 4: a bare CR is data' => ["a\rb", 'a=0Db'],
    'rule 4: CR before CRLF' => ["a\r\r\nb", "a=0D\r\nb"],
];

dataset('RFC 2045 §6.7 rules 1-4', $vectors(), function (string $in, string $expected): void {
    Assert::bytes($expected, Encoder::qp($in));
    Assert::bytes($in, QpDecoder::decode($expected));
});

dataset('RFC 2045 §6.7 rule 5: lines of at most 76 characters, "=" included', [
    '76 literal characters stay one line' => [$a(76), $a(76)],
    '77 break after 75' => [$a(77), $a(75) . "=\r\naa"],
    '152 characters' => [$a(152), $a(75) . "=\r\n" . $a(75) . "=\r\naa"],
    'a final UTF-8 sequence ending at 76' => [$a(70) . 'é', $a(70) . '=C3=A9'],
    'one more and it moves to the next line' => [$a(71) . 'é', $a(71) . "=\r\n=C3=A9"],
    'a final triplet ending at 76' => [$a(72) . '=b', $a(72) . '=3Db'],
    'a triplet is never split' => [$a(74) . '=b', $a(74) . "=\r\n=3Db"],
    'a UTF-8 sequence is never split' => [$a(70) . 'éb', $a(70) . "=\r\n=C3=A9b"],
    'a 4-byte sequence stays on one line' => [$a(64) . "\u{1F600}x", $a(64) . "=\r\n=F0=9F=98=80x"],
    'trailing SP at the wrap boundary' => [$a(75) . ' ', $a(75) . "=\r\n=20"],
    'SP before a soft break is literal' => [$a(74) . ' bb', $a(74) . " =\r\nbb"],
], function (string $in, string $expected): void {
    Assert::bytes($expected, Encoder::qp($in));
    Assert::bytes($in, QpDecoder::decode($expected));
});

dataset('RFC 2049 §3: "." and "From " at the start of a line', [
    'a lone dot' => ['.', '=2E'],
    'two dots' => ['..', '=2E.'],
    'a dot line between lines' => ["a\r\n.\r\nb", "a\r\n=2E\r\nb"],
    'a leading dot' => ['.hidden', '=2Ehidden'],
    'a dot inside a line' => ['a.b', 'a.b'],
    'From at the start' => ['From me', '=46rom me'],
    'From after a hard break' => ["x\r\nFrom me", "x\r\n=46rom me"],
    'From without a space' => ['From', 'From'],
    'Fromage' => ['Fromage', 'Fromage'],
    'lower-case from' => ['from me', 'from me'],
    'From inside a line' => ['a From b', 'a From b'],
    'a dot after a soft break' => [$a(75) . '.b', $a(75) . "=\r\n=2Eb"],
    'From after a soft break' => [$a(75) . 'From x', $a(75) . "=\r\n=46rom x"],
], function (string $in, string $expected): void {
    Assert::bytes($expected, Encoder::qp($in));
    Assert::bytes($in, QpDecoder::decode($expected));
});
