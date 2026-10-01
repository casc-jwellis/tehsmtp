<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * Encoder::foldUnstructured (§6.3): Subject and custom headers. Exact vectors, then the
 * property: lines within 76 (with an encoded-word) / 78 / 998, no whitespace-only line, folds
 * only before existing whitespace, and unfolding + the independent decoder give the value back.
 * Every valid value can be folded, so nothing is ever refused.
 */

$words = static fn (int $n, string $w = 'word'): string => \implode(' ', \array_fill(0, $n, $w));

/** The physical lines of a field, CRLF removed. */
$lines = static fn (string $field): array => \explode("\r\n", \substr($field, 0, -2));

/** Checks every §6.3 line rule and the exact round trip through the oracle. */
$assertField = static function (string $name, string $value, string $field) use ($lines): void {
    Assert::true(\str_ends_with($field, "\r\n"), 'the field ends in CRLF');
    $all = $lines($field);
    Assert::true(\str_starts_with($all[0], "{$name}:"), 'the first line starts with "Name:"');
    foreach ($all as $i => $line) {
        Assert::true(\strlen($line) <= 998, "line {$i} has " . \strlen($line) . ' octets');
        if ($i > 0) {
            Assert::matches('/\A[ \t]+[^ \t]/', $line, "line {$i} is a continuation that is not whitespace-only");
        }
        if (EncodedWordDecoder::words($line) !== []) {
            Assert::true(\strlen($line) <= 76, "line {$i} has an encoded-word and " . \strlen($line) . ' characters');
        }
    }
    [$n, $body] = EncodedWordDecoder::field($field);
    Assert::same($name, $n);
    Assert::same($value, EncodedWordDecoder::decode($body), 'unfold + decode gives the value back');
};

dataset('foldUnstructured: vectors', [
    'short ASCII' => ['Subject', 'Hello', "Subject: Hello\r\n"],
    'empty' => ['Subject', '', "Subject:\r\n"],
    'whitespace only' => ['Subject', "  \t", "Subject:   \t\r\n"],
    'inner whitespace kept' => ['X-Note', "a  b\tc", "X-Note: a  b\tc\r\n"],
    'leading whitespace kept' => ['Subject', ' x', "Subject:  x\r\n"],
    'trailing whitespace kept' => ['Subject', 'x  ', "Subject: x  \r\n"],
    'the §1(b) subject' => ['Subject', 'Your invoice №1042 ✔', "Subject: Your invoice =?UTF-8?B?4oSWMTA0MiDinJQ=?=\r\n"],
    'trailing SP after a run is encoded inside it' => ['Subject', 'Café ', "Subject: =?UTF-8?B?Q2Fmw6kg?=\r\n"],
    'plain words next to a run stay plain' => ['Subject', 'Re: Grüße, Anna', "Subject: Re: =?UTF-8?B?R3LDvMOfZSw=?= Anna\r\n"],
    'folding at 78 before existing SP' => ['Subject', $words(30),
        'Subject:' . \str_repeat(' word', 14) . "\r\n" . \str_repeat(' word', 15) . "\r\n word\r\n"],
    'a fold keeps a whitespace run whole' => ['Subject', \str_repeat('x', 60) . ' ' . \str_repeat('y', 8) . "   \tzz",
        'Subject: ' . \str_repeat('x', 60) . ' ' . \str_repeat('y', 8) . "\r\n   \tzz\r\n"],
    'a first word that would push line 1 over 78 gets its own line' => ['Subject', \str_repeat('x', 70),
        "Subject:\r\n " . \str_repeat('x', 70) . "\r\n"],
    'a long plain first word stays on the first line' => ['Subject', \str_repeat('u', 100), 'Subject: ' . \str_repeat('u', 100) . "\r\n"],
    'a long plain word gets its own line' => ['Subject', 'see ' . \str_repeat('u', 100) . ' ok',
        "Subject: see\r\n " . \str_repeat('u', 100) . "\r\n ok\r\n"],
    'a word of 997 fits on a line of its own' => ['Subject', 'a ' . \str_repeat('w', 997), "Subject: a\r\n " . \str_repeat('w', 997) . "\r\n"],
    'a whitespace-only value up to 998 stays on one line' => ['Subject', \str_repeat(' ', 989), 'Subject: ' . \str_repeat(' ', 989) . "\r\n"],
    'a long separator before a run is kept when the word fits after it' => ['Subject', \str_repeat(' ', 40) . 'é',
        'Subject:' . \str_repeat(' ', 41) . "=?UTF-8?B?w6k=?=\r\n"],
], function (string $name, string $value, string $expected) use ($assertField): void {
    Assert::bytes($expected, Encoder::foldUnstructured($name, $value));
    $assertField($name, $value, $expected);
});

test('foldUnstructured: a word too long for any line (> 997) is encoded, which can be split', function () use ($assertField): void {
    $value = 'x ' . \str_repeat('y', 1200);
    $field = Encoder::foldUnstructured('Subject', $value);
    Assert::same('Subject: x =?UTF-8?Q?yyy', \substr($field, 0, 24), 'the run starts on the first line');
    $assertField('Subject', $value, $field);
});

test('foldUnstructured: a 76-character name leaves no room on its line, so the run starts on the next', function (): void {
    $name = 'X-' . \str_repeat('n', 74);
    $field = Encoder::foldUnstructured($name, 'Grüße');
    Assert::bytes("{$name}:\r\n =?UTF-8?B?R3LDvMOfZQ==?=\r\n", $field);
});

test('foldUnstructured: the "Name: " prefix counts on the first line', function () use ($lines): void {
    $value = \str_repeat('ä', 30);
    foreach (['Subject', 'X-A', 'Disposition-Notification-Options', 'X-' . \str_repeat('q', 50)] as $name) {
        foreach ($lines(Encoder::foldUnstructured($name, $value)) as $i => $line) {
            Assert::true(\strlen($line) <= 76, "{$name}: line {$i} has " . \strlen($line));
        }
    }
});

dataset('foldUnstructured: whitespace too long for a line is encoded, never refused', [
    'a 1000-character run between words' => ['a' . \str_repeat(' ', 1000) . 'b'],
    'a whitespace-only value of 991 (a fold would leave a whitespace-only line)' => [\str_repeat(' ', 991)],
    'a whitespace-only value of 1000' => [\str_repeat(" \t", 500)],
    'trailing whitespace of 1000' => ['x' . \str_repeat(' ', 1000)],
    'leading whitespace of 1000' => [\str_repeat(' ', 1000) . 'x'],
    'a TAB run before a non-ASCII word' => ['x' . \str_repeat("\t", 100) . 'ü'],
], function (string $value) use ($assertField): void {
    $field = Encoder::foldUnstructured('Subject', $value);
    $assertField('Subject', $value, $field);
    $decodedWords = \array_map(static fn (string $w): string => (string) EncodedWordDecoder::word($w),
        EncodedWordDecoder::words(EncodedWordDecoder::field($field)[1]));
    Assert::true(\preg_match('/[ \t]{20}/', \implode('', $decodedWords)) === 1, 'the whitespace went into encoded-words');
});

test('foldUnstructured: a separator too long to share a line with the first word moves into the run', function () use ($assertField): void {
    $family = "\u{1F469}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}";   // one 48-character B word
    $value = 'a' . \str_repeat(' ', 30) . $family;
    $field = Encoder::foldUnstructured('Subject', $value);
    // 30 spaces + 48 would be 78 > 76: one SP stays literal, 29 go into a Q word of their own.
    Assert::bytes("Subject: a\r\n =?UTF-8?Q?" . \str_repeat('_', 29) . "?=\r\n =?UTF-8?B?" . \base64_encode($family) . "?=\r\n", $field);
    $assertField('Subject', $value, $field);
});

dataset('foldUnstructured: invalid input is a library bug (the setters validate)', [
    'CR LF in the value' => ['Subject', "a\r\nBcc: x"],
    'bare LF' => ['Subject', "a\nb"],
    'bare CR' => ['Subject', "a\rb"],
    'NUL' => ['Subject', "a\0b"],
    'DEL' => ['Subject', "a\x7Fb"],
    'invalid UTF-8' => ['Subject', "caf\xE9"],
    'a name with a colon' => ['X:Y', 'v'],
    'a name with SP' => ['X Y', 'v'],
    'an empty name' => ['', 'v'],
    'a name of 77 characters' => [\str_repeat('n', 77), 'v'],
], function (string $name, string $value): void {
    Assert::throws(\LogicException::class, fn () => Encoder::foldUnstructured($name, $value));
});

test('foldUnstructured property (§9.4): limits, no whitespace-only lines, exact round trip', function () use ($assertField, $lines): void {
    Prop::forAll(
        function (Prop $r): array {
            $name = $r->pick(['Subject', 'X', 'Comments', 'X-Mailer-Info', 'X-' . \str_repeat('h', 40), 'X-' . \str_repeat('h', 74)]);
            $space = static fn (int $max): string => $r->from(" \t", 1, $r->chance(5) ? 1100 : $max);
            $parts = [];
            for ($i = $r->int(1, 30); $i > 0; $i--) {
                $parts[] = match ($r->int(1, 10)) {
                    1, 2, 3 => $r->from('abcdefghijklmnopqrstuvwxyz0123456789.,:;!?()<>@"-', 1, 12),
                    4, 5, 6 => (string) \preg_replace('/[ \t]/', '', $r->utf8(1, 8)) ?: 'x',
                    7 => '=?' . $r->from('abcQB?', 0, 6) . '?=',
                    8 => $r->from('xyz', 70, 130),
                    9 => $r->chance(10) ? \str_repeat('L', $r->int(990, 1100)) : 'short',
                    default => $r->utf8(1, 3),
                };
            }
            $value = $r->chance(20) ? $space(3) : '';
            foreach ($parts as $i => $part) {
                $value .= ($i === 0 ? '' : $space(3)) . $part;
            }
            if ($r->chance(20)) {
                $value .= $space(3);
            }
            if ($r->chance(3)) {
                $value = $space(1100);   // whitespace only
            }
            return [$name, (string) \preg_replace('/[\x00-\x08\x0A-\x1F\x7F]/', '', $value)];
        },
        function (array $case) use ($assertField, $lines): void {
            [$name, $value] = $case;
            $field = Encoder::foldUnstructured($name, $value);
            $assertField($name, $value, $field);
            foreach ($lines($field) as $i => $line) {
                if (EncodedWordDecoder::words($line) === [] && \strlen($line) > 78) {
                    // Over 78 only for one long word (with its whitespace), or whitespace only after
                    // "Name:", which no fold could shorten.
                    Assert::matches('/\A(?:[^ \t]+:)?[ \t]*(?:[^ \t]+[ \t]*)?\z/', $line, "line {$i} is over 78 without being one long word");
                }
            }
            $needsEncoding = \preg_match('/[\x80-\xFF]|=\?[^ \t]*\?=|[^ \t]{990,}|[ \t]{900,}/', $value) === 1;
            if (!$needsEncoding) {
                Assert::same([], EncodedWordDecoder::words(EncodedWordDecoder::field($field)[1]), 'nothing is encoded unless needed');
            }
        },
    );
});
