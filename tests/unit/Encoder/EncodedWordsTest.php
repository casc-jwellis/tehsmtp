<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * Encoder::encodedWords (§6.3): budgets, B/Q choice, grapheme integrity, and the properties of
 * §9.4 over random UTF-8 with combining marks and ZWJ emoji. Cluster boundaries come from how
 * the text was built (each Prop::utf8 unit is one cluster), never from PCRE's \X, so a
 * segmentation quirk of the installed PCRE cannot hide a split.
 */

/** The decoded bytes of each word, through the independent oracle. */
$decodeEach = static fn (array $words): array => \array_map(
    static fn (string $w): string => (string) EncodedWordDecoder::word($w, phrase: true),
    $words,
);

/**
 * Checks that every word boundary falls between two of $units (clusters), except inside a unit
 * too long for a word of $max characters on its own.
 */
$assertWholeUnits = static function (array $units, array $decoded, int $max): void {
    $allowed = [];
    $offset = 0;
    foreach ($units as $unit) {
        $tooLong = 12 + \min(4 * \intdiv(\strlen($unit) + 2, 3), 3 * \strlen($unit)) > $max;
        for ($i = 1; $tooLong && $i < \strlen($unit); $i++) {
            $allowed[$offset + $i] = true;   // a code point split is allowed inside it
        }
        $offset += \strlen($unit);
        $allowed[$offset] = true;
    }
    $end = 0;
    foreach (\array_slice($decoded, 0, -1) as $i => $bytes) {
        $end += \strlen($bytes);
        Assert::true(isset($allowed[$end]), "word {$i} ends inside a grapheme cluster (offset {$end})");
        Assert::true(\preg_match('//u', $bytes) === 1, "word {$i} decodes to whole code points");
    }
};

test('encodedWords: empty text gives no words', function (): void {
    Assert::same([], Encoder::encodedWords(''));
});

test('encodedWords: a B word in unstructured text carries at most 45 octets (72 characters)', function () use ($decodeEach): void {
    $words = Encoder::encodedWords(\str_repeat('日本語', 21));   // 189 octets of 3-byte characters
    Assert::same([72, 72, 72, 72, 24], \array_map('strlen', $words));
    Assert::same([45, 45, 45, 45, 9], \array_map('strlen', $decodeEach($words)));
});

test('encodedWords: a B word in a phrase carries at most 39 octets (64 characters)', function () use ($decodeEach): void {
    $words = Encoder::encodedWords(\str_repeat('日本語', 21), 0, Encoder::PHRASE_WORD_MAX);
    Assert::same([64, 64, 64, 64, 12 + 44], \array_map('strlen', $words));
    Assert::same([39, 39, 39, 39, 33], \array_map('strlen', $decodeEach($words)));
});

test('encodedWords: phrase: true caps every word at 64 whatever maxWord says (§6.3)', function () use ($decodeEach): void {
    $text = \str_repeat('日本語', 21);
    Assert::same(Encoder::encodedWords($text, 0, Encoder::PHRASE_WORD_MAX), Encoder::encodedWords($text, phrase: true));
    Assert::same(Encoder::encodedWords($text, 0, 40), Encoder::encodedWords($text, 0, 40, true), 'a smaller maxWord still wins');
    $words = Encoder::encodedWords('Dupont, ' . \str_repeat('Jéan ', 20), 10, Encoder::WORD_MAX, true);
    foreach ($words as $i => $word) {
        Assert::true(\strlen($word) <= 64, "word {$i} has " . \strlen($word));
        Assert::true(\is_string(EncodedWordDecoder::word($word, phrase: true)), 'valid in a phrase (RFC 2047 §5(3))');
    }
    Assert::same('Dupont, ' . \str_repeat('Jéan ', 20), \implode('', $decodeEach($words)));
});

test('encodedWords: a Q word may use the whole budget of 75', function (): void {
    $words = Encoder::encodedWords(\str_repeat('abcdefgh', 10) . 'é');
    Assert::same(75, \strlen($words[0]));
    Assert::matches('/\A=\?UTF-8\?Q\?/', $words[0]);
});

test('encodedWords: the first word fits in the room left on the first line', function (): void {
    $text = \str_repeat('ü', 60);
    foreach ([0, 9, 10, 30, 56] as $used) {
        $words = Encoder::encodedWords($text, $used);
        Assert::true(\strlen($words[0]) <= 76 - $used, "firstLineUsed {$used}: first word " . \strlen($words[0]));
        foreach (\array_slice($words, 1) as $word) {
            Assert::true(\strlen($word) <= 75);
        }
    }
    Assert::same(64, \strlen(Encoder::encodedWords($text, 9)[0]), '"Subject: " leaves 67, and B words grow by 4');
});

test('encodedWords: a first cluster that needs more room than the first line has gets a normal-size word', function (): void {
    $family = "\u{1F469}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}";   // 25 octets: a 48-character B word
    $words = Encoder::encodedWords($family . 'x', 40);
    Assert::count(1, $words);
    Assert::same(48, \strlen($words[0]), 'longer than 76 - 40 = 36: the caller folds before it');
    Assert::same($family . 'x', EncodedWordDecoder::word($words[0]));
});

dataset('encodedWords: grapheme clusters are never split across words', [
    'ZWJ family' => ["\u{1F469}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}"],
    'technologist' => ["\u{1F468}\u{200D}\u{1F4BB}"],
    'skin tone' => ["\u{1F44D}\u{1F3FD}"],
    'plain emoji' => ["\u{1F600}"],
    'flag' => ["\u{1F1E9}\u{1F1EA}"],
    'VS16 heart' => ["\u{2764}\u{FE0F}"],
    'combining marks' => ["e\u{301}\u{302}\u{303}"],
    'Hangul jamo' => ["\u{1100}\u{1161}\u{11A8}"],
], function (string $cluster) use ($decodeEach, $assertWholeUnits): void {
    // Repeat the cluster so that word boundaries fall at many different offsets.
    foreach ([Encoder::PHRASE_WORD_MAX, Encoder::WORD_MAX] as $max) {
        for ($prefix = 0; $prefix < 30; $prefix++) {
            $units = [...\str_split(\str_repeat('ab', $prefix)), ...\array_fill(0, 9, $cluster)];
            $words = Encoder::encodedWords(\implode('', $units), 0, $max);
            $decoded = $decodeEach($words);
            Assert::same(\implode('', $units), \implode('', $decoded));
            $assertWholeUnits($units, $decoded, $max);
        }
    }
});

test('encodedWords: adjacent pictographs are separate clusters (PCRE 10.42 \X keeps them in one match)', function () use ($decodeEach, $assertWholeUnits): void {
    $units = \array_fill(0, 40, "\u{1F600}");   // 160 octets: one \X match on PCRE2 10.42
    $decoded = $decodeEach(Encoder::encodedWords(\implode('', $units), 0, Encoder::PHRASE_WORD_MAX));
    $assertWholeUnits($units, $decoded, Encoder::PHRASE_WORD_MAX);
    Assert::same([36, 36, 36, 36, 16], \array_map('strlen', $decoded), '9 emoji (36 octets) per 64-character word');
});

test('encodedWords: a cluster too long for any word is split at code points', function () use ($decodeEach): void {
    $zalgo = 'a' . \str_repeat("\u{301}\u{302}", 30);   // one cluster of 121 octets
    $words = Encoder::encodedWords($zalgo, 0, Encoder::PHRASE_WORD_MAX);
    Assert::true(\count($words) >= 4);
    foreach ($decodeEach($words) as $i => $decoded) {
        Assert::true(\preg_match('//u', $decoded) === 1, "word {$i} is valid UTF-8 on its own");
    }
    Assert::same($zalgo, \implode('', $decodeEach($words)));
});

dataset('encodedWords: misuse is a library bug', [
    'invalid UTF-8' => ["caf\xE9", 0, 75],
    'maxWord over 75' => ['x', 0, 76],
    'maxWord under 20' => ['x', 0, 19],
    'negative firstLineUsed' => ['x', -1, 75],
], function (string $text, int $used, int $max): void {
    Assert::throws(\LogicException::class, fn () => Encoder::encodedWords($text, $used, $max));
});

test('encodedWords property (§9.4): sizes, round trip, whole graphemes, shorter of B and Q', function () use ($decodeEach, $assertWholeUnits): void {
    Prop::forAll(
        function (Prop $r): array {
            $units = [];
            for ($i = $r->int(1, 60); $i > 0; $i--) {
                $units[] = $r->utf8(1, 1);   // exactly one cluster
            }
            return [$units, $r->int(0, 60), $r->pick([Encoder::PHRASE_WORD_MAX, Encoder::WORD_MAX, 40])];
        },
        function (array $case) use ($decodeEach, $assertWholeUnits): void {
            [$units, $used, $max] = $case;
            $text = \implode('', $units);
            $words = Encoder::encodedWords($text, $used, $max);
            $decoded = $decodeEach($words);
            Assert::same($text, \implode('', $decoded), 'decode(encode(x)) === x');
            $assertWholeUnits($units, $decoded, $max);
            foreach ($words as $i => $word) {
                Assert::true(\strlen($word) <= $max, "word {$i} is " . \strlen($word) . " > {$max}");
                $bytes = $decoded[$i];
                $b = 4 * \intdiv(\strlen($bytes) + 2, 3);
                $q = \strlen($bytes) + 2 * \preg_match_all('/[^A-Za-z0-9!*+\-\/ ]/', $bytes);
                Assert::same($q < $b ? 'Q' : 'B', $word[8], "word {$i}: B {$b}, Q {$q}: the shorter one, B on a tie");
            }
            $first = $units[0];
            $firstAlone = 12 + \min(4 * \intdiv(\strlen($first) + 2, 3), \strlen($first) + 2 * \preg_match_all('/[^A-Za-z0-9!*+\-\/ ]/', $first));
            if ($firstAlone <= \min($max, 76 - $used)) {
                Assert::true(\strlen($words[0]) <= 76 - $used, 'the first word fits in the first-line room');
            }
        },
    );
});
