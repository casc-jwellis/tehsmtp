<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 2047: the §8 examples, first through the independent decoder (proving the oracle reads
 * them as the RFC says), then their display texts round-tripped through the library's encoder
 * in both contexts (unstructured Subject, and a phrase). Plus the §5(3) phrase character set.
 */

/** The display text of the Hebrew comment in the §8 example, from its ISO-8859-8 octets. */
$hebrew = \implode('', \array_map(
    static fn (int $o): string => $o === 0x20 ? ' ' : Prop::chr($o - 0xE0 + 0x05D0),
    [0xED, 0xE5, 0xEC, 0xF9, 0x20, 0xEF, 0xE1, 0x20, 0xE9, 0xEC, 0xE8, 0xF4, 0xF0],
));

$examples = [
    'Keith Moore' => ['=?US-ASCII?Q?Keith_Moore?= <moore@cs.utk.edu>', 'Keith Moore <moore@cs.utk.edu>'],
    'Keld Jørn Simonsen' => ['=?ISO-8859-1?Q?Keld_J=F8rn_Simonsen?= <keld@dkuug.dk>', 'Keld Jørn Simonsen <keld@dkuug.dk>'],
    'André Pirard' => ['=?ISO-8859-1?Q?Andr=E9?= Pirard <PIRARD@vm1.ulg.ac.be>', 'André Pirard <PIRARD@vm1.ulg.ac.be>'],
    'Subject in two charsets' => ["=?ISO-8859-1?B?SWYgeW91IGNhbiByZWFkIHRoaXMgeW8=?=\r\n =?ISO-8859-2?B?dSB1bmRlcnN0YW5kIHRoZSBleGFtcGxlLg==?=",
        'If you can read this you understand the example.'],
    'Olle Järnefors' => ['=?ISO-8859-1?Q?Olle_J=E4rnefors?= <ojarnef@admin.kth.se>', 'Olle Järnefors <ojarnef@admin.kth.se>'],
    'Patrik Fältström' => ['=?ISO-8859-1?Q?Patrik_F=E4ltstr=F6m?= <paf@nada.kth.se>', 'Patrik Fältström <paf@nada.kth.se>'],
];

dataset('RFC 2047 §8 example (oracle)', $examples, function (string $encoded, string $display): void {
    $unfolded = (string) \preg_replace('/\r\n(?=[ \t])/', '', $encoded);
    Assert::same($display, EncodedWordDecoder::decode($unfolded));
});

test('RFC 2047 §8 example (oracle): the Hebrew comment of Nathaniel Borenstein', function () use ($hebrew): void {
    Assert::same("Nathaniel Borenstein <nsb@thumper.bellcore.com> ({$hebrew})", EncodedWordDecoder::decode(
        'Nathaniel Borenstein <nsb@thumper.bellcore.com> (=?iso-8859-8?b?7eXs+SDv4SDp7Oj08A==?=)',
        comment: true,
    ));
});

dataset('RFC 2047 §8 comment table (oracle, structured field)', [
    ['(=?ISO-8859-1?Q?a?=)', '(a)'],
    ['(=?ISO-8859-1?Q?a?= b)', '(a b)'],
    ['(=?ISO-8859-1?Q?a?= =?ISO-8859-1?Q?b?=)', '(ab)'],
    ['(=?ISO-8859-1?Q?a?=  =?ISO-8859-1?Q?b?=)', '(ab)'],
    ["(=?ISO-8859-1?Q?a?=\r\n    =?ISO-8859-1?Q?b?=)", '(ab)'],
    ['(=?ISO-8859-1?Q?a_b?=)', '(a b)'],
    ['(=?ISO-8859-1?Q?a?= =?ISO-8859-2?Q?_b?=)', '(a b)'],
], function (string $encoded, string $display): void {
    $unfolded = (string) \preg_replace('/\r\n(?=[ \t])/', '', $encoded);
    Assert::same($display, EncodedWordDecoder::decode($unfolded, comment: true));
});

test('RFC 2047 §8: in *text the parenthesised forms are displayed as encoded', function (): void {
    Assert::same('(=?ISO-8859-1?Q?a?=)', EncodedWordDecoder::decode('(=?ISO-8859-1?Q?a?=)'));
});

$texts = static function () use ($hebrew): array {
    return [
        'Keith Moore' => ['Keith Moore'],
        'Keld Jørn Simonsen' => ['Keld Jørn Simonsen'],
        'André Pirard' => ['André Pirard'],
        'If you can read this' => ['If you can read this you understand the example.'],
        'Olle Järnefors' => ['Olle Järnefors'],
        'Patrik Fältström' => ['Patrik Fältström'],
        'Hebrew' => [$hebrew],
        'Dupont, Jéan' => ['Dupont, Jéan'],
    ];
};

dataset('RFC 2047 round trip: Subject through foldUnstructured and the oracle', $texts(), function (string $text): void {
    $field = Encoder::foldUnstructured('Subject', $text);
    [$name, $body] = EncodedWordDecoder::field($field);
    Assert::same('Subject', $name);
    Assert::same($text, EncodedWordDecoder::decode($body));
    foreach (\explode("\r\n", \substr($field, 0, -2)) as $line) {
        Assert::true(\strlen($line) <= 76, 'a line with an encoded-word is at most 76 characters');
    }
});

dataset('RFC 2047 round trip: a phrase through encodedWords(maxWord: 64) and the oracle', $texts(), function (string $text): void {
    $words = Encoder::encodedWords($text, 0, Encoder::PHRASE_WORD_MAX);
    foreach ($words as $word) {
        Assert::true(\strlen($word) <= 64, 'phrase words are at most 64 characters');
    }
    Assert::same($text, EncodedWordDecoder::decode(\implode(' ', $words), phrase: true));
});

test('RFC 2047 §5(3): "Dupont, Jéan" in the restricted phrase set', function (): void {
    $words = Encoder::encodedWords('Dupont, Jéan', 0, Encoder::PHRASE_WORD_MAX);
    Assert::same(['=?UTF-8?Q?Dupont=2C_J=C3=A9an?='], $words, 'the comma is =2C, SP is "_"');
    Assert::same('Dupont, Jéan', EncodedWordDecoder::word($words[0], phrase: true));
});

// Twelve letters on each side make Q shorter than B, so these words are Q.
dataset('RFC 2047 §4.2/§5(3): Q encodes everything outside A-Z a-z 0-9 ! * + - /', [
    'SP as underscore' => [' ', '_'],
    'underscore' => ['_', '=5F'],
    'equals' => ['=', '=3D'],
    'question mark' => ['?', '=3F'],
    'specials .(),' => ['.(),', '=2E=28=29=2C'],
    'specials "<>@' => ['"<>@', '=22=3C=3E=40'],
    'specials ;:[]\\' => [';:[]\\', '=3B=3A=5B=5D=5C'],
    'literal set' => ['!*+-/', '!*+-/'],
    'TAB' => ["\t", '=09'],
    'é' => ['é', '=C3=A9'],
], function (string $text, string $expected): void {
    $words = Encoder::encodedWords("abcdefghijkl{$text}mnopqrstuvwx");
    Assert::same(["=?UTF-8?Q?abcdefghijkl{$expected}mnopqrstuvwx?="], $words);
    Assert::same("abcdefghijkl{$text}mnopqrstuvwx", EncodedWordDecoder::word($words[0], phrase: true));
});

dataset('RFC 2047: B when it is not longer than Q', [
    'Q would be 5, B is 4' => ['a_b', '=?UTF-8?B?YV9i?='],
    'non-ASCII' => ['é', '=?UTF-8?B?w6k=?='],
    'a tie (8 and 8) goes to B' => ['ab..', '=?UTF-8?B?YWIuLg==?='],
    'Q when shorter' => ['a b', '=?UTF-8?Q?a_b?='],
], function (string $text, string $expected): void {
    Assert::same([$expected], Encoder::encodedWords($text));
});

test('RFC 2047 §6.2: a space between two encoded words is encoded inside them', function (): void {
    $field = Encoder::foldUnstructured('Subject', 'Grüße Köln');
    Assert::same("Subject: =?UTF-8?B?R3LDvMOfZSBLw7Zsbg==?=\r\n", $field, 'one run, the SP inside the base64');
    Assert::same('Grüße Köln', EncodedWordDecoder::decode(EncodedWordDecoder::field($field)[1]));
});

test('RFC 2047 §5: a plain word that looks like an encoded-word is encoded itself', function (): void {
    $field = Encoder::foldUnstructured('Subject', 'see =?UTF-8?Q?x?= here');
    Assert::notContains(' =?UTF-8?Q?x?= ', $field);
    Assert::same('see =?UTF-8?Q?x?= here', EncodedWordDecoder::decode(EncodedWordDecoder::field($field)[1]));
});

test('RFC 2047 §2: every word the library emits is a well-formed encoded-word of at most 75 characters', function (): void {
    Prop::forAll(
        fn (Prop $r): string => $r->utf8(1, 60),
        function (string $text): void {
            foreach (Encoder::encodedWords($text) as $word) {
                Assert::matches('/\A=\?UTF-8\?[BQ]\?[\x21-\x3E\x40-\x7E]+\?=\z/', $word);
                Assert::true(\strlen($word) <= 75);
                Assert::true(\is_string(EncodedWordDecoder::word($word, phrase: true)), 'each word decodes on its own');
            }
        },
    );
});
