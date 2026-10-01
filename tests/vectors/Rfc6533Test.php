<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 6533 §3 utf-8-addr-xtext, the 7-bit ORCPT form for a UTF-8 address (§3.5), checked
 * against the RFC's ABNF, transcribed here as a regular expression:
 *
 *   utf-8-addr-xtext    = 1*(QCHAR / EmbeddedUnicodeChar)
 *   QCHAR               = %x21-2a / %x2c-3c / %x3e-5b / %x5d-7e
 *   EmbeddedUnicodeChar = %x5C.78 "{" HEXPOINT "}"
 *   HEXPOINT = ( ( "0"/"1" ) %x31-39 ) / "10" / "20" / "2B" / "3D" / "7F" /
 *              "5C" / (HEXDIG8 HEXDIG) /    ; 2-digit forms
 *              ( NZHEXDIG 2(HEXDIG) ) /     ; 3-digit forms
 *              ( NZDHEXDIG 3(HEXDIG) ) /    ; 4-digit forms excluding
 *              ( "D" %x30-37 2(HEXDIG) ) /  ; ... surrogate
 *              ( NZHEXDIG 4(HEXDIG) ) /     ; 5-digit forms
 *              ( "10" 4*HEXDIG )            ; 6-digit forms
 *   HEXDIG = DIGIT / "A".."F" (upper-case); HEXDIG8 = 8-9 / A-F; NZHEXDIG = 1-9 / A-F;
 *   NZDHEXDIG = 1-9 / A-C / E-F
 */

$hexpoint = '(?:[01][1-9]|10|20|2B|3D|7F|5C|[89A-F][0-9A-F]|[1-9A-F][0-9A-F]{2}|[1-9A-CEF][0-9A-F]{3}'
    . '|D[0-7][0-9A-F]{2}|[1-9A-F][0-9A-F]{4}|10[0-9A-F]{4,})';
$abnf = '/\A(?:[\x21-\x2A\x2C-\x3C\x3E-\x5B\x5D-\x7E]|\\\\x\{' . $hexpoint . '\})+\z/';

/** Removes the unitext encoding (RFC 6533 §3: "dequoted"). */
$dequote = static fn (string $s): string => (string) \preg_replace_callback(
    '/\\\\x\{([0-9A-F]{2,6})\}/',
    static fn (array $m): string => Prop::chr((int) \hexdec($m[1])),
    $s,
);

dataset('RFC 6533 utf-8-addr-xtext', [
    'ASCII is unchanged' => ['user@example.com', 'user@example.com'],
    'Latin' => ['jöe@example.com', 'j\x{F6}e@example.com'],
    'CJK local part and domain' => ['用户@例子.广告', '\x{7528}\x{6237}@\x{4F8B}\x{5B50}.\x{5E7F}\x{544A}'],
    'plus' => ['a+tag@x.example', 'a\x{2B}tag@x.example'],
    'equals' => ['a=b@x.example', 'a\x{3D}b@x.example'],
    'backslash in a quoted local part' => ['"a\\b"@x.example', '"a\x{5C}b"@x.example'],
    'SP in a quoted local part' => ['"a b"@x.example', '"a\x{20}b"@x.example'],
    'U+0080: two digits' => ["\u{80}@x", '\x{80}@x'],
    'U+0100: three digits' => ["\u{100}@x", '\x{100}@x'],
    'U+1000: four digits' => ["\u{1000}@x", '\x{1000}@x'],
    'U+E000: four digits after the surrogates' => ["\u{E000}@x", '\x{E000}@x'],
    'U+1F600: five digits' => ["\u{1F600}@x", '\x{1F600}@x'],
    'U+10FFFF: six digits' => ["\u{10FFFF}@x", '\x{10FFFF}@x'],
    'representable controls' => ["\x01\x10\x19\x7F@x", '\x{01}\x{10}\x{19}\x{7F}@x'],
], function (string $in, string $expected) use ($dequote, $abnf): void {
    Assert::same($expected, Encoder::utf8AddrXtext($in));
    Assert::matches($abnf, $expected);
    Assert::same($in, $dequote($expected));
});

dataset('RFC 6533: what the ABNF cannot express is a library bug', [
    'empty' => [''],
    'invalid UTF-8' => ["j\xF6e@x"],
    'NUL' => ["a\x00@x"],
    'LF (0A is not a HEXPOINT)' => ["a\n@x"],
    'US (1F is not a HEXPOINT)' => ["a\x1F@x"],
], function (string $in): void {
    Assert::throws(\LogicException::class, fn () => Encoder::utf8AddrXtext($in));
});

test('RFC 6533: the ABNF regex itself accepts and rejects the right forms', function () use ($abnf): void {
    foreach (['a', '\x{F6}', '\x{5C}', '\x{D7FF}', '\x{10FFFF}', '\x{01}'] as $ok) {
        Assert::matches($abnf, $ok);
    }
    foreach (['', 'a b', 'a+b', 'a=b', 'a\\b', '\x{f6}', '\x{0F6}', '\x{D800}', '\x{41}', '\x{0A}', '\x{7}', "\xC3\xB6"] as $bad) {
        Assert::same(0, \preg_match($abnf, $bad), 'rejects ' . Assert::export($bad));
    }
});

test('RFC 6533 property: random UTF-8 addresses match the ABNF, are 7-bit xtext, and dequote back', function () use ($dequote, $abnf): void {
    Prop::forAll(
        fn (Prop $r): string => $r->utf8(1, 40),
        function (string $address) use ($dequote, $abnf): void {
            $out = Encoder::utf8AddrXtext($address);
            Assert::matches($abnf, $out);
            Assert::matches('/\A(?:[\x21-\x2A\x2C-\x3C\x3E-\x7E]|\+[0-9A-F]{2})*\z/', $out, 'also valid RFC 3461 xtext');
            Assert::same($address, $dequote($out));
        },
    );
});
