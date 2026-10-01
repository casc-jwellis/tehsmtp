<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 3461 §4 xtext (ENVID and ORCPT, §3.5): "!" to "~" except "+" and "=" as themselves, every
 * other octet as "+" and two upper-case hex digits.
 */

/** RFC 3461 §4: xtext = *( xchar / hexchar ). */
$xtext = '/\A(?:[\x21-\x2A\x2C-\x3C\x3E-\x7E]|\+[0-9A-F]{2})*\z/';

dataset('RFC 3461 §4 xtext', [
    'plain address' => ['user@example.com', 'user@example.com'],
    'empty' => ['', ''],
    'plus' => ['a+b', 'a+2Bb'],
    'equals' => ['a=b', 'a+3Db'],
    'SP' => ['a b', 'a+20b'],
    'TAB, CR, LF, NUL, DEL' => ["\t\r\n\x00\x7F", '+09+0D+0A+00+7F'],
    '8-bit octets, upper-case hex' => ["\xC3\xA9\xFF", '+C3+A9+FF'],
    'a literal "+2B" is not decoded' => ['+2B', '+2B2B'],
    'the edges of xchar' => ['!~*,<>[]\\', '!~*,<>[]\\'],
], function (string $in, string $expected) use ($xtext): void {
    Assert::same($expected, Encoder::xtext($in));
    Assert::matches($xtext, $expected);
});

test('RFC 3461 §4 xtext: every octet 33-126 but "+" and "=" is literal', function (): void {
    for ($o = 0; $o < 256; $o++) {
        $expected = $o >= 33 && $o <= 126 && $o !== 0x2B && $o !== 0x3D ? \chr($o) : \sprintf('+%02X', $o);
        Assert::same($expected, Encoder::xtext(\chr($o)), \sprintf('octet 0x%02X', $o));
    }
});

test('RFC 3461 §4 xtext property: well-formed, and decoding gives the bytes back', function () use ($xtext): void {
    Prop::forAll(
        fn (Prop $r): string => $r->bytes(0, 80),
        function (string $in) use ($xtext): void {
            $out = Encoder::xtext($in);
            Assert::matches($xtext, $out);
            $decoded = (string) \preg_replace_callback('/\+([0-9A-F]{2})/', static fn (array $m): string => \chr((int) \hexdec($m[1])), $out);
            Assert::bytes($in, $decoded);
        },
    );
});
