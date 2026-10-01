<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 2045 §6.8 base64 as the library emits it (§6.6): the RFC 4648 §10 test vectors, and the
 * line rules: exactly 76 characters per line, CRLF between lines and none after the last (the
 * multipart delimiter owns the final CRLF), '' for empty input.
 */

dataset('RFC 4648 §10 test vectors', [
    'empty' => ['', ''],
    'f' => ['f', 'Zg=='],
    'fo' => ['fo', 'Zm8='],
    'foo' => ['foo', 'Zm9v'],
    'foob' => ['foob', 'Zm9vYg=='],
    'fooba' => ['fooba', 'Zm9vYmE='],
    'foobar' => ['foobar', 'Zm9vYmFy'],
], function (string $in, string $expected): void {
    Assert::bytes($expected, Encoder::base64($in));
});

/** Bytes 0, 1, 2, ... (mod 256), so every output line differs. */
$bytes = static fn (int $n): string => \implode('', \array_map('chr', \array_map(static fn (int $i): int => $i % 256, $n > 0 ? \range(0, $n - 1) : [])));

dataset('RFC 2045 §6.8: line lengths around the 57-byte edge', [
    '1 byte' => [1, [4]],
    '56 bytes' => [56, [76]],
    '57 bytes: exactly one full line, no CRLF' => [57, [76]],
    '58 bytes' => [58, [76, 4]],
    '114 bytes: two full lines' => [114, [76, 76]],
    '115 bytes' => [115, [76, 76, 4]],
    '200 bytes: 3 × 57 + 29' => [200, [76, 76, 76, 40]],
], function (int $n, array $lineLengths) use ($bytes): void {
    $input = $bytes($n);
    $out = Encoder::base64($input);
    Assert::same($lineLengths, \array_map('strlen', \explode("\r\n", $out)));
    Assert::false(\str_ends_with($out, "\r\n"), 'no CRLF after the last line');
    Assert::same(0, \preg_match('/[^A-Za-z0-9+\/=\r\n]/', $out), 'the base64 alphabet and CRLF only');
    Assert::bytes($input, (string) \base64_decode(\str_replace("\r\n", '', $out), true));
});

test('RFC 2045 §6.8: the output never contains "=_", so it cannot contain a boundary (§6.5)', function (): void {
    Prop::forAll(
        fn (Prop $r): string => $r->bytes(0, 300),
        function (string $in): void {
            $out = Encoder::base64($in);
            Assert::notContains('=_', $out);
            Assert::same(0, \preg_match('/=[^=\r]/', $out), 'padding only at the very end');
        },
    );
});

test('RFC 2045 §6.8: every length from 0 to 1200 bytes, and 3 MB, split into 76-character lines exactly', function (): void {
    $reference = static fn (string $in): string => \implode("\r\n", \str_split(\base64_encode($in), 76));
    $bytes = (new SeededRandom('base64 lengths'))->bytes(1200);
    for ($n = 0; $n <= 1200; $n++) {
        Assert::bytes($reference(\substr($bytes, 0, $n)), Encoder::base64(\substr($bytes, 0, $n)), "{$n} bytes");
    }
    $large = \str_repeat($bytes, 2500);
    Assert::true($reference($large) === Encoder::base64($large), '3 MB');
});
