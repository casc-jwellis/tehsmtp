<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;

/*
 * RFC 2231 parameter values (§6.6): the RFC's own examples through the independent decoder,
 * then the library's output for "€ rates.pdf" and long names, decoded back by the oracle.
 */

test('RFC 2231 §3 (oracle): continuations concatenate', function (): void {
    $p = Rfc2231Decoder::field("Content-Type: message/external-body; access-type=URL;\r\n URL*0=\"ftp://\";\r\n URL*1=\"cs.utk.edu/pub/moore/bulk-mailer/bulk-mailer.tar\"\r\n");
    Assert::same('message/external-body', $p['value']);
    Assert::same(['access-type' => 'URL', 'url' => 'ftp://cs.utk.edu/pub/moore/bulk-mailer/bulk-mailer.tar'], $p['params']);
});

test('RFC 2231 §4 (oracle): charset and language', function (): void {
    $p = Rfc2231Decoder::field("Content-Type: application/x-stuff;\r\n title*=us-ascii'en-us'This%20is%20%2A%2A%2Afun%2A%2A%2A\r\n");
    Assert::same(['title*' => 'This is ***fun***'], $p['params']);
});

test('RFC 2231 §4.1 (oracle): encoded and unencoded sections mixed', function (): void {
    // The RFC's example omits the ";" between the parameters, which RFC 2045 requires.
    $p = Rfc2231Decoder::field("Content-Type: application/x-stuff;\r\n title*0*=us-ascii'en'This%20is%20even%20more%20;\r\n"
        . " title*1*=%2A%2A%2Afun%2A%2A%2A%20;\r\n title*2=\"isn't it!\"\r\n");
    Assert::same(['title*' => "This is even more ***fun*** isn't it!"], $p['params']);
    Assert::same(['This is even more ', '***fun*** ', "isn't it!"], $p['segments']['title*']);
});

dataset('RFC 2231 (oracle): malformed parameters are rejected', [
    'a gap in the numbering' => ["attachment; filename*0*=utf-8''a; filename*2*=b"],
    'numbering not from 0' => ["attachment; filename*1*=a"],
    'a leading zero' => ["attachment; filename*0*=utf-8''a; filename*01*=b"],
    'a quoted extended value' => ["attachment; filename*=\"utf-8''a\""],
    'lower-case hex' => ["attachment; filename*=utf-8''%e2%82%ac"],
    'a %XX split across sections' => ["attachment; filename*0*=utf-8''%E2%8; filename*1*=2%AC"],
    'charset in a later section' => ["attachment; filename*0*=utf-8''a; filename*1*=utf-8''b"],
    'no charset delimiters in section 0' => ['attachment; filename*0*=abc'],
    'invalid UTF-8' => ["attachment; filename*=utf-8''%FF"],
    'a repeated section' => ["attachment; filename*0*=utf-8''a; filename*0*=b"],
    'a value that is not a token' => ['attachment; filename=a b'],
], function (string $body): void {
    Assert::throws(\UnexpectedValueException::class, fn () => Rfc2231Decoder::parse($body));
});

/** A Content-Disposition field carrying $name, built the way the Renderer builds it. */
$disposition = static function (string $name): string {
    return Encoder::foldStructured('Content-Disposition', [['attachment'], ...\array_map(
        static fn (string $p): array => [$p],
        Encoder::param('filename', $name),
    )], ';');
};

test('RFC 2231: "€ rates.pdf" gets filename*= plus an ASCII fallback', function () use ($disposition): void {
    Assert::same(['filename="_ rates.pdf"', "filename*=utf-8''%E2%82%AC%20rates.pdf"], Encoder::param('filename', '€ rates.pdf'));
    $field = $disposition('€ rates.pdf');
    Assert::bytes("Content-Disposition: attachment; filename=\"_ rates.pdf\";\r\n filename*=utf-8''%E2%82%AC%20rates.pdf\r\n", $field);
    Assert::same(['filename' => '_ rates.pdf', 'filename*' => '€ rates.pdf'], Rfc2231Decoder::field($field)['params']);
});

test('RFC 2231: a long name continues as filename*0*, *1*, … with the charset in section 0 only', function () use ($disposition): void {
    $name = \str_repeat('€ rates ', 12) . '2026.pdf';
    // Sections are filled up to 76 characters (78 with the leading SP and trailing ";").
    $params = Encoder::param('filename', $name);
    Assert::same([
        'filename="' . \str_repeat('_ rates ', 12) . '2026.pdf"',
        "filename*0*=utf-8''%E2%82%AC%20rates%20%E2%82%AC%20rates%20%E2%82%AC%20rates",
        'filename*1*=%20%E2%82%AC%20rates%20%E2%82%AC%20rates%20%E2%82%AC%20rates%20',
        'filename*2*=%E2%82%AC%20rates%20%E2%82%AC%20rates%20%E2%82%AC%20rates%20',
        'filename*3*=%E2%82%AC%20rates%20%E2%82%AC%20rates%20%E2%82%AC%20rates%202026',
        'filename*4*=.pdf',
    ], $params);
    foreach (\array_slice($params, 1) as $segment) {
        Assert::true(\strlen($segment) <= 76, 'a section with its SP and ";" fits in 78');
    }
    $field = $disposition($name);
    $decoded = Rfc2231Decoder::field($field);
    Assert::same($name, $decoded['params']['filename*']);
    Assert::same(\str_repeat('_ rates ', 12) . '2026.pdf', $decoded['params']['filename']);
    foreach (\explode("\r\n", \substr($field, 0, -2)) as $line) {
        if (\str_contains($line, 'filename*')) {
            Assert::true(\strlen($line) <= 78, 'every section line is at most 78 characters: ' . Assert::escape($line));
        }
    }
});

test('RFC 2231: random names decode back, each section on its own, lines <= 78', function () use ($disposition): void {
    Prop::forAll(
        fn (Prop $r): string => $r->utf8(1, 80),
        function (string $name) use ($disposition): void {
            $field = $disposition($name);
            $decoded = Rfc2231Decoder::field($field);
            $isAscii = \preg_match('/[\x80-\xFF]/', $name) !== 1;
            if ($isAscii) {
                Assert::same(['filename' => $name], $decoded['params']);
                return;
            }
            Assert::same($name, $decoded['params']['filename*']);
            Assert::same((string) \preg_replace('/[^\x00-\x7F]/u', '_', $name), $decoded['params']['filename']);
            foreach ($decoded['segments']['filename*'] ?? [] as $i => $segment) {
                Assert::true(\preg_match('//u', $segment) === 1, "section {$i} decodes to whole characters");
            }
            // The ASCII fallback is a quoted-string, which is never folded (it may exceed 78);
            // every extended section fits on a line of 78.
            foreach (\explode("\r\n", \substr($field, 0, -2)) as $line) {
                Assert::true(\strlen($line) <= 998, 'line of ' . \strlen($line));
                if (\str_contains($line, 'filename*')) {
                    Assert::true(\strlen($line) <= 78, 'line of ' . \strlen($line) . ': ' . Assert::escape($line));
                }
            }
            Assert::notContains('=?', $field, 'RFC 2047 is never used in parameters');
        },
        200,
    );
});
