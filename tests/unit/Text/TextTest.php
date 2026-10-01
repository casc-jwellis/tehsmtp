<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\MessageException;
use Tehsmtp\Text;

/** An independent line splitter for the crlf() property: CRLF, CR or LF ends a line, in that order. */
$referenceLines = static function (string $s): array {
    $lines = [];
    $line = '';
    for ($i = 0, $n = \strlen($s); $i < $n; $i++) {
        if ($s[$i] === "\r" || $s[$i] === "\n") {
            $lines[] = $line;
            $line = '';
            if ($s[$i] === "\r" && ($s[$i + 1] ?? '') === "\n") {
                $i++;
            }
            continue;
        }
        $line .= $s[$i];
    }
    $lines[] = $line;
    return $lines;
};

dataset('Text::crlf normalises every line ending to CRLF', [
    'empty' => ['', ''],
    'no line ending' => ['abc', 'abc'],
    'LF' => ["a\nb", "a\r\nb"],
    'CR' => ["a\rb", "a\r\nb"],
    'CRLF stays one break' => ["a\r\nb", "a\r\nb"],
    'LF CR is two breaks' => ["a\n\rb", "a\r\n\r\nb"],
    'CR CR LF' => ["a\r\r\nb", "a\r\n\r\nb"],
    'CR LF LF' => ["a\r\n\nb", "a\r\n\r\nb"],
    'leading and trailing' => ["\ra\n", "\r\na\r\n"],
    'only breaks' => ["\n\r\n\r", "\r\n\r\n\r\n"],
    'other bytes untouched' => ["\0\xFF.\x0B\x0C\n", "\0\xFF.\x0B\x0C\r\n"],
], function (string $in, string $expected): void {
    Assert::bytes($expected, Text::crlf($in));
});

test('Text::crlf property: idempotent, no bare CR or LF, the same lines as an independent splitter', function () use ($referenceLines): void {
    Prop::forAll(
        fn (Prop $r): string => $r->from("\r\n\r\na.", 0, 120),
        function (string $s) use ($referenceLines): void {
            $out = Text::crlf($s);
            Assert::bytes($out, Text::crlf($out), 'idempotent');
            Assert::same(0, \preg_match('/\r(?!\n)|(?<!\r)\n/', $out), 'no bare CR or LF');
            Assert::same($referenceLines($s), \explode("\r\n", $out));
        },
    );
});

dataset('Text::isUtf8 accepts well-formed UTF-8', [
    'empty' => [''],
    'ASCII' => ["plain \x00 \x7F text"],
    '2-byte' => ['é'],
    '3-byte' => ['€'],
    '4-byte' => ["\u{1F600}"],
    'U+10FFFF' => ["\xF4\x8F\xBF\xBF"],
    'combining marks' => ["e\u{301}\u{302}"],
    'ZWJ sequence' => ["\u{1F469}\u{200D}\u{1F4BB}"],
], function (string $s): void {
    Assert::true(Text::isUtf8($s));
});

dataset('Text::isUtf8 rejects malformed UTF-8', [
    'lone lead byte' => ["\xC3"],
    'lone continuation' => ["\x80"],
    'overlong slash' => ["\xC0\xAF"],
    'overlong 3-byte' => ["\xE0\x80\xAF"],
    'surrogate' => ["\xED\xA0\x80"],
    'above U+10FFFF' => ["\xF4\x90\x80\x80"],
    'FF' => ["\xFF"],
    'truncated inside text' => ["ab\xE2\x82cd"],
    'Latin-1' => ["caf\xE9"],
], function (string $s): void {
    Assert::false(Text::isUtf8($s));
});

test('Text::isUtf8 property: every generated UTF-8 string is accepted, and a cut inside a sequence is not', function (): void {
    Prop::forAll(
        fn (Prop $r): string => $r->utf8(1, 20),
        function (string $s): void {
            Assert::true(Text::isUtf8($s));
            $last = \ord($s[\strlen($s) - 1]);
            if ($last >= 0x80) {   // the string ends in a multi-byte sequence: dropping its last byte breaks it
                Assert::false(Text::isUtf8(\substr($s, 0, -1)));
            }
        },
    );
});

test('Text::assertClean rejects every C0 control and DEL, reporting the field, byte and offset', function (): void {
    foreach (\array_merge(\range(0x00, 0x1F), [0x7F]) as $byte) {
        $e = Assert::throws(MessageException::class, fn () => Text::assertClean('ab' . \chr($byte) . 'c', 'subject'));
        Assert::same('subject', $e->field);
        Assert::true($e->injection);
        Assert::contains(\sprintf('0x%02X at offset 2', $byte), $e->getMessage());
    }
});

test('Text::assertClean allows HTAB only when asked, and every other byte', function (): void {
    Text::assertClean("a\tb", 'subject', true);
    Assert::throws(MessageException::class, fn () => Text::assertClean("a\tb", 'subject'));
    Assert::throws(MessageException::class, fn () => Text::assertClean("a\t\nb", 'subject', true), null, '0x0A at offset 2');
    $printable = '';
    for ($byte = 0x20; $byte <= 0xFF; $byte++) {
        if ($byte !== 0x7F) {
            $printable .= \chr($byte);
        }
    }
    Text::assertClean($printable, 'x');
    Text::assertClean('', 'x');
});

test('Text::assertClean reports the first offending byte', function (): void {
    Assert::throws(MessageException::class, fn () => Text::assertClean("ok\r\nBcc: x", 'to[0]'), null, '0x0D at offset 2');
});

dataset('Text::isFieldName accepts RFC 5322 ftext names of 1-76 characters', [
    'simple' => ['X-Mailer-Id'],
    'one character' => ['X'],
    'digits' => ['1'],
    'every ftext special' => ['!"#$%&\'()*+,-./;<=>?@[\\]^_`{|}~'],
    '76 characters' => [\str_repeat('X', 76)],
], function (string $name): void {
    Assert::true(Text::isFieldName($name));
    Text::assertFieldName($name);
});

dataset('Text::isFieldName rejects anything that is not exactly one field name', [
    'empty' => [''],
    '77 characters' => [\str_repeat('X', 77)],
    'colon smuggling a field' => ['To: evil@x.example, X-A'],
    'colon' => ['X:'],
    'space' => ['X A'],
    'trailing LF ($ would accept it)' => ["X-A\n"],
    'trailing CRLF' => ["X-A\r\n"],
    'tab' => ["\tX"],
    'NUL' => ["X\0"],
    'DEL' => ["X\x7F"],
    'non-ASCII' => ['Ümlaut'],
], function (string $name): void {
    Assert::false(Text::isFieldName($name));
    $e = Assert::throws(MessageException::class, fn () => Text::assertFieldName($name));
    Assert::same('header.name', $e->field);
    Assert::true($e->injection);
});

test('Text::assertFieldName names the given field and shows the name sanitised', function (): void {
    $e = Assert::throws(MessageException::class, fn () => Text::assertFieldName("Bad\r\nName", 'dkim.headers[2]'));
    Assert::same('dkim.headers[2]', $e->field);
    Assert::contains('Bad\x0D\x0AName', $e->getMessage());
});

test('Text::lower and Text::upper map exactly A-Z and a-z, for every byte', function (): void {
    for ($byte = 0; $byte < 256; $byte++) {
        $c = \chr($byte);
        Assert::same($byte >= 0x41 && $byte <= 0x5A ? \chr($byte + 32) : $c, Text::lower($c), "lower(0x{$byte})");
        Assert::same($byte >= 0x61 && $byte <= 0x7A ? \chr($byte - 32) : $c, Text::upper($c), "upper(0x{$byte})");
    }
    Assert::same('content-type: ÄÖÜ İ', Text::lower('Content-TYPE: ÄÖÜ İ'));
    Assert::same('STARTTLS ÄÖÜ ı', Text::upper('starttls ÄÖÜ ı'));
});

test('Text::lower and Text::upper ignore the locale (8.1 strtolower does not, §2.1)', function (): void {
    $saved = \setlocale(\LC_CTYPE, '0');
    $turkish = \setlocale(\LC_CTYPE, 'tr_TR.UTF-8', 'tr_TR.ISO8859-9', 'tr_TR', 'Turkish_Turkey.1254', 'Turkish');
    try {
        if ($turkish === false) {
            skip('no Turkish locale on this system');
        }
        Assert::same('title', Text::lower('TITLE'));
        Assert::same('TITLE', Text::upper('title'));
        Assert::same("\xDD\xFD", Text::lower("\xDD\xFD"), 'single-byte Latin-5 letters are not ASCII');
    } finally {
        \setlocale(\LC_CTYPE, (string) $saved);
    }
});

dataset('Text::sanitize escapes controls and invalid UTF-8, and keeps well-formed text', [
    'plain' => ['250 2.0.0 Ok: queued as 12345', '250 2.0.0 Ok: queued as 12345'],
    'empty' => ['', ''],
    'CR LF' => ["a\r\nb", 'a\x0D\x0Ab'],
    'ESC sequence' => ["\x1B[31mred", '\x1B[31mred'],
    'TAB' => ["a\tb", 'a\x09b'],
    'NUL and DEL' => ["\0\x7F", '\x00\x7F'],
    'UTF-8 kept' => ["é € \u{1F600} 中文", "é € \u{1F600} 中文"],
    'C1 control (CSI)' => ["a\xC2\x9Bb", 'a\xC2\x9Bb'],
    'NBSP kept (first non-C1)' => ["\xC2\xA0", "\xC2\xA0"],
    'lone lead byte' => ["a\xC3", 'a\xC3'],
    'overlong' => ["\xC0\xAF", '\xC0\xAF'],
    'surrogate' => ["\xED\xA0\x80", '\xED\xA0\x80'],
    'above U+10FFFF' => ["\xF4\x90\x80\x80", '\xF4\x90\x80\x80'],
    'Latin-1 byte' => ["caf\xE9", 'caf\xE9'],
    'backslash kept' => ['C:\\x', 'C:\\x'],
], function (string $in, string $expected): void {
    Assert::bytes($expected, Text::sanitize($in));
});

test('Text::sanitize caps the result at $max bytes and marks the cut with "..."', function (): void {
    Assert::same(\str_repeat('a', 512), Text::sanitize(\str_repeat('a', 512)));
    Assert::same(\str_repeat('a', 509) . '...', Text::sanitize(\str_repeat('a', 513)));
    Assert::same(\str_repeat('a', 197) . '...', Text::sanitize(\str_repeat('a', 5000), 200));
    Assert::same('abcde...', Text::sanitize('abcdefghi', 8));
});

test('Text::sanitize never cuts inside an escape or a UTF-8 character', function (): void {
    Assert::same(\str_repeat('a', 507) . '...', Text::sanitize(\str_repeat('a', 507) . "\x01\x01"));
    Assert::same(\str_repeat('a', 508) . '...', Text::sanitize(\str_repeat('a', 508) . 'éxxxx'));
    Assert::same('\x01...', Text::sanitize(\str_repeat("\x01", 3), 8));
});

test('Text::sanitize rejects a $max below 8 as a library bug', function (): void {
    Assert::throws(\LogicException::class, fn () => Text::sanitize('x', 7));
});

test('Text::sanitize property: one line of valid UTF-8 without controls, at most $max bytes', function (): void {
    Prop::forAll(
        fn (Prop $r): array => [$r->pick([$r->bytes(0, 300), $r->utf8(0, 100), $r->from("\r\n\x1B\xC2\x9B\xE9a", 0, 200)]), $r->int(8, 300)],
        function (array $case): void {
            [$in, $max] = $case;
            $out = Text::sanitize($in, $max);
            Assert::true(\strlen($out) <= $max, 'length');
            Assert::true(Text::isUtf8($out), 'valid UTF-8');
            Assert::same(0, \preg_match('/[\x00-\x1F\x7F]|\xC2[\x80-\x9F]/', $out), 'no C0, DEL or C1');
            if (\strlen($in) <= $max && \preg_match('/\A[\x20-\x7E]*\z/', $in) === 1) {
                Assert::same($in, $out, 'printable ASCII is unchanged');
            }
        },
    );
});
