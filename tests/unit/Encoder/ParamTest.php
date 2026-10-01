<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;
use Tehsmtp\MessageException;

/*
 * MIME parameters and file names (§6.6): Encoder::param, Encoder::filename, Encoder::isToken
 * and Encoder::quoteString. The RFC 2231 continuation vectors are in tests/vectors/Rfc2231Test.
 */

dataset('param: ASCII values are a token or a quoted-string', [
    'a token' => ['charset', 'utf-8', ['charset=utf-8']],
    'a file name with SP' => ['filename', 'Q3 report.pdf', ['filename="Q3 report.pdf"']],
    'a boundary (contains "=")' => ['boundary', '=_0123456789abcdef01234567', ['boundary="=_0123456789abcdef01234567"']],
    'a MIME type (contains "/")' => ['type', 'text/html', ['type="text/html"']],
    'quotes and backslashes are escaped' => ['filename', 'a "b" \\c', ['filename="a \\"b\\" \\\\c"']],
    'every tspecial forces quoting' => ['name', '()<>@,;:\\"/[]?=', ['name="()<>@,;:\\\\\\"/[]?="']],
    'an empty value' => ['name', '', ['name=""']],
    'a long ASCII value stays one quoted-string' => ['filename', \str_repeat('a b', 40), ['filename="' . \str_repeat('a b', 40) . '"']],
], function (string $attribute, string $value, array $expected): void {
    Assert::same($expected, Encoder::param($attribute, $value));
    $parsed = Rfc2231Decoder::parse('x/y; ' . \implode('; ', $expected));
    Assert::same([\strtolower($attribute) => $value], $parsed['params'], 'the oracle reads the value back');
});

test('param: a short non-ASCII value gives the fallback and one extended parameter', function (): void {
    Assert::same(['name="_berweisung.pdf"', "name*=utf-8''%C3%9Cberweisung.pdf"], Encoder::param('name', 'Überweisung.pdf'));
    Assert::same(['filename="__.txt"', "filename*=utf-8''%F0%9F%98%80%E2%82%AC.txt"], Encoder::param('filename', "\u{1F600}€.txt"),
        'one "_" per code point');
});

test('param: the percent-encoding leaves exactly the RFC 2231 attribute-chars that rawurlencode keeps', function (): void {
    $params = Encoder::param('filename', "é-_.~AZaz09 !#\$&+^`{|}'*%");
    Assert::same("filename*=utf-8''%C3%A9-_.~AZaz09%20%21%23%24%26%2B%5E%60%7B%7C%7D%27%2A%25", $params[1]);
    Assert::same("é-_.~AZaz09 !#\$&+^`{|}'*%", Rfc2231Decoder::parse('x/y; ' . \implode('; ', $params))['params']['filename*']);
});

dataset('param: misuse is a library bug', [
    'an attribute with SP' => ['file name', 'x'],
    'an attribute with "*"' => ['filename*', 'x'],
    "an attribute with \"'\"" => ["file'name", 'x'],
    'an attribute with "%"' => ['file%name', 'x'],
    'an empty attribute' => ['', 'x'],
    'a CR LF in the value' => ['filename', "a\r\nb"],
    'a TAB in the value' => ['filename', "a\tb"],
    'a DEL in the value' => ['filename', "a\x7Fb"],
    'invalid UTF-8' => ['filename', "caf\xE9"],
], function (string $attribute, string $value): void {
    Assert::throws(\LogicException::class, fn () => Encoder::param($attribute, $value));
});

dataset('filename: directory parts are stripped and SP trimmed (RFC 2183 §2.3)', [
    'a plain name' => ['invoice.pdf', 'invoice.pdf'],
    'a POSIX path' => ['/var/tmp/invoice.pdf', 'invoice.pdf'],
    'a Windows path' => ['C:\\Users\\ann\\invoice.pdf', 'invoice.pdf'],
    'a traversal' => ['../../etc/passwd', 'passwd'],
    'mixed separators' => ['a\\b/c\\d.txt', 'd.txt'],
    'surrounding SP' => ['  Q3 report.pdf  ', 'Q3 report.pdf'],
    'non-ASCII kept' => ['dir/Überweisung.pdf', 'Überweisung.pdf'],
    'a leading dot kept' => ['.profile', '.profile'],
], function (string $name, string $expected): void {
    Assert::same($expected, Encoder::filename($name, 'attachment[0].name'));
});

dataset('filename: bad names are refused', [
    'LF (injection)' => ["a\nb.pdf", true],
    'CR LF (injection)' => ["a.pdf\r\nContent-Type: text/html", true],
    'NUL (injection)' => ["a\0.pdf", true],
    'TAB (injection)' => ["a\tb.pdf", true],
    'DEL (injection)' => ["a\x7F.pdf", true],
    'a C1 control (injection)' => ["a\u{85}b.pdf", true],
    'invalid UTF-8' => ["caf\xE9.pdf", false],
    'empty' => ['', false],
    'only SP' => ['   ', false],
    'a directory' => ['dir/', false],
    'a dot' => ['.', false],
    'two dots' => ['a/..', false],
], function (string $name, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => Encoder::filename($name, 'attachment[2].name'));
    Assert::same('attachment[2].name', $e->field);
    Assert::same($injection, $e->injection);
});

dataset('filename: names over 255 octets are cut on a grapheme boundary, keeping the extension', [
    'ASCII' => [\str_repeat('x', 300) . '.pdf', \str_repeat('x', 251) . '.pdf'],
    'two-byte letters' => [\str_repeat('é', 200) . '.pdf', \str_repeat('é', 125) . '.pdf'],
    'ZWJ emoji stay whole' => [\str_repeat("\u{1F468}\u{200D}\u{1F4BB}", 30) . '.png', \str_repeat("\u{1F468}\u{200D}\u{1F4BB}", 22) . '.png'],
    'combining marks stay with their letter' => [\str_repeat("e\u{301}", 100) . '.txt', \str_repeat("e\u{301}", 83) . '.txt'],
    'no extension' => [\str_repeat('n', 300), \str_repeat('n', 255)],
    'an "extension" over 32 octets is not kept' => ['a.' . \str_repeat('e', 300), 'a.' . \str_repeat('e', 253)],
    'exactly 255 is kept' => [\str_repeat('k', 251) . '.pdf', \str_repeat('k', 251) . '.pdf'],
], function (string $name, string $expected): void {
    $cut = Encoder::filename($name, 'attachment[0].name');
    Assert::same($expected, $cut);
    Assert::true(\strlen($cut) <= 255);
    Assert::true(\preg_match('//u', $cut) === 1, 'still valid UTF-8');
});

dataset('isToken: RFC 2045 §5.1 tokens', [
    'letters' => ['utf-8', true],
    'every allowed special' => ["!#$%&'*+-.^_`{|}~", true],
    'empty' => ['', false],
    'SP' => ['a b', false],
    '"/"' => ['text/plain', false],
    '"="' => ['a=b', false],
    'a quote' => ['"a"', false],
    'non-ASCII' => ['é', false],
    'a control' => ["a\x01", false],
    'a trailing LF' => ["a\n", false],
], function (string $s, bool $expected): void {
    Assert::same($expected, Encoder::isToken($s));
});

test('isToken: exactly the printable ASCII octets outside the tspecials', function (): void {
    for ($o = 0; $o < 256; $o++) {
        $expected = $o > 0x20 && $o < 0x7F && !\str_contains('()<>@,;:\\"/[]?=', \chr($o));
        Assert::same($expected, Encoder::isToken(\chr($o)), \sprintf('octet 0x%02X', $o));
    }
});

dataset('quoteString: only "\\" and \'"\' are escaped (RFC 5322 §3.2.4)', [
    'plain' => ['John Q. Public', '"John Q. Public"'],
    'a quote' => ['say "hi"', '"say \\"hi\\""'],
    'a backslash' => ['a\\b', '"a\\\\b"'],
    'TAB and specials stay literal' => ["a\t(b), <c>; d@e", "\"a\t(b), <c>; d@e\""],
    'UTF-8 stays literal (RFC 6532)' => ['Jörg', '"Jörg"'],
    'empty' => ['', '""'],
], function (string $in, string $expected): void {
    Assert::same($expected, Encoder::quoteString($in));
});

dataset('quoteString: controls other than TAB are a library bug', [
    'CR' => ["a\rb"], 'LF' => ["a\nb"], 'NUL' => ["a\0b"], 'ESC' => ["a\x1Bb"], 'DEL' => ["a\x7Fb"],
], function (string $in): void {
    Assert::throws(\LogicException::class, fn () => Encoder::quoteString($in));
});

dataset('codePoints: UTF-8 decoded without mbstring', [
    'ASCII' => ['ab', [0x61, 0x62]],
    'two, three and four bytes' => ["é€\u{1F600}", [0xE9, 0x20AC, 0x1F600]],
    'the edges' => ["\u{7F}\u{80}\u{7FF}\u{800}\u{FFFF}\u{10000}\u{10FFFF}", [0x7F, 0x80, 0x7FF, 0x800, 0xFFFF, 0x10000, 0x10FFFF]],
    'empty' => ['', []],
], function (string $in, array $expected): void {
    Assert::same($expected, Encoder::codePoints($in));
});

test('codePoints: inverse of Prop::chr over random text; invalid UTF-8 is a library bug', function (): void {
    Prop::forAll(
        fn (Prop $r): string => $r->utf8(0, 30),
        function (string $s): void {
            Assert::same($s, \implode('', \array_map([Prop::class, 'chr'], Encoder::codePoints($s))));
        },
    );
    Assert::throws(\LogicException::class, fn () => Encoder::codePoints("\xC3"));
});
