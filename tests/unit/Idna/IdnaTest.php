<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Idna;

/*
 * Idna::toAscii (§6.4): ASCII domains (identical with and without ext-intl), and the built-in
 * RFC 3492 fallback, forced with useIntl: false so these tests run whether intl is loaded or
 * not. The UTS #46 path is in IdnaIntlTest. Expected A-labels were checked against
 * idn_to_ascii() (ICU 72) with the flags §6.4 names.
 */

$label63 = \str_repeat('a', 63);

/** Runs toAscii() in both modes and checks that ASCII input gives the same answer in each. */
$ascii = static function (string $domain): array {
    $results = [];
    foreach ([false, true] as $useIntl) {
        $warnings = [];
        $results[] = [Idna::toAscii($domain, $error, $warnings, $useIntl), $error, $warnings];
    }
    Assert::same($results[0], $results[1], 'ASCII domains never depend on ext-intl');
    return $results[0];
};

dataset('Idna: valid ASCII domains are lower-cased and otherwise kept', [
    'plain' => ['example.com', 'example.com'],
    'upper-case' => ['Example.COM', 'example.com'],
    'a single label' => ['localhost', 'localhost'],
    'hyphens and digits' => ['a-b.c-d1.3com', 'a-b.c-d1.3com'],
    'an all-numeric label' => ['123.example', '123.example'],
    'an A-label passes through' => ['xn--bcher-kva.DE', 'xn--bcher-kva.de'],
    'a label of 63' => [$label63 . '.example', $label63 . '.example'],
    'a domain of 255' => [\implode('.', [$label63, $label63, $label63, $label63]), \implode('.', [$label63, $label63, $label63, $label63])],
], function (string $domain, string $expected) use ($ascii): void {
    [$result, $error, $warnings] = $ascii($domain);
    Assert::same($expected, $result);
    Assert::same(null, $error);
    Assert::same([], $warnings, 'nothing to warn about');
});

dataset('Idna: invalid ASCII domains give null and a reason', [
    'empty' => ['', 'empty'],
    'a lone dot' => ['.', 'empty label'],
    'a trailing dot' => ['example.com.', 'empty label'],
    'a leading dot' => ['.example.com', 'empty label'],
    'two dots' => ['a..b', 'empty label'],
    'a leading hyphen' => ['-a.example', 'hyphen'],
    'a trailing hyphen' => ['a-.example', 'hyphen'],
    'an underscore' => ['a_b.example', 'letters, digits and hyphens'],
    'SP' => ['a b.example', 'space or a control'],
    'NUL' => ["a\0b.example", 'space or a control'],
    'CR LF' => ["a.example\r\n", 'space or a control'],
    'DEL' => ["a\x7F.example", 'space or a control'],
    'an address literal' => ['[192.0.2.1]', 'letters, digits and hyphens'],
    'an addr-spec' => ['user@example.com', 'letters, digits and hyphens'],
    'a label of 64' => [\str_repeat('a', 64) . '.example', 'longer than 63'],
    'a domain of 256' => [\implode('.', [$label63, $label63, $label63, $label63]) . 'a', 'longer than 255'],
    'over 1024 octets' => [\str_repeat('a.', 513), 'longer than 1024'],
    'invalid UTF-8' => ["b\xFCcher.de", 'not valid UTF-8'],
], function (string $domain, string $reason) use ($ascii): void {
    [$result, $error, $warnings] = $ascii($domain);
    Assert::same(null, $result);
    Assert::true(\is_string($error), 'a reason is given');
    Assert::contains($reason, (string) $error);
    Assert::same([], $warnings);
});

test('Idna: $error is reset to null on success', function (): void {
    $error = 'stale';
    Assert::same('example.com', Idna::toAscii('example.com', $error));
    Assert::same(null, $error);
});

dataset('Idna fallback (no ext-intl): U-labels become xn-- A-labels, the same as UTS #46 gives', [
    'bücher' => ['bücher.de', 'xn--bcher-kva.de'],
    'ASCII upper-case around a U-label' => ['Bücher.DE', 'xn--bcher-kva.de'],
    'münchen' => ['münchen.de', 'xn--mnchen-3ya.de'],
    'ß is kept (non-transitional)' => ['faß.de', 'xn--fa-hia.de'],
    'straße' => ['straße.de', 'xn--strae-oqa.de'],
    'CJK' => ['例子.广告', 'xn--fsqu00a.xn--4rr70v'],
    'the ideographic full stop separates labels' => ['例子。广告', 'xn--fsqu00a.xn--4rr70v'],
    'the full-width full stop separates labels' => ["例子\u{FF0E}广告", 'xn--fsqu00a.xn--4rr70v'],
    'Greek' => ['ελληνικά.gr', 'xn--hxargifdar.gr'],
    'Cyrillic' => ['россия.рф', 'xn--h1alffa9f.xn--p1ai'],
    'Hangul' => ['한국.kr', 'xn--3e0b707e.kr'],
    'Arabic' => ['مصر.eg', 'xn--wgbh1c.eg'],
    'Arabic with an Arabic-Indic digit' => ['مصر٣.eg', 'xn--wgbh1c6g.eg'],
    'Arabic with an inner hyphen' => ['مصر-مصر.eg', 'xn----jncbnc6gd.eg'],
    'Hebrew' => ['ישראל.il', 'xn--4dbrk0ce.il'],
    'Hebrew with a trailing digit and a point' => ["ישראל\u{05B0}.il", 'xn--7cb7d0an2df.il'],
    'Hebrew TLD' => ['שלום.קום', 'xn--9dbne9b.xn--9dbq2a'],
    'Devanagari with vowel signs' => ['भारत.in', 'xn--h2brj9c.in'],
    'Thai' => ['ไทย.th', 'xn--o3cw4h.th'],
    'katakana with the prolonged sound mark (Lm)' => ['ソニー.jp', 'xn--3ck2a1k.jp'],
], function (string $domain, string $expected): void {
    $warnings = ['earlier: kept'];
    Assert::same($expected, Idna::toAscii($domain, $error, $warnings, false));
    Assert::same(null, $error);
    Assert::count(2, $warnings, 'one warning APPENDED');
    Assert::same('earlier: kept', $warnings[0]);
    Assert::matches('/\Aidn-not-normalized: "[^"]+" was converted to ' . \preg_quote($expected, '/') . ' without ext-intl/', $warnings[1]);
});

dataset('Idna fallback (no ext-intl): what needs UTS #46 tables or breaks a rule is refused', [
    'upper-case non-ASCII' => ['BÜCHER.de', 'cannot be converted without ext-intl'],
    'a title-case letter' => ["\u{01C5}.com", 'cannot be converted without ext-intl'],
    'ZWJ' => ["a\u{200D}b.com", 'cannot be converted without ext-intl'],
    'a leading combining mark' => ["\u{301}a.com", 'cannot be converted without ext-intl'],
    'a leading hyphen' => ['-ü.de', 'cannot be converted without ext-intl'],
    'a trailing hyphen' => ['ü-.de', 'cannot be converted without ext-intl'],
    'a symbol' => ['☃.com', 'cannot be converted without ext-intl'],
    'a letter number' => ["\u{216B}.com", 'cannot be converted without ext-intl'],
    'full-width letters' => ['ｅｘａｍｐｌｅ.com', 'cannot be converted without ext-intl'],
    'mathematical letters' => ["\u{1D41A}\u{1D41B}.com", 'cannot be converted without ext-intl'],
    'a ligature' => ["\u{FB01}.com", 'cannot be converted without ext-intl'],
    'a variation selector' => ["x\u{FE0F}.com", 'cannot be converted without ext-intl'],
    'a CJK compatibility ideograph' => ["\u{F900}.com", 'cannot be converted without ext-intl'],
    'Hangul compatibility jamo' => ["\u{3131}.kr", 'cannot be converted without ext-intl'],
    'NBSP' => ["a\u{A0}b.com", 'cannot be converted without ext-intl'],
    '"--" in positions 3 and 4' => ['ab--ü.de', 'third and fourth positions'],
    'Latin and Hebrew in one label' => ['aא.com', 'bidirectional rule'],
    'Hebrew then Latin' => ['אa.com', 'bidirectional rule'],
    'a right-to-left label starting with a digit' => ['1ישראל.il', 'bidirectional rule'],
    'European and Arabic-Indic digits together' => ['مصر3٣.eg', 'bidirectional rule'],
    'extended Arabic-Indic (EN) and Arabic-Indic (AN) digits together' => ['مصر۳٣.eg', 'bidirectional rule'],
    'an ASCII label with an underscore next to a U-label' => ['a_b.ü.de', 'letters, digits and hyphens'],
    'a trailing dot' => ['ü.de.', 'empty label'],
    'a U-label too long once encoded' => [\str_repeat('ü', 60) . '.de', 'longer than 63'],
    // 239 octets in, 5 × 51 + 4 = 259 out
    'a domain too long once encoded' => [\implode('.', \array_fill(0, 5, \str_repeat('a', 41) . 'üüü')), 'longer than 255'],
], function (string $domain, string $reason): void {
    $warnings = [];
    Assert::same(null, Idna::toAscii($domain, $error, $warnings, false));
    Assert::contains($reason, (string) $error);
    Assert::same([], $warnings, 'no warning without a conversion');
});

test('Idna fallback: decomposed input is converted as given (the caller must supply NFC; the warning says so)', function (): void {
    $warnings = [];
    // UTS #46 normalises "u" + U+0308 to "ü" (xn--bcher-kva.de); without tables that cannot be done.
    Assert::same('xn--bucher-xyd.de', Idna::toAscii("bu\u{308}cher.de", $error, $warnings, false));
    Assert::count(1, $warnings);
    Assert::contains('supply NFC', $warnings[0]);
});

test('Idna fallback: the warning shows the input sanitised', function (): void {
    $warnings = [];
    Idna::toAscii('bücher.de', $error, $warnings, false);
    Assert::same('idn-not-normalized: "bücher.de" was converted to xn--bcher-kva.de without ext-intl'
        . ' (no UTS #46 mapping or NFC normalisation); supply NFC, lower-case domains or load ext-intl', $warnings[0]);
});

test('Idna fallback property: results are lower-case LDH A-labels that decode to the input labels', function (): void {
    Prop::forAll(
        function (Prop $r): string {
            $labels = [];
            for ($i = $r->int(1, 4); $i > 0; $i--) {
                $labels[] = $r->chance(30)
                    ? $r->from('abcdefghijklmnopqrstuvwxyz0123456789', 1, 20)
                    : $r->from('abc', 0, 3) . \implode('', \array_map(
                        static fn (): string => Prop::chr($r->pick([$r->int(0xDF, 0xF6), $r->int(0x430, 0x44F), $r->int(0x4E00, 0x9FFF), $r->int(0xAC00, 0xD7A3)])),
                        \range(1, $r->int(1, 8)),
                    ));
            }
            return \implode('.', \array_filter($labels, static fn (string $l): bool => $l !== '')) ?: 'x';
        },
        function (string $domain): void {
            $warnings = [];
            $result = Idna::toAscii($domain, $error, $warnings, false);
            Assert::true(\is_string($result), 'converted: ' . (string) $error);
            Assert::matches('/\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\z/', (string) $result);
            $inLabels = \explode('.', $domain);
            foreach (\explode('.', (string) $result) as $i => $label) {
                if (\str_starts_with($label, 'xn--')) {
                    Assert::same(Idna::punycode($inLabels[$i]), \substr($label, 4));
                } else {
                    Assert::same($inLabels[$i], $label, 'an ASCII label is kept');
                }
            }
            Assert::count(\preg_match('/[\x80-\xFF]/', $domain) === 1 ? 1 : 0, $warnings);
        },
        200,
    );
});
