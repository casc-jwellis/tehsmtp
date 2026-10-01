<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Idna;

/*
 * Idna::toAscii through ext-intl (§6.4): UTS #46, non-transitional, with the BIDI, CONTEXTJ
 * and STD3 checks, $info['errors'] checked. These tests are registered only when intl is
 * loaded; otherwise the last test runs this file again in a child with "-d extension=intl", so
 * the UTS #46 path is covered either way.
 */

if (\function_exists('idn_to_ascii')) {
    dataset('Idna with intl: UTS #46 maps and converts, with no warning', [
        'bücher' => ['bücher.de', 'xn--bcher-kva.de'],
        'upper-case is mapped' => ['BÜCHER.DE', 'xn--bcher-kva.de'],
        'decomposed input is normalised' => ["bu\u{308}cher.de", 'xn--bcher-kva.de'],
        'ß is kept (non-transitional)' => ['faß.de', 'xn--fa-hia.de'],
        'the ideographic full stop' => ['例子。广告', 'xn--fsqu00a.xn--4rr70v'],
        'full-width letters are mapped' => ['ｅｘａｍｐｌｅ.com', 'example.com'],
        'mathematical letters are mapped' => ["\u{1D41A}\u{1D41B}.com", 'ab.com'],
        'a ligature is mapped' => ["\u{FB01}.com", 'fi.com'],
        'a variation selector is ignored' => ["x\u{FE0F}.com", 'x.com'],
        'a title-case letter is mapped' => ["\u{01C5}.com", 'xn--d-toa.com'],
        'Arabic' => ['مصر.eg', 'xn--wgbh1c.eg'],
    ], function (string $domain, string $expected): void {
        $warnings = [];
        Assert::same($expected, Idna::toAscii($domain, $error, $warnings));
        Assert::same(null, $error);
        Assert::same([], $warnings, 'no idn-not-normalized warning with intl');
    });

    dataset('Idna with intl: UTS #46 errors are refused with their reason', [
        'ZWJ outside its context' => ["a\u{200D}b.com", 'a joiner is not allowed in its context'],
        'an underscore (STD3)' => ['a_b.ü.de', 'a character is not allowed'],
        'Latin and Hebrew in one label' => ['aא.com', 'bidirectional rule'],
        'a leading hyphen' => ['-ü.de', 'starts with a hyphen'],
        'a leading combining mark' => ["\u{301}a.com", 'starts with a combining mark'],
        '"--" in positions 3 and 4' => ['ab--ü.de', 'third and fourth positions'],
        'a bad A-label' => ['xn--zz.ü.de', 'Punycode'],
        'a trailing dot (checked after intl, as without it)' => ['ü.de.', 'empty label'],
        'too long once encoded' => [\str_repeat('ü', 60) . '.de', 'longer than 63'],
    ], function (string $domain, string $reason): void {
        $warnings = [];
        Assert::same(null, Idna::toAscii($domain, $error, $warnings));
        Assert::contains($reason, (string) $error);
        Assert::same([], $warnings);
    });

    test('Idna with intl: the fallback agrees with UTS #46 on NFC lower-case labels', function (): void {
        Prop::forAll(
            function (Prop $r): string {
                $labels = [];
                for ($i = $r->int(1, 3); $i > 0; $i--) {
                    // One script per label: Latin-1 lower-case (not U+00F7), Greek, Cyrillic, CJK, Hangul, hiragana.
                    $range = $r->pick([[0xDF, 0xFF], [0x3AC, 0x3CE], [0x430, 0x44F], [0x4E00, 0x9FFF], [0xAC00, 0xD7A3], [0x3041, 0x3096]]);
                    $label = $r->from('abcxyz09', 0, 3);
                    for ($n = $r->int(1, 8); $n > 0; $n--) {
                        $cp = $r->int($range[0], $range[1]);
                        $label .= Prop::chr($cp === 0xF7 ? 0xE9 : $cp);
                    }
                    $labels[] = $label;
                }
                return \implode('.', $labels) . $r->pick(['', '.example', '.de']);
            },
            function (string $domain): void {
                $viaIntl = Idna::toAscii($domain, $intlError);
                $viaFallback = Idna::toAscii($domain, $fallbackError, $warnings, false);
                Assert::true(\is_string($viaIntl), 'intl converts it: ' . (string) $intlError);
                Assert::same($viaIntl, $viaFallback, 'the same A-labels (fallback: ' . (string) $fallbackError . ')');
            },
            200,
        );
    });
}

test('Idna with intl: this file in a child with -d extension=intl, when this process has no intl', function (): void {
    if (\function_exists('idn_to_ascii')) {
        skip('ext-intl is loaded here, so the tests above ran in this process');
    }
    $probe = Child::run('<?php echo \function_exists("idn_to_ascii") ? "intl" : "none";', ['extension=intl']);
    if (\trim($probe['stdout']) !== 'intl') {
        skip('ext-intl cannot be loaded in a child either: ' . Child::describe($probe));
    }
    $run = Child::run(Runner::testsDir() . '/run.php', ['extension=intl'], [__FILE__]);
    Assert::same(0, $run['exit'], 'the child run passes: ' . Child::describe($run));
    Assert::matches('/# \d+ tests: \d+ passed, 0 failed, 1 skipped/', $run['stdout'], 'only this test is skipped in the child');
});
