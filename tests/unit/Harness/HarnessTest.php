<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/* The test harness checks itself: a harness bug would hide library bugs. */

test('Assert::bytes reports the first differing offset with CR and LF visible', function (): void {
    $e = Assert::throws(AssertionFailed::class, fn () => Assert::bytes("a\r\nb", "a\nb"));
    Assert::contains('differ at offset 1 (expected 4 bytes, actual 3 bytes)', $e->getMessage());
    Assert::contains('"a\r\nb"', $e->getMessage());
    Assert::contains('"a\nb"', $e->getMessage());
    $e = Assert::throws(AssertionFailed::class, fn () => Assert::same("\xFF\x00", "\xFF\x01"));
    Assert::contains('"\xFF\x00"', $e->getMessage());
    Assert::bytes('', '');
});

test('Assert::throws returns the throwable and checks class, Reason and message', function (): void {
    $thrown = new SmtpException('550 no such user', Reason::Rejected, Outcome::Permanent, Stage::Rcpt, Scope::Recipient);
    Assert::same($thrown, Assert::throws(SmtpException::class, fn () => throw $thrown, Reason::Rejected, 'no such'));
    $cases = [
        'nothing thrown' => fn () => Assert::throws(\RuntimeException::class, fn () => null),
        'wrong class' => fn () => Assert::throws(\LogicException::class, fn () => throw new \RuntimeException('x')),
        'wrong reason' => fn () => Assert::throws(SmtpException::class, fn () => throw $thrown, Reason::Auth),
        'no reason property' => fn () => Assert::throws(\RuntimeException::class, fn () => throw new \RuntimeException('x'), Reason::Auth),
        'wrong message' => fn () => Assert::throws(SmtpException::class, fn () => throw $thrown, null, 'mailbox full'),
    ];
    foreach ($cases as $label => $case) {
        try {
            $case();
            Assert::fail("{$label}: Assert::throws passed");
        } catch (AssertionFailed $e) {
            Assert::notContains('Assert::throws passed', $e->getMessage(), $label);
        }
    }
    $inner = Assert::throws(AssertionFailed::class, fn () => Assert::throws(\Throwable::class, fn () => Assert::same(1, 2)));
    Assert::contains('values are not identical', $inner->getMessage(), 'an assertion inside $fn is not "the throw"');
});

test('the harness keeps traces serialisable: no Closure argument from Assert::throws, Prop::forAll or the runner', function (): void {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        $e = Assert::throws(SmtpException::class, fn () => throw new SmtpException('x', Reason::Local, Outcome::Transient,
            Stage::Prepare, Scope::Transaction));
        Assert::instanceOf(SmtpException::class, \unserialize(\serialize($e)));
        $caught = null;
        Prop::forAll(fn (Prop $r): int => 1, function (int $x) use (&$caught): void {
            try {
                throw new \RuntimeException('inside a property');
            } catch (\RuntimeException $e) {
                $caught = $e;
            }
        }, 1);
        Assert::same('inside a property', \unserialize(\serialize($caught))->getMessage());
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('Assert: contains, notContains, count, matches, true, false, instanceOf', function (): void {
    Assert::contains('b', 'abc');
    Assert::contains(2, [1, 2, 3]);
    Assert::notContains('2', [1, 2, 3], 'strict for arrays');
    Assert::notContains('z', 'abc');
    Assert::count(2, ['a', 'b']);
    Assert::matches('/\A\d+\z/', '123');
    Assert::true(true);
    Assert::false(false);
    Assert::instanceOf(\Countable::class, new \ArrayObject());
    foreach ([
        fn () => Assert::contains('z', 'abc'),
        fn () => Assert::notContains('b', 'abc'),
        fn () => Assert::count(1, []),
        fn () => Assert::matches('/x/', 'y'),
        fn () => Assert::true(1),
        fn () => Assert::false(0),
        fn () => Assert::instanceOf(\Countable::class, 'x'),
    ] as $i => $failing) {
        Assert::throws(AssertionFailed::class, $failing, null, null);
    }
});

test('Assert::export renders values readably', function (): void {
    Assert::same('"a\r\n\t\"\\\\"', Assert::export("a\r\n\t\"\\"));
    Assert::same('[1, "x", null, true]', Assert::export([1, 'x', null, true]));
    Assert::same('["k" => 1.5]', Assert::export(['k' => 1.5]));
    Assert::same('Tehsmtp\Outcome::Unknown', Assert::export(Outcome::Unknown));
    Assert::same('RuntimeException("boom")', Assert::export(new \RuntimeException('boom')));
    Assert::same('"é\xC3"', Assert::export("é\xC3"));
});

test('Prop: the same seed gives the same sequence; different seeds differ', function (): void {
    $sequence = static function (string $seed): array {
        $r = new Prop($seed);
        return \array_map(static fn (): int => $r->next(), \range(1, 20));
    };
    Assert::same($sequence('a'), $sequence('a'));
    Assert::notSame($sequence('a'), $sequence('b'));
    foreach ($sequence('a') as $value) {
        Assert::true($value >= 0, 'values are non-negative');
    }
});

test('Prop: int stays in range and reaches both ends; chance and pick behave', function (): void {
    $r = new Prop('ranges');
    $seen = [];
    for ($i = 0; $i < 2000; $i++) {
        $v = $r->int(-2, 2);
        Assert::true($v >= -2 && $v <= 2);
        $seen[$v] = true;
    }
    \ksort($seen);
    Assert::same([-2, -1, 0, 1, 2], \array_keys($seen));
    Assert::false($r->chance(0));
    Assert::true($r->chance(100));
    Assert::contains($r->pick(['x', 'y']), ['x', 'y']);
    Assert::throws(\LogicException::class, fn () => $r->int(2, 1));
});

test('Prop: split pieces concatenate to the input and include empty chunks', function (): void {
    $r = new Prop('splits');
    $empties = 0;
    for ($i = 0; $i < 300; $i++) {
        $s = $r->bytes(0, 100);
        $chunks = $r->split($s, 4);
        Assert::bytes($s, \implode('', $chunks));
        foreach ($chunks as $chunk) {
            Assert::true(\strlen($chunk) <= 4);
            $empties += (int) ($chunk === '');
        }
    }
    Assert::true($empties > 50, "empty chunks appear ({$empties})");
});

test('Prop: everySplit yields every offset with an empty chunk at the split', function (): void {
    $all = \iterator_to_array(Prop::everySplit('abc'));
    Assert::same([['', '', 'abc'], ['a', '', 'bc'], ['ab', '', 'c'], ['abc', '', '']], $all);
    Assert::same([['', '', '']], \iterator_to_array(Prop::everySplit('')));
});

test('Prop: utf8 is valid UTF-8 with combining marks, ZWJ sequences, CJK and 4-byte characters', function (): void {
    $r = new Prop('utf8');
    $all = '';
    for ($i = 0; $i < 200; $i++) {
        $s = $r->utf8(0, 20);
        Assert::true(\Tehsmtp\Text::isUtf8($s));
        Assert::same(0, \preg_match('/[\x00-\x1F\x7F]/', $s), 'no controls');
        $all .= $s;
    }
    Assert::matches('/\xCC[\x80-\xBF]|\xCD[\x80-\xAF]/', $all, 'combining marks (U+0300-U+036F)');
    Assert::contains("\u{200D}", $all, 'ZWJ');
    Assert::matches('/[\xE4-\xE9][\x80-\xBF]{2}/', $all, 'CJK');
    Assert::matches('/\xF0[\x9F][\x80-\xBF]{2}/', $all, '4-byte emoji');
    Assert::same("\u{1F600}", Prop::chr(0x1F600));
    Assert::same('é', Prop::chr(0xE9));
    Assert::throws(\LogicException::class, fn () => Prop::chr(0xD800));
});

test('Prop::forAll reports the run, the seed and the failing case', function (): void {
    $e = Assert::throws(AssertionFailed::class, fn () => Prop::forAll(
        fn (Prop $r): int => $r->int(0, 9),
        fn (int $x): bool => $x !== 7,
        300,
        'fixed seed',
    ));
    Assert::matches('/\Aproperty failed on run \d+ of 300 \(seed "fixed seed"; re-run the test to reproduce\)\n  case: 7\n/', $e->getMessage());
    $e = Assert::throws(AssertionFailed::class, fn () => Prop::forAll(fn (Prop $r): string => 'x', fn (string $s) => Assert::same('y', $s)));
    Assert::contains('case: "x"', $e->getMessage());
    Assert::contains('byte strings differ', $e->getMessage());
    Assert::instanceOf(AssertionFailed::class, $e->getPrevious());
    $runs = 0;
    Prop::forAll(fn (Prop $r): int => 1, function () use (&$runs): void {
        $runs++;
    }, 25);
    Assert::same(25, $runs);
});

test('Golden::assert compares fixture bytes exactly (CRLF, NUL, 0xFF, bare CR survive checkout)', function (): void {
    Golden::assert('harness/sample.bin', "line one\r\nline two\n\x00\xFF bare CR\r end\r\n");
    if (Runner::blessing()) {
        skip('--bless rewrites golden files instead of comparing them');
    }
    $e = Assert::throws(AssertionFailed::class, fn () => Golden::assert('harness/sample.bin', "line one\nline two\n"));
    Assert::contains('golden file harness/sample.bin', $e->getMessage());
    $e = Assert::throws(AssertionFailed::class, fn () => Golden::assert('harness/does-not-exist.eml', 'x'));
    Assert::contains('run with --bless', $e->getMessage());
    Assert::throws(AssertionFailed::class, fn () => Golden::assert('../escape.eml', 'x'), null, 'invalid golden file name');
});

test('Child::run captures exit code, stdout and stderr, and passes TEHSMTP_LIB and ini flags', function (): void {
    $result = Child::run('<?php fwrite(STDERR, "err"); echo getenv("TEHSMTP_LIB"), "|", ini_get("precision"), "|", $argv[1]; exit(7);',
        ['precision=11'], ['arg one']);
    Assert::same(7, $result['exit']);
    Assert::same(Runner::libFile() . '|11|arg one', $result['stdout']);
    Assert::same('err', $result['stderr']);
    Assert::false($result['timedOut']);
    $loaded = Child::run('<?php require getenv("TEHSMTP_LIB"); echo \Tehsmtp\Text::lower("OK");');
    Assert::same('ok', $loaded['stdout'], Child::describe($loaded));
});

test('Child::run terminates a child that outlives its timeout', function (): void {
    $result = Child::run('<?php sleep(20);', [], [], null, 1.0);
    Assert::true($result['timedOut']);
});

test('Source::matching skips literal text inside interpolated strings (a "[" or "(" there is no bracket)', function (): void {
    $code = '<?php $a = ["x {$y}[", "(" . "z ({$w})", f("{$v}]")]; $b = 1;';
    $tokens = Source::tokens($code);
    $open = null;
    foreach ($tokens as $i => $token) {
        if ($token->text === '[') {
            $open = $i;
            break;
        }
    }
    $close = Source::matching($tokens, $open);
    Assert::same(']', $tokens[$close]->text);
    Assert::same(';', $tokens[$close + 1]->text, 'the outer array closes right before the first ";"');
    $cut = \array_slice(Source::tokens('<?php f(1);'), 0, 3);   // "f", "(", "1": the ")" is cut off
    Assert::throws(\LogicException::class, fn () => Source::matching($cut, 1), null, 'unbalanced');
});
