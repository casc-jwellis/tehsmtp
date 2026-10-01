<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Secret;

/*
 * The V5 matrix: a Secret's value, and its base64 and hex forms, never appear in any dump of the
 * Secret, of its array cast, of the closure inside it, or of an exception trace that holds it as
 * an argument (T4, §8.4).
 *
 * The exceptions are created by calls made straight from the test closure: a trace records every
 * frame's arguments, so a helper that received a Closure would make serialize($e) fail (V7).
 */

$value = 'S3cr3t-' . \bin2hex(\random_bytes(6));
$forms = [$value, \base64_encode($value), \bin2hex($value), \base64_encode("\0user\0" . $value)];

/** Throws with the Secret as an argument of the throwing frame. */
$use = static function (Secret $credential, string $host): void {
    throw new \RuntimeException("cannot reach {$host}");
};

/** An exception whose trace holds $secret as an argument, created with zend.exception_ignore_args=0. */
$traceHolding = static function (Secret $secret) use ($use): \RuntimeException {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        $use($secret, 'smtp.example.com');
    } catch (\RuntimeException $e) {
        return $e;
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    throw new \LogicException('unreachable');
};

$capture = static function (\Closure $dump): string {
    \ob_start();
    try {
        $returned = $dump();
    } finally {
        $printed = (string) \ob_get_clean();
    }
    return $printed . (\is_string($returned) ? $returned : '');
};

$dumps = [
    'var_dump' => static fn (Secret $s) => \var_dump($s),
    'print_r' => static fn (Secret $s) => \print_r($s, true),
    'var_export' => static fn (Secret $s) => \var_export($s, true),
    'debug_zval_dump' => static fn (Secret $s) => \debug_zval_dump($s),
    'json_encode' => static fn (Secret $s) => \json_encode($s),
    'serialize' => static fn (Secret $s) => \serialize($s),
    'var_dump((array))' => static fn (Secret $s) => \var_dump((array) $s),
    'print_r((array))' => static fn (Secret $s) => \print_r((array) $s, true),
    'var_export((array))' => static fn (Secret $s) => \var_export((array) $s, true),
    'debug_zval_dump((array))' => static fn (Secret $s) => \debug_zval_dump((array) $s),
    'json_encode((array))' => static fn (Secret $s) => \json_encode((array) $s, \JSON_PARTIAL_OUTPUT_ON_ERROR),
    'var_export((object)(array))' => static fn (Secret $s) => \var_export((object) (array) $s, true),
    'get_object_vars' => static fn (Secret $s) => \print_r(\get_object_vars($s), true),
    'nested in an array' => static fn (Secret $s) => \print_r(['config' => ['password' => $s]], true),
    'var_dump of the inner closure' => static fn (Secret $s) => \var_dump(\array_values((array) $s)[0]),
    'print_r of the inner closure' => static fn (Secret $s) => \print_r(\array_values((array) $s)[0], true),
    'var_export of the inner closure' => static fn (Secret $s) => \var_export(\array_values((array) $s)[0], true),
    'json_encode of the inner closure' => static fn (Secret $s) => \json_encode(\array_values((array) $s)[0]),
];

foreach ($dumps as $label => $dump) {
    test("Secret dump matrix (V5): {$label} never shows the value", function () use ($dump, $capture, $value, $forms): void {
        $secret = Secret::of($value);
        $out = $capture(static fn () => $dump($secret));
        Assert::notSame('', $out, 'the dump produced output');
        foreach ($forms as $form) {
            Assert::notContains($form, $out);
        }
        Assert::same($value, $secret->reveal(), 'dumping changed nothing');
    });
}

$traceDumps = [
    'print_r(getTrace())' => static fn (\Throwable $e) => \print_r($e->getTrace(), true),
    'var_export(getTrace())' => static fn (\Throwable $e) => \var_export($e->getTrace(), true),
    'var_dump(getTrace())' => static fn (\Throwable $e) => \var_dump($e->getTrace()),
    'debug_zval_dump(getTrace())' => static fn (\Throwable $e) => \debug_zval_dump($e->getTrace()),
    'json_encode(getTrace())' => static fn (\Throwable $e) => \json_encode($e->getTrace(), \JSON_PARTIAL_OUTPUT_ON_ERROR),
    'getTraceAsString' => static fn (\Throwable $e) => $e->getTraceAsString(),
    '(string) exception' => static fn (\Throwable $e) => (string) $e,
    'serialize(exception)' => static fn (\Throwable $e) => \serialize($e),
];

foreach ($traceDumps as $label => $dump) {
    test("Secret dump matrix (V5): {$label} of a trace holding the Secret never shows the value", function () use ($dump, $capture, $traceHolding, $value, $forms): void {
        $e = $traceHolding(Secret::of($value));
        Assert::instanceOf(\Tehsmtp\Secret::class, $e->getTrace()[0]['args'][0] ?? null, 'the trace holds the Secret');
        $out = $capture(static fn () => $dump($e));
        Assert::notSame('', $out, 'the dump produced output');
        foreach ($forms as $form) {
            Assert::notContains($form, $out);
        }
    });
}

test('Secret dump matrix (V5): the masked dumps say how long the value is', function () use ($capture, $value): void {
    $secret = Secret::of($value);
    $expected = '[redacted ' . \strlen($value) . ' bytes]';
    Assert::contains($expected, $capture(static fn () => \var_dump($secret)));
    Assert::contains($expected, \print_r($secret, true));
    Assert::contains($expected, $capture(static fn () => \debug_zval_dump($secret)));
});

test('Secret dump matrix (V5): an exception whose trace holds a Secret serialises and round-trips', function () use ($traceHolding, $value): void {
    $copy = \unserialize(\serialize($traceHolding(Secret::of($value))));
    Assert::instanceOf(\RuntimeException::class, $copy);
    Assert::same('cannot reach smtp.example.com', $copy->getMessage());
    $argument = $copy->getTrace()[0]['args'][0] ?? null;
    Assert::instanceOf(Secret::class, $argument, 'the trace argument is a (poisoned) Secret');
    Assert::same(0, $argument->length());
});
