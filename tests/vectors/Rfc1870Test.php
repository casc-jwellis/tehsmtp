<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Capabilities;

/*
 * RFC 1870 vectors (§3.4, research item 29, P34): size-param = [1*20DIGIT]; 0 means no fixed
 * limit; no value means unknown; a non-numeric value is ignored; a value beyond PHP_INT_MAX
 * (compared as strings, never converted) means unlimited.
 */

dataset('SIZE edge values', [
    'absent' => [null, false, null],
    'no value: unknown' => ['SIZE', true, null],
    'zero: no fixed limit' => ['SIZE 0', true, 0],
    'zeros' => ['SIZE 000', true, 0],
    'one' => ['SIZE 1', true, 1],
    'typical' => ['SIZE 52428800', true, 52428800],
    'leading zeros' => ['SIZE 0001000', true, 1000],
    'PHP_INT_MAX' => ['SIZE 9223372036854775807', true, \PHP_INT_MAX],
    'PHP_INT_MAX + 1: unlimited' => ['SIZE 9223372036854775808', true, 0],
    '20 digits: unlimited' => ['SIZE 99999999999999999999', true, 0],
    '20 digits with leading zeros: in range' => ['SIZE 00000000000000001234', true, 1234],
    '21 digits: not size-param, ignored' => ['SIZE 100000000000000000000', true, null],
    'abc: ignored' => ['SIZE abc', true, null],
    'negative: ignored' => ['SIZE -1', true, null],
    'decimal: ignored' => ['SIZE 10.5', true, null],
    'exponent: ignored' => ['SIZE 1e9', true, null],
    'plus sign: ignored' => ['SIZE +100', true, null],
    'lower-case keyword' => ['size 2048', true, 2048],
    'extra parameter: the first counts' => ['SIZE 2048 4096', true, 2048],
], function (?string $line, bool $advertised, ?int $limit): void {
    $caps = Capabilities::fromEhlo($line === null ? ['mx.test'] : ['mx.test', $line], 0, false);
    Assert::same($advertised, $caps->has('SIZE'), 'SIZE= is sent whenever SIZE is advertised (§3.4)');
    Assert::same($limit, $caps->sizeLimit());
});
