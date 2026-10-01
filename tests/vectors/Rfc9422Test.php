<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Capabilities;

/*
 * RFC 9422 (LIMITS) vectors (§3.4): the EHLO keyword LIMITS with limit-name "=" limit-value pairs.
 * RCPTMAX and MAILMAX are used (chunk size, reconnect after MAILMAX transactions, §3.8), clamped
 * to at least 1; other limits and malformed pairs are ignored.
 */

dataset('LIMITS RCPTMAX and MAILMAX', [
    'absent' => [null, null, null],
    'both' => ['LIMITS RCPTMAX=20 MAILMAX=100', 20, 100],
    'order and case do not matter' => ['limits mailmax=3 rcptmax=7', 7, 3],
    'other limits are ignored' => ['LIMITS RCPTDOMAINMAX=5 RCPTMAX=10', 10, null],
    'zero is clamped to 1' => ['LIMITS RCPTMAX=0 MAILMAX=0', 1, 1],
    'leading zeros' => ['LIMITS RCPTMAX=0050', 50, null],
    'beyond PHP_INT_MAX is clamped' => ['LIMITS RCPTMAX=99999999999999999999', \PHP_INT_MAX, null],
    'no value: ignored' => ['LIMITS RCPTMAX= MAILMAX=4', null, 4],
    'non-numeric: ignored' => ['LIMITS RCPTMAX=many', null, null],
    'negative: ignored' => ['LIMITS RCPTMAX=-5', null, null],
    'no "=": ignored' => ['LIMITS RCPTMAX', null, null],
    'first pair wins' => ['LIMITS RCPTMAX=5 RCPTMAX=9', 5, null],
    'LIMITS without pairs' => ['LIMITS', null, null],
], function (?string $line, ?int $rcptMax, ?int $mailMax): void {
    $caps = Capabilities::fromEhlo($line === null ? ['mx.test'] : ['mx.test', $line], 0, false);
    Assert::same($rcptMax, $caps->rcptMax(), 'RCPTMAX');
    Assert::same($mailMax, $caps->mailMax(), 'MAILMAX');
});
