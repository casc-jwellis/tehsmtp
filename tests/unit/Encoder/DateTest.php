<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;
use Tehsmtp\MessageException;

/*
 * Encoder::date (§6.2; RFC 5322 §3.3): "D, d M Y H:i:s O", English names in any locale, a
 * numeric zone, +0000 with utcDates.
 */

dataset('date: RFC 5322 date-time with a numeric zone', [
    'UTC' => ['2026-01-02 03:04:05 +00:00', false, 'Fri, 02 Jan 2026 03:04:05 +0000'],
    'a positive offset' => ['2026-09-26 23:59:59 +05:30', false, 'Sat, 26 Sep 2026 23:59:59 +0530'],
    'a negative offset' => ['2026-12-31 00:00:00 -08:00', false, 'Thu, 31 Dec 2026 00:00:00 -0800'],
    'utc: true converts' => ['2026-09-26 23:59:59 +05:30', true, 'Sat, 26 Sep 2026 18:29:59 +0000'],
    'utc: true across midnight' => ['2027-01-01 01:00:00 +02:00', true, 'Thu, 31 Dec 2026 23:00:00 +0000'],
    'single-digit day is zero-padded' => ['2026-03-07 07:07:07 +00:00', false, 'Sat, 07 Mar 2026 07:07:07 +0000'],
    'the earliest year allowed' => ['1900-01-01 00:00:00 +00:00', false, 'Mon, 01 Jan 1900 00:00:00 +0000'],
    'the latest year allowed' => ['9999-12-31 23:59:59 +00:00', false, 'Fri, 31 Dec 9999 23:59:59 +0000'],
], function (string $time, bool $utc, string $expected): void {
    Assert::same($expected, Encoder::date(new \DateTimeImmutable($time), $utc));
});

test('date: a named zone gives its offset at that moment (DST)', function (): void {
    $zone = new \DateTimeZone('America/New_York');
    Assert::same('Sat, 04 Jul 2026 09:08:07 -0400', Encoder::date(new \DateTimeImmutable('2026-07-04 09:08:07', $zone)));
    Assert::same('Sun, 04 Jan 2026 09:08:07 -0500', Encoder::date(new \DateTimeImmutable('2026-01-04 09:08:07', $zone)));
});

test('date: an offset with seconds cannot be written, so the time is given in UTC', function (): void {
    // Amsterdam used +00:19:32 in 1900; format('O') would say "+0019", 32 seconds wrong.
    $d = new \DateTimeImmutable('1900-06-01 12:00:00', new \DateTimeZone('Europe/Amsterdam'));
    Assert::same(1172, $d->getOffset());
    Assert::same('Fri, 01 Jun 1900 11:40:28 +0000', Encoder::date($d));
});

test('date: a mutable DateTime is accepted and left unchanged', function (): void {
    $d = new \DateTime('2026-09-26 12:00:00 +02:00');
    Assert::same('Sat, 26 Sep 2026 10:00:00 +0000', Encoder::date($d, true));
    Assert::same('2026-09-26T12:00:00+02:00', $d->format('c'));
});

dataset('date: a year outside 1900-9999 is a MessageException(date)', [
    'before 1900' => [1899, 12, 31, '23:59:59 +00:00'],
    'year 0' => [0, 1, 1, '00:00:00 +00:00'],
    'after 9999' => [10000, 1, 1, '00:00:00 +00:00'],
    'after 9999 only once converted to UTC' => [9999, 12, 31, '23:00:00 -02:00'],
], function (int $year, int $month, int $day, string $time): void {
    $d = (new \DateTimeImmutable("2000-01-01 {$time}"))->setDate($year, $month, $day);
    $e = Assert::throws(MessageException::class, fn () => Encoder::date($d, true));
    Assert::same('date', $e->field);
    Assert::false($e->injection);
});

test('date: English day and month names under a non-English locale (in a child process)', function (): void {
    $script = <<<'PHP'
        <?php
        require getenv('TEHSMTP_LIB');
        $locale = setlocale(LC_ALL, 'de_DE.UTF-8', 'de_DE', 'de-DE', 'German_Germany.1252', 'deu');
        echo $locale === false ? 'no-locale' : \Tehsmtp\Encoder::date(new DateTimeImmutable('2026-10-01 08:00:00 +00:00'));
        PHP;
    $run = Child::run($script);
    Assert::same(0, $run['exit'], Child::describe($run));
    if ($run['stdout'] === 'no-locale') {
        skip('no German locale is installed');
    }
    Assert::same('Thu, 01 Oct 2026 08:00:00 +0000', $run['stdout'], 'not "Do, 01 Okt"');
});
