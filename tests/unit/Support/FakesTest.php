<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Clock;
use Tehsmtp\RandomSource;

test('FixedClock is frozen until advanced, and advance() moves both clocks', function (): void {
    $clock = new FixedClock();
    Assert::instanceOf(Clock::class, $clock);
    Assert::same('2026-01-02T03:04:05+00:00', $clock->now()->format(\DATE_ATOM));
    Assert::same(1000.0, $clock->monotonic());
    Assert::same(1000.0, $clock->monotonic());
    $clock->advance(301.5);
    Assert::same(1301.5, $clock->monotonic());
    Assert::same('2026-01-02 03:09:06.500000', $clock->now()->format('Y-m-d H:i:s.u'));
    Assert::throws(\LogicException::class, fn () => $clock->advance(-1.0));
});

test('FixedClock keeps the time zone it was given', function (): void {
    $clock = new FixedClock(new \DateTimeImmutable('2026-03-04 05:06:07 -05:00'), 5.0);
    $clock->advance(60.0);
    Assert::same('Wed, 04 Mar 2026 05:07:07 -0500', $clock->now()->format('D, d M Y H:i:s O'));
    Assert::same(65.0, $clock->monotonic());
});

test('FixedClock with a step advances on every monotonic() read', function (): void {
    $clock = new FixedClock(monotonic: 0.0, step: 0.5);
    Assert::same(0.0, $clock->monotonic());
    Assert::same(0.5, $clock->monotonic());
    Assert::same(1.0, $clock->monotonic());
    Assert::same('2026-01-02 03:04:06', $clock->now()->format('Y-m-d H:i:s'));
});

test('SeededRandom is SHA-256 in counter mode, read as one stream', function (): void {
    $random = new SeededRandom('seed');
    Assert::instanceOf(RandomSource::class, $random);
    $expected = \hash('sha256', 'seed' . \pack('J', 0), true) . \hash('sha256', 'seed' . \pack('J', 1), true);
    Assert::bytes(\substr($expected, 0, 10), $random->bytes(10));
    Assert::bytes(\substr($expected, 10, 40), $random->bytes(40));
    Assert::same('', $random->bytes(0));
    Assert::same(3, $random->calls());
    Assert::throws(\LogicException::class, fn () => $random->bytes(-1));
});

test('SeededRandom: the same seed gives the same bytes however they are requested; seeds differ', function (): void {
    Prop::forAll(
        fn (Prop $r): array => [$r->ascii(0, 12), \array_map(fn (): int => $r->int(0, 70), \range(1, $r->int(1, 8)))],
        function (array $case): void {
            [$seed, $lengths] = $case;
            $pieces = new SeededRandom($seed);
            $joined = '';
            foreach ($lengths as $n) {
                $joined .= $pieces->bytes($n);
            }
            Assert::bytes((new SeededRandom($seed))->bytes(\array_sum($lengths)), $joined);
        },
        100,
    );
    Assert::notSame((new SeededRandom('a'))->bytes(16), (new SeededRandom('b'))->bytes(16));
    Assert::same((new SeededRandom())->bytes(16), (new SeededRandom('tehsmtp'))->bytes(16));
});

test('SeededRandom with failAfter throws \Exception like random_bytes() without entropy', function (): void {
    $random = new SeededRandom('x', failAfter: 2);
    $random->bytes(1);
    $random->bytes(1);
    $e = Assert::throws(\Exception::class, fn () => $random->bytes(1), null, 'simulated');
    Assert::same(\Exception::class, \get_class($e));
    Assert::same(2, $random->calls());
});
