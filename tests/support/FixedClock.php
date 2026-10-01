<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Clock;

/**
 * A deterministic Clock (§9.3, I10): now() and monotonic() only change through advance(), or by
 * $step seconds on every monotonic() read (so a loop waiting for a deadline always ends).
 */
final class FixedClock implements Clock
{
    public const DEFAULT_NOW = '2026-01-02 03:04:05 +00:00';

    private \DateTimeImmutable $now;

    /**
     * @param string|\DateTimeImmutable $now       wall-clock start (its time zone is kept, e.g. for Date headers)
     * @param float                     $monotonic monotonic start, in seconds
     * @param float                     $step      seconds added by every monotonic() read (0: frozen)
     */
    public function __construct(
        string|\DateTimeImmutable $now = self::DEFAULT_NOW,
        private float $monotonic = 1000.0,
        private float $step = 0.0,
    ) {
        $this->now = \is_string($now) ? new \DateTimeImmutable($now) : $now;
    }

    public function now(): \DateTimeImmutable
    {
        return $this->now;
    }

    public function monotonic(): float
    {
        $value = $this->monotonic;
        if ($this->step !== 0.0) {
            $this->advance($this->step);
        }
        return $value;
    }

    /** Moves both clocks forward by $seconds (microsecond resolution for now()). */
    public function advance(float $seconds): void
    {
        if ($seconds < 0.0) {
            throw new \LogicException('FixedClock::advance(): time never goes backwards');
        }
        $this->monotonic += $seconds;
        $this->now = $this->now->modify(\sprintf('+%d microseconds', (int) \round($seconds * 1e6)));
    }
}
