<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\RandomSource;

/**
 * A deterministic RandomSource (§9.3, I10): SHA-256 in counter mode. The byte stream is
 * SHA-256(seed . pack('J', 0)) . SHA-256(seed . pack('J', 1)) . ..., and each bytes($n) call
 * returns the next $n bytes of it, so the same seed and the same calls give the same bytes.
 *
 * With $failAfter = n, the (n+1)-th and later bytes() calls throw \Exception, as random_bytes()
 * does when the system has no entropy (to test the Local/Transient mapping).
 */
final class SeededRandom implements RandomSource
{
    private string $buffer = '';
    private int $counter = 0;
    private int $calls = 0;

    public function __construct(private string $seed = 'tehsmtp', private ?int $failAfter = null)
    {
    }

    public function bytes(int $length): string
    {
        if ($length < 0) {
            throw new \LogicException("SeededRandom::bytes(): negative length {$length}");
        }
        if ($this->failAfter !== null && $this->calls >= $this->failAfter) {
            throw new \Exception('SeededRandom: simulated random source failure');
        }
        $this->calls++;
        while (\strlen($this->buffer) < $length) {
            $this->buffer .= \hash('sha256', $this->seed . \pack('J', $this->counter++), true);
        }
        $out = \substr($this->buffer, 0, $length);
        $this->buffer = \substr($this->buffer, $length);
        return $out;
    }

    /** How many bytes() calls succeeded. */
    public function calls(): int
    {
        return $this->calls;
    }
}
