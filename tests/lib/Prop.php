<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * Property tests (§9.1) and their deterministic PRNG.
 *
 *     Prop::forAll(
 *         fn (Prop $r): array => $r->split($r->from("\r\n.x", 0, 300)),
 *         function (array $chunks): void { Assert::same(...); },
 *     );
 *
 * A Prop instance is an xorshift64 generator seeded from a SHA-256 of the seed string, by default
 * the running test's name, so every run of a test sees the same cases and a failure reproduces by
 * re-running it. The failing case is printed. Requires 64-bit PHP.
 */
final class Prop
{
    /** Emoji built from several code points: ZWJ sequences, modifiers, VS16, flags. */
    private const SEQUENCES = [
        "\u{1F469}\u{200D}\u{1F469}\u{200D}\u{1F467}\u{200D}\u{1F466}",   // family
        "\u{1F468}\u{200D}\u{1F4BB}",                                     // technologist
        "\u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",                             // rainbow flag
        "\u{1F44D}\u{1F3FD}",                                             // thumbs up, skin tone
        "\u{1F1E9}\u{1F1EA}",                                             // flag of Germany
        "\u{2764}\u{FE0F}",                                               // heart, VS16
        "\u{1F9D1}\u{1F3FF}\u{200D}\u{1F91D}\u{200D}\u{1F9D1}\u{1F3FB}", // people holding hands
    ];

    private int $state;

    public function __construct(string $seed)
    {
        $this->state = (int) \hexdec(\substr(\hash('sha256', $seed), 0, 15)) | 1;   // never 0
    }

    /**
     * Runs $check on $runs cases made by $gen. $check fails by throwing (Assert) or by returning
     * false. The first failure stops the property and reports the run, the seed and the case.
     *
     * @param \Closure(Prop): mixed $gen
     * @param \Closure(mixed): mixed $check
     */
    public static function forAll(\Closure $gen, \Closure $check, int $runs = 300, ?string $seed = null): void
    {
        // Scrub the Closure parameters (V2), so exceptions thrown by a check stay serialisable (V7).
        // settype(), not "= null": opcache may drop a dead store (see ScrubTest).
        $generate = $gen;
        $test = $check;
        \settype($gen, 'null');
        \settype($check, 'null');
        $seed ??= Runner::currentTest() ?? 'tehsmtp';
        $rng = new self($seed);
        for ($run = 1; $run <= $runs; $run++) {
            $case = $generate($rng);
            try {
                $ok = $test($case);
            } catch (SkipTest $e) {
                throw $e;
            } catch (\Throwable $e) {
                self::failed($run, $runs, $seed, $case, $e);
            }
            if ($ok === false) {
                self::failed($run, $runs, $seed, $case, null);
            }
        }
    }

    /** The next 63-bit value (xorshift64, shifts 13/7/17; ">>" is arithmetic in PHP, so it is masked). */
    public function next(): int
    {
        $x = $this->state;
        $x ^= $x << 13;
        $x ^= ($x >> 7) & 0x01FFFFFFFFFFFFFF;
        $x ^= $x << 17;
        $this->state = $x;
        return $x & \PHP_INT_MAX;
    }

    /** A uniform integer in [$lo, $hi]. */
    public function int(int $lo, int $hi): int
    {
        if ($hi < $lo) {
            throw new \LogicException("Prop::int({$lo}, {$hi}): empty range");
        }
        return $lo + $this->next() % ($hi - $lo + 1);
    }

    /** True with the given probability in percent. */
    public function chance(int $percent): bool
    {
        return $this->int(1, 100) <= $percent;
    }

    /** One element of a non-empty array. */
    public function pick(array $items): mixed
    {
        $items = \array_values($items);
        return $items[$this->int(0, \count($items) - 1)];
    }

    /** Uniform random bytes, length in [$min, $max]. */
    public function bytes(int $min = 0, int $max = 64): string
    {
        $out = '';
        for ($i = $this->int($min, $max); $i > 0; $i--) {
            $out .= \chr($this->int(0, 255));
        }
        return $out;
    }

    /** Bytes drawn from $alphabet (e.g. "\r\n.a" for dot-stuffing corpora), length in [$min, $max]. */
    public function from(string $alphabet, int $min = 0, int $max = 64): string
    {
        $out = '';
        $last = \strlen($alphabet) - 1;
        for ($i = $this->int($min, $max); $i > 0; $i--) {
            $out .= $alphabet[$this->int(0, $last)];
        }
        return $out;
    }

    /** Printable ASCII (0x20-0x7E), length in [$min, $max]. */
    public function ascii(int $min = 0, int $max = 64): string
    {
        $out = '';
        for ($i = $this->int($min, $max); $i > 0; $i--) {
            $out .= \chr($this->int(0x20, 0x7E));
        }
        return $out;
    }

    /**
     * Valid UTF-8 made of $min to $max units. A unit is printable ASCII, Latin-1 or Latin
     * Extended-A, a letter with 1-3 combining marks (U+0300-U+036F), a CJK ideograph, a Hangul
     * syllable, Hebrew or Arabic, a 4-byte emoji, or a multi-code-point emoji (ZWJ sequence,
     * skin-tone modifier, VS16, flag). Never control characters.
     */
    public function utf8(int $min = 0, int $max = 32): string
    {
        $out = '';
        for ($i = $this->int($min, $max); $i > 0; $i--) {
            $roll = $this->int(1, 100);
            $out .= match (true) {
                $roll <= 35 => \chr($this->int(0x20, 0x7E)),
                $roll <= 45 => self::chr($this->int(0xA0, 0x17F)),
                $roll <= 55 => \chr($this->int(0x61, 0x7A)) . self::marks($this),
                $roll <= 67 => self::chr($this->int(0x4E00, 0x9FFF)),
                $roll <= 72 => self::chr($this->int(0xAC00, 0xD7A3)),
                $roll <= 77 => self::chr($this->pick([$this->int(0x5D0, 0x5EA), $this->int(0x627, 0x64A)])),
                $roll <= 87 => self::chr($this->int(0x1F300, 0x1F64F)),
                $roll <= 95 => $this->pick(self::SEQUENCES),
                default => self::chr($this->pick([0x20AC, 0x2116, 0x2714, 0x00A0, 0x2019, 0x00DF, 0x1E9E])),
            };
        }
        return $out;
    }

    /**
     * Random chunks whose concatenation is $s: pieces of 1 to $maxPiece bytes, with '' chunks
     * inserted at random positions (including the start and the end) with $emptyPercent chance.
     *
     * @return list<string>
     */
    public function split(string $s, int $maxPiece = 8, int $emptyPercent = 15): array
    {
        $chunks = [];
        $length = \strlen($s);
        for ($pos = 0; ; ) {
            if ($this->chance($emptyPercent)) {
                $chunks[] = '';
            }
            if ($pos >= $length) {
                return $chunks;
            }
            $n = $this->int(1, $maxPiece);
            $chunks[] = \substr($s, $pos, $n);
            $pos += $n;
        }
    }

    /**
     * Every split point of $s: for each offset 0..strlen($s), the chunks [head, '', tail]
     * (an empty chunk at the split, so empty-chunk handling is exercised everywhere).
     *
     * @return \Generator<int, list<string>>
     */
    public static function everySplit(string $s): \Generator
    {
        for ($i = 0, $n = \strlen($s); $i <= $n; $i++) {
            yield $i => [\substr($s, 0, $i), '', \substr($s, $i)];
        }
    }

    /** The UTF-8 encoding of a code point (no mbstring). */
    public static function chr(int $cp): string
    {
        if ($cp < 0 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            throw new \LogicException(\sprintf('Prop::chr(): U+%04X is not a scalar value', $cp));
        }
        return match (true) {
            $cp < 0x80 => \chr($cp),
            $cp < 0x800 => \chr(0xC0 | $cp >> 6) . \chr(0x80 | $cp & 0x3F),
            $cp < 0x10000 => \chr(0xE0 | $cp >> 12) . \chr(0x80 | $cp >> 6 & 0x3F) . \chr(0x80 | $cp & 0x3F),
            default => \chr(0xF0 | $cp >> 18) . \chr(0x80 | $cp >> 12 & 0x3F) . \chr(0x80 | $cp >> 6 & 0x3F) . \chr(0x80 | $cp & 0x3F),
        };
    }

    private static function marks(self $r): string
    {
        $out = '';
        for ($i = $r->int(1, 3); $i > 0; $i--) {
            $out .= self::chr($r->int(0x300, 0x36F));
        }
        return $out;
    }

    private static function failed(int $run, int $runs, string $seed, mixed $case, ?\Throwable $e): never
    {
        $why = $e === null ? 'the check returned false'
            : ($e instanceof AssertionFailed ? $e->getMessage() : \get_class($e) . ': ' . $e->getMessage());
        throw new AssertionFailed(
            "property failed on run {$run} of {$runs} (seed " . Assert::export($seed) . "; re-run the test to reproduce)\n"
                . '  case: ' . Assert::export($case) . "\n" . $why,
            0,
            $e,
        );
    }
}
