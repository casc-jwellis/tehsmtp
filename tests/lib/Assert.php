<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Reason;

/**
 * Assertions (§9.1). Each failure throws AssertionFailed; `assert()` is never used (G39).
 * Byte strings are shown escaped (\r, \n, \t, \xHH), so CR and LF are always visible.
 */
final class Assert
{
    /** Strict equality (===). Two strings that differ get the bytes() report. */
    public static function same(mixed $expected, mixed $actual, string $message = ''): void
    {
        if ($expected === $actual) {
            return;
        }
        if (\is_string($expected) && \is_string($actual)) {
            self::bytes($expected, $actual, $message);
        }
        self::fail(self::prefix($message) . "values are not identical\n  expected: " . self::export($expected)
            . "\n  actual:   " . self::export($actual));
    }

    public static function notSame(mixed $unexpected, mixed $actual, string $message = ''): void
    {
        if ($unexpected === $actual) {
            self::fail(self::prefix($message) . 'value must not be ' . self::export($actual));
        }
    }

    /** $actual === true. */
    public static function true(mixed $actual, string $message = ''): void
    {
        if ($actual !== true) {
            self::fail(self::prefix($message) . 'expected true, got ' . self::export($actual));
        }
    }

    /** $actual === false. */
    public static function false(mixed $actual, string $message = ''): void
    {
        if ($actual !== false) {
            self::fail(self::prefix($message) . 'expected false, got ' . self::export($actual));
        }
    }

    /** $pattern is a complete PCRE pattern with delimiters, e.g. '/\A\d+\z/'. */
    public static function matches(string $pattern, string $actual, string $message = ''): void
    {
        $result = \preg_match($pattern, $actual);
        if ($result === false) {
            self::fail(self::prefix($message) . "invalid pattern {$pattern}: " . \preg_last_error_msg());
        }
        if ($result !== 1) {
            self::fail(self::prefix($message) . self::export($actual) . " does not match {$pattern}");
        }
    }

    public static function count(int $expected, \Countable|array $actual, string $message = ''): void
    {
        $n = \count($actual);
        if ($n !== $expected) {
            self::fail(self::prefix($message) . "expected {$expected} elements, got {$n}: " . self::export($actual));
        }
    }

    /** A substring of a string haystack, or a strictly equal element of an array haystack. */
    public static function contains(mixed $needle, string|array $haystack, string $message = ''): void
    {
        if (!self::has($needle, $haystack)) {
            self::fail(self::prefix($message) . self::export($haystack) . ' does not contain ' . self::export($needle));
        }
    }

    /** The opposite of contains(); the haystack is not printed in full (it may be large). */
    public static function notContains(mixed $needle, string|array $haystack, string $message = ''): void
    {
        if (self::has($needle, $haystack)) {
            $where = \is_string($haystack) && \is_string($needle)
                ? ' at offset ' . \strpos($haystack, $needle) . ' of ' . \strlen($haystack) . ' bytes'
                : '';
            self::fail(self::prefix($message) . 'must not contain ' . self::export($needle) . $where);
        }
    }

    public static function instanceOf(string $class, mixed $actual, string $message = ''): void
    {
        if (!$actual instanceof $class) {
            self::fail(self::prefix($message) . "expected an instance of {$class}, got " . self::export($actual));
        }
    }

    /**
     * Byte-exact string equality. On failure: both lengths, the first differing offset and an
     * escaped window around it.
     */
    public static function bytes(string $expected, string $actual, string $message = ''): void
    {
        if ($expected === $actual) {
            return;
        }
        $offset = \strspn($expected ^ $actual, "\0");
        $from = \max(0, $offset - 40);
        $window = static fn (string $s): string => ($from > 0 ? '...' : '') . '"' . self::escape(\substr($s, $from, 100), 1000) . '"'
            . ($from + 100 < \strlen($s) ? '...' : '');
        self::fail(self::prefix($message) . "byte strings differ at offset {$offset} (expected "
            . \strlen($expected) . ' bytes, actual ' . \strlen($actual) . " bytes)\n"
            . '  expected: ' . $window($expected) . "\n"
            . '  actual:   ' . $window($actual));
    }

    /**
     * Runs $fn and requires it to throw an instance of $class; with $reason, its `reason` property
     * must be that Reason; with $contains, its message must contain that text.
     *
     * @template T of \Throwable
     * @param class-string<T> $class
     * @return T the throwable, for further inspection
     */
    public static function throws(string $class, \Closure $fn, ?Reason $reason = null, ?string $contains = null): \Throwable
    {
        // Scrub the parameter first (V2): the trace then records null, not the Closure, so the
        // returned throwable stays serialisable (V7) and holds nothing the closure captured.
        // settype(), not "= null": opcache may drop a dead store (see ScrubTest).
        $call = $fn;
        \settype($fn, 'null');
        try {
            $call();
        } catch (\Throwable $e) {
            if (($e instanceof AssertionFailed && $class !== AssertionFailed::class) || $e instanceof SkipTest) {
                throw $e;   // an assertion inside $fn failed, or it skipped: not the throw under test
            }
            if (!$e instanceof $class) {
                self::fail("expected {$class}, got " . \get_class($e) . ': ' . self::escape($e->getMessage())
                    . ' (' . $e->getFile() . ':' . $e->getLine() . ')');
            }
            if ($reason !== null) {
                $actual = \property_exists($e, 'reason') ? $e->reason : null;
                if ($actual !== $reason) {
                    self::fail("expected Reason::{$reason->name}, got " . self::export($actual) . ': ' . self::escape($e->getMessage()));
                }
            }
            if ($contains !== null && !\str_contains($e->getMessage(), $contains)) {
                self::fail('the message ' . self::export($e->getMessage()) . ' does not contain ' . self::export($contains));
            }
            return $e;
        }
        self::fail("expected {$class} to be thrown; nothing was thrown");
    }

    public static function fail(string $message): never
    {
        throw new AssertionFailed($message);
    }

    /** A short, readable rendering of any value for failure messages. */
    public static function export(mixed $value, int $depth = 0): string
    {
        if (\is_string($value)) {
            return '"' . self::escape($value) . '"';
        }
        if ($value === null) {
            return 'null';
        }
        if (\is_bool($value) || \is_int($value) || \is_float($value)) {
            return \var_export($value, true);
        }
        if ($value instanceof \UnitEnum) {
            return $value::class . '::' . $value->name;
        }
        if ($value instanceof \Throwable) {
            return $value::class . '(' . self::export($value->getMessage()) . ')';
        }
        if (\is_object($value)) {
            return $value::class . '#' . \spl_object_id($value);
        }
        if (\is_array($value)) {
            if ($depth >= 3) {
                return '[...]';
            }
            $parts = [];
            $list = \array_is_list($value);
            foreach ($value as $k => $v) {
                if (\count($parts) === 20) {
                    $parts[] = '... (' . \count($value) . ' elements)';
                    break;
                }
                $parts[] = ($list ? '' : self::export($k) . ' => ') . self::export($v, $depth + 1);
            }
            return '[' . \implode(', ', $parts) . ']';
        }
        return \get_debug_type($value);
    }

    /**
     * Escapes a byte string for display: \r \n \t \" \\ and \xHH for other control bytes, DEL
     * and bytes that are not part of well-formed UTF-8. Longer than $max bytes: truncated.
     */
    public static function escape(string $s, int $max = 300): string
    {
        $suffix = '';
        if (\strlen($s) > $max) {
            $suffix = '...(+' . (\strlen($s) - $max) . ' bytes)';
            $s = \substr($s, 0, $max);
        }
        $out = \preg_replace_callback(
            '/[\x00-\x1F\x7F"\\\\]|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}'
                . '|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}|[\x80-\xFF]/',
            static function (array $m): string {
                $c = $m[0];
                if (\strlen($c) > 1) {
                    return $c;   // well-formed UTF-8
                }
                return match ($c) {
                    "\r" => '\r',
                    "\n" => '\n',
                    "\t" => '\t',
                    '"' => '\"',
                    '\\' => '\\\\',
                    default => \sprintf('\x%02X', \ord($c)),
                };
            },
            $s,
        );
        return $out . $suffix;
    }

    private static function has(mixed $needle, string|array $haystack): bool
    {
        if (\is_string($haystack)) {
            if (!\is_string($needle)) {
                self::fail('contains(): a string haystack needs a string needle, got ' . self::export($needle));
            }
            return \str_contains($haystack, $needle);
        }
        return \in_array($needle, $haystack, true);
    }

    private static function prefix(string $message): string
    {
        return $message === '' ? '' : $message . ': ';
    }
}
