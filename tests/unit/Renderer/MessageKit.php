<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Message;
use Tehsmtp\Rendered;
use Tehsmtp\Renderer;

/**
 * Helpers shared by the message-side tests (tests/unit/{Address,Message,Renderer,Rendered,Spool},
 * InjectionFuzzTest and the RFC 5322 vectors). It is not autoloaded (it lives beside the tests,
 * not in tests/support), so each of those files require_once's it.
 *
 * Every Renderer here is deterministic (I10): FixedClock's default time and a SeededRandom, and
 * the Messages get their own SeededRandom for Content-IDs, so golden files are byte-stable.
 */
final class MessageKit
{
    /** A Renderer as the Mailer builds one, with a fixed clock and seeded randomness. */
    public static function renderer(string $seed = 'renderer', bool $utcDates = false, ?string $idDomain = null,
        ?string $spoolDir = null, int $spoolMemory = 2097152, ?\DateTimeImmutable $now = null): Renderer
    {
        return new Renderer($now === null ? new FixedClock() : new FixedClock($now), new SeededRandom($seed),
            $utcDates, $idDomain, $spoolDir, $spoolMemory);
    }

    /** A Message with a seeded RandomSource for its Content-IDs. */
    public static function message(string $seed = 'message'): Message
    {
        return new Message(new SeededRandom($seed));
    }

    /** The minimal valid message: From, To, Subject, a text body. */
    public static function simple(string $seed = 'message'): Message
    {
        return self::message($seed)->from('Ann Lee <ann@example.com>')->to('bob@example.org')->subject('Hello')->text("Hi Bob,\nbye.\n");
    }

    /** Renders $message and returns the streamed bytes; the spool is closed afterwards. */
    public static function bytes(Message $message, ?Renderer $renderer = null): string
    {
        $rendered = ($renderer ?? self::renderer())->render($message);
        try {
            return self::stream($rendered);
        } finally {
            $rendered->spool()->close();
        }
    }

    /** Everything chunks() yields, concatenated; fails if a chunk is ''. */
    public static function stream(Rendered $rendered, int $size = 65536): string
    {
        $out = '';
        foreach ($rendered->chunks($size) as $chunk) {
            Assert::true($chunk !== '', 'chunks() never yields an empty string');
            $out .= $chunk;
        }
        return $out;
    }

    /** Renders and parses with the MimeDecoder oracle, which also checks the §6.1 wire rules. */
    public static function decode(Message $message, ?Renderer $renderer = null, bool $utf8Headers = false): array
    {
        return MimeDecoder::parse(self::bytes($message, $renderer), $utf8Headers);
    }

    /** The header section (up to and including the CRLF before the blank line) of rendered bytes. */
    public static function headers(string $bytes): string
    {
        $end = \strpos($bytes, "\r\n\r\n");
        Assert::true($end !== false, 'the message has a blank line after its headers');
        return \substr($bytes, 0, $end + 2);
    }

    /** The one raw field (with folds and CRLF) named $name in a header section, or null. */
    public static function field(string $headers, string $name): ?string
    {
        $found = null;
        foreach (MimeDecoder::headerFields($headers, true) as [$fieldName, $raw]) {
            if (\strcasecmp($fieldName, $name) === 0) {
                Assert::true($found === null, "one {$name} field");
                $found = $raw;
            }
        }
        return $found;
    }

    /** A fresh file under tests/.tmp holding $bytes; the directory is removed by cleanup(). */
    public static function file(string $dir, string $name, string $bytes): string
    {
        $path = $dir . \DIRECTORY_SEPARATOR . $name;
        Assert::same(\strlen($bytes), \file_put_contents($path, $bytes), "wrote {$path}");
        return $path;
    }

    /** Runs $fn with a fresh temp directory, removed afterwards whatever happens. */
    public static function withDir(string $label, \Closure $fn): mixed
    {
        $dir = Runner::tempDir($label);
        try {
            return $fn($dir);
        } finally {
            Runner::removeTree($dir);
        }
    }

    /** The file names left in $dir. @return list<string> */
    public static function listing(string $dir): array
    {
        return \array_values(\array_diff((array) \scandir($dir), ['.', '..']));
    }
}
