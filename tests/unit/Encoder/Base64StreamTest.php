<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/*
 * Encoder::base64Stream (§6.6, I12): the output equals Encoder::base64() of the whole input,
 * however the input stream delivers it (the chunk-invariance harness of §9.4: every split
 * point of small inputs, random splits with '' reads inserted for large ones), into a stream
 * or a write() sink; failures become SmtpException(Local, Transient, Prepare, retrySafe).
 *
 * Short and empty reads come from B64ScriptedStream, a read-only stream wrapper registered for
 * the duration of one call; each fread() returns the next scripted chunk.
 */

/** A read-only stream whose reads return scripted chunks: '' is an empty read, false a failed read. */
final class B64ScriptedStream
{
    public const PROTOCOL = 'tehsmtp-b64-scripted';

    /** @var resource|null set by PHP */
    public $context;

    /** @var list<string|false> */
    private array $chunks = [];

    public function stream_open(string $path, string $mode, int $options, ?string &$openedPath): bool
    {
        $this->chunks = \stream_context_get_options($this->context)[self::PROTOCOL]['chunks'] ?? [];
        return true;
    }

    public function stream_read(int $count): string|false
    {
        if ($this->chunks === []) {
            return '';
        }
        $chunk = \array_shift($this->chunks);
        if (\is_string($chunk) && \strlen($chunk) > $count) {
            \array_unshift($this->chunks, \substr($chunk, $count));   // never more than asked
            $chunk = \substr($chunk, 0, $count);
        }
        return $chunk;
    }

    public function stream_eof(): bool
    {
        return $this->chunks === [];
    }

    /**
     * Runs base64Stream() on a stream serving $chunks.
     *
     * @param list<string|false> $chunks
     */
    public static function encode(array $chunks, mixed $out): int
    {
        return self::with($chunks, static fn ($in): int => Encoder::base64Stream($in, $out));
    }

    /**
     * Opens a stream serving $chunks, passes it to $use, and closes and unregisters everything.
     *
     * @param list<string|false> $chunks
     */
    public static function with(array $chunks, \Closure $use): mixed
    {
        \stream_wrapper_register(self::PROTOCOL, self::class);
        try {
            $in = \fopen(self::PROTOCOL . '://in', 'rb', false, \stream_context_create([self::PROTOCOL => ['chunks' => $chunks]]));
            try {
                return $use($in);
            } finally {
                \fclose($in);
            }
        } finally {
            \stream_wrapper_unregister(self::PROTOCOL);
        }
    }
}

/** A write() sink that records every call. */
final class B64Sink
{
    /** @var list<string> */
    public array $writes = [];

    public function write(string $bytes): void
    {
        $this->writes[] = $bytes;
    }
}

/** Deterministic bytes of every value. */
$data = static fn (int $n): string => (new SeededRandom("base64Stream {$n}"))->bytes($n);

/** base64Stream() from a php://temp stream holding $bytes, into php://memory. */
$viaTemp = static function (string $bytes): array {
    $in = \fopen('php://temp', 'w+b');
    $out = \fopen('php://memory', 'w+b');
    try {
        \fwrite($in, $bytes);
        \rewind($in);
        $n = Encoder::base64Stream($in, $out);
        \rewind($out);
        return [$n, (string) \stream_get_contents($out)];
    } finally {
        \fclose($in);
        \fclose($out);
    }
};

/** The §6.6 line rules for base64 output of $n input bytes. */
$assertLines = static function (string $out, int $n): void {
    if ($n === 0) {
        Assert::same('', $out);
        return;
    }
    Assert::false(\str_ends_with($out, "\r\n"), 'no CRLF after the last line');
    $lines = \explode("\r\n", $out);
    foreach (\array_slice($lines, 0, -1) as $i => $line) {
        Assert::same(76, \strlen($line), "line {$i} is exactly 76 characters");
    }
    Assert::same(\intdiv($n + 56, 57), \count($lines), 'one line per 57 input bytes');
    Assert::matches('/\A[A-Za-z0-9+\/]+={0,2}\z/', \end($lines));
};

dataset('base64Stream: equals base64() of the whole input, at the 57-byte and block edges', [
    0, 1, 2, 3, 56, 57, 58, 114, 1000, 58367, 58368, 58369, 58368 * 2 + 1, 58368 * 3 + 57 * 5 + 13,
], function (int $n) use ($data, $viaTemp, $assertLines): void {
    $bytes = $data($n);
    [$written, $out] = $viaTemp($bytes);
    Assert::bytes(Encoder::base64($bytes), $out);
    Assert::same(\strlen($out), $written, 'returns the number of bytes written');
    $assertLines($out, $n);
    Assert::bytes($bytes, (string) \base64_decode(\str_replace("\r\n", '', $out), true));
});

test('base64Stream: reads from a real file opened "rb" and from the current position', function () use ($data): void {
    $dir = Runner::tempDir('base64');
    try {
        $bytes = $data(200000);
        $path = $dir . '/attachment.bin';
        \file_put_contents($path, $bytes);
        $in = \fopen($path, 'rb');
        $sink = new B64Sink();
        try {
            Assert::same(\strlen(Encoder::base64($bytes)), Encoder::base64Stream($in, $sink));
            Assert::bytes(Encoder::base64($bytes), \implode('', $sink->writes));
            \fseek($in, 1000);
            $rest = new B64Sink();
            Encoder::base64Stream($in, $rest);
            Assert::bytes(Encoder::base64(\substr($bytes, 1000)), \implode('', $rest->writes));
        } finally {
            \fclose($in);
        }
    } finally {
        Runner::removeTree($dir);
    }
});

test('base64Stream harness: the scripted stream really gives short and empty reads', function (): void {
    $reads = B64ScriptedStream::with(['ab', '', 'cde', \str_repeat('x', 9000)], static function ($in): array {
        $reads = [];
        while (!\feof($in)) {
            $reads[] = \fread($in, 58368);
        }
        return $reads;
    });
    Assert::same(['ab', '', 'cde', \str_repeat('x', 8192), \str_repeat('x', 808)], $reads, 'one chunk per fread(), at most 8192 bytes');
});

test('base64Stream: an empty input writes nothing', function (): void {
    $sink = new B64Sink();
    Assert::same(0, B64ScriptedStream::encode([], $sink));
    Assert::same(0, B64ScriptedStream::encode(['', '', ''], $sink), 'empty reads before the end');
    Assert::same([], $sink->writes);
});

test('base64Stream: memory stays bounded; each write covers less than two blocks of 1024 lines (I12)', function () use ($data): void {
    $bytes = $data(58368 * 4 + 100);
    foreach ([8192, 58368, 100000] as $read) {
        $sink = new B64Sink();
        B64ScriptedStream::encode(\str_split($bytes, $read), $sink);
        Assert::bytes(Encoder::base64($bytes), \implode('', $sink->writes));
        Assert::true(\count($sink->writes) >= 4, "reads of {$read}: output in pieces, not at the end");
        foreach ($sink->writes as $i => $write) {
            Assert::true(\strlen($write) < 2 + 2 * 1024 * 78, "reads of {$read}: write {$i} has " . \strlen($write) . ' bytes');
        }
    }
});

test('base64Stream chunk invariance (§9.4): every split point of a small input, with an empty read at the split', function () use ($data): void {
    $bytes = $data(173);
    $expected = Encoder::base64($bytes);
    foreach (Prop::everySplit($bytes) as $offset => $chunks) {
        $sink = new B64Sink();
        B64ScriptedStream::encode($chunks, $sink);
        Assert::bytes($expected, \implode('', $sink->writes), "split at {$offset}");
    }
});

test('base64Stream chunk invariance (§9.4): random short reads with empty reads inserted, up to 300 KB', function (): void {
    Prop::forAll(
        function (Prop $r): array {
            $bytes = $r->chance(30) ? $r->bytes(0, 300) : \str_repeat($r->bytes(1, 97), $r->int(1, 3200));
            // Tiny pieces for small inputs; for large ones pieces around the 8 KiB and 57 KiB edges.
            $max = \strlen($bytes) > 20000 ? $r->pick([1000, 8192, 70000]) : $r->pick([1, 7, 57]);
            return $r->split($bytes, $max, 15);
        },
        function (array $chunks): void {
            $sink = new B64Sink();
            $written = B64ScriptedStream::encode($chunks, $sink);
            $expected = Encoder::base64(\implode('', $chunks));
            Assert::bytes($expected, \implode('', $sink->writes));
            Assert::same(\strlen($expected), $written);
        },
        60,
    );
});

test('base64Stream: a stream that keeps returning empty reads is a Local, Transient failure (retrySafe)', function (): void {
    $e = Assert::throws(SmtpException::class, fn () => B64ScriptedStream::encode([...\array_fill(0, 101, ''), 'x'], new B64Sink()), Reason::Local);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Prepare, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::true($e->retrySafe);
    Assert::contains('stalled', $e->getMessage());
    // 100 empty reads in a row are tolerated.
    $sink = new B64Sink();
    B64ScriptedStream::encode([...\array_fill(0, 100, ''), 'x'], $sink);
    Assert::same(['eA=='], $sink->writes);
});

test('base64Stream: a failed read is a Local, Transient failure (retrySafe)', function (): void {
    $e = Assert::throws(SmtpException::class, fn () => B64ScriptedStream::encode(['abc', false, 'def'], new B64Sink()), Reason::Local);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Prepare, $e->stage);
    Assert::true($e->retrySafe);
    Assert::contains('reading the attachment failed', $e->getMessage());
});

test('base64Stream: a failed write is a Local, Transient failure with the PHP warning in details', function () use ($data): void {
    $dir = Runner::tempDir('base64');
    try {
        \file_put_contents($dir . '/read-only.bin', 'x');
        $out = \fopen($dir . '/read-only.bin', 'rb');   // fwrite() fails with a notice
        try {
            $e = Assert::throws(SmtpException::class, fn () => B64ScriptedStream::encode([$data(100)], $out), Reason::Local);
        } finally {
            \fclose($out);
        }
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::true($e->retrySafe);
        Assert::contains('writing the render spool failed', $e->getMessage());
        Assert::true(\count($e->details['phpWarnings'] ?? []) >= 1, 'the fwrite() notice is kept: ' . Assert::export($e->details));
    } finally {
        Runner::removeTree($dir);
    }
});

dataset('base64Stream: misuse is a library bug', [
    'no input stream' => ['not a stream', 'php://memory'],
    'a closed input stream' => ['closed', 'php://memory'],
    'no output' => ['php://memory', 'not a sink'],
    'an object without write()' => ['php://memory', 'object'],
], function (string $in, string $out): void {
    $input = match ($in) {
        'not a stream' => 'not a stream',
        'closed' => \fopen('php://memory', 'rb'),
        default => \fopen($in, 'rb'),
    };
    $output = match ($out) {
        'not a sink' => 42,
        'object' => new \stdClass(),
        default => \fopen($out, 'w+b'),
    };
    if ($in === 'closed') {
        \fclose($input);
    }
    Assert::throws(\LogicException::class, fn () => Encoder::base64Stream($input, $output));
});
