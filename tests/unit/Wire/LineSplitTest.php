<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Stage;
use Tehsmtp\Wire;

/*
 * The chunk-invariance harness for Wire's line splitter (§9.4): a sequence of replies parses to the
 * same replies, raw texts and warnings whatever the read boundaries. An empty chunk is delivered as
 * a Timeout before the deadline (the stream had nothing yet), which Wire must simply wait through.
 */

/** A stream that hands out the given chunks; '' is a spurious Timeout; after the last chunk, Eof. */
$chunkStream = static fn (array $chunks): NullStream => new class ($chunks) extends NullStream {
    /** @param list<string> $chunks */
    public function __construct(private array $chunks)
    {
    }

    public function readSome(int $max, float $timeout): string|IoEvent
    {
        if ($this->chunks === []) {
            return IoEvent::Eof;
        }
        $chunk = \array_shift($this->chunks);
        if ($chunk === '') {
            return IoEvent::Timeout;
        }
        if (\strlen($chunk) > $max) {
            \array_unshift($this->chunks, \substr($chunk, $max));
            $chunk = \substr($chunk, 0, $max);
        }
        return $chunk;
    }

    public function left(): int
    {
        return \count($this->chunks);
    }
};

/**
 * Reads $count replies from the chunks and returns everything observable about them.
 *
 * @param list<string> $chunks
 * @return array{replies: list<array>, warnings: list<string>, buffered: int}
 */
$parse = static function (array $chunks, int $count) use ($chunkStream): array {
    $io = $chunkStream($chunks);
    $wire = new Wire($io, new FixedClock(), null);
    $replies = [];
    for ($i = 0; $i < $count; $i++) {
        $reply = $wire->readReply(Stage::Rcpt, 300.0, true, [354], $raw);
        $replies[] = [$reply->code, $raw, $reply->lines, $reply->enhanced];
    }
    return ['replies' => $replies, 'warnings' => $wire->takeWarnings(), 'buffered' => $wire->bufferedBytes()];
};

/** Random replies: 1-6 lines each, one code per reply, texts with SP, "-", digits, bare CRs; some bare LFs. */
$randomReplies = static function (Prop $r): array {
    $bytes = '';
    $count = $r->int(1, 4);
    for ($i = 0; $i < $count; $i++) {
        $code = $r->pick(['250', '251', '354', '421', '452', '550', '553']);
        $lines = $r->int(1, 6);
        for ($l = 1; $l <= $lines; $l++) {
            $text = $r->pick(['', '2.1.5 ', '5.1.1 ', '4.2.2 ', 'x ']) . $r->from("ab -.019\r:<>@", 0, 20);
            $end = $r->chance(15) ? "\n" : "\r\n";
            $bytes .= $code . ($l < $lines ? '-' : ($r->chance(10) && $text === '' ? '' : ' ')) . $text . $end;
        }
    }
    return [$bytes, $count];
};

$small = [
    'bare code' => ["250\r\n", 1],
    'two replies' => ["250 2.1.0 ok\r\n550-5.1.1 no\r\n550 5.1.1 such user\r\n", 2],
    'bare LF' => ["250-a\n250 b\r\n", 1],
    'bare CR inside' => ["250 a\rb\r\n", 1],
    'empty texts' => ["250-\r\n250 \r\n", 1],
    'trailing CR kept once' => ["250 x\r\r\n", 1],
];

dataset('every split point gives the same replies', $small, function (string $bytes, int $count) use ($parse): void {
    $expected = $parse([$bytes], $count);
    foreach (Prop::everySplit($bytes) as $offset => $chunks) {
        Assert::same($expected, $parse($chunks, $count), "split at {$offset}");
    }
});

dataset('every pair of split points gives the same replies', $small, function (string $bytes, int $count) use ($parse): void {
    $expected = $parse([$bytes], $count);
    $n = \strlen($bytes);
    for ($i = 0; $i <= $n; $i++) {
        for ($j = $i; $j <= $n; $j++) {
            $chunks = ['', \substr($bytes, 0, $i), '', \substr($bytes, $i, $j - $i), \substr($bytes, $j)];
            Assert::same($expected, $parse($chunks, $count), "splits at {$i} and {$j}");
        }
    }
});

test('random reply sequences in random pieces with empty chunks parse identically', function () use ($parse, $randomReplies): void {
    Prop::forAll(
        static function (Prop $r) use ($randomReplies): array {
            [$bytes, $count] = $randomReplies($r);
            return [$bytes, $count, $r->split($bytes, $r->pick([1, 2, 5, 40]), 20)];
        },
        static function (array $case) use ($parse): void {
            [$bytes, $count, $chunks] = $case;
            Assert::same($parse([$bytes], $count), $parse($chunks, $count));
        },
        1000,
    );
});

test('a reply at the caps (256 lines, a 16 KiB line) parses identically in random pieces', function () use ($parse): void {
    $bytes = \str_repeat("250-" . \str_repeat('k', 100) . "\r\n", 254) . '250-' . \str_repeat('L', Wire::MAX_LINE - 4) . "\r\n250 end\r\n";
    $expected = $parse([$bytes], 1);
    Assert::count(256, $expected['replies'][0][1]);
    Prop::forAll(
        static fn (Prop $r): array => $r->split($bytes, $r->pick([700, 5000, 20000]), 5),
        static fn (array $chunks): bool => $parse($chunks, 1) === $expected,
        40,
    );
});

test('a reply cut off by EOF fails the same way whatever the split', function () use ($parse): void {
    $bytes = "250 ok\r\n421 4.4.2 cut";
    foreach (Prop::everySplit($bytes) as $offset => $chunks) {
        Assert::same(250, $parse($chunks, 1)['replies'][0][0], "split at {$offset}");
        Assert::throws(\Tehsmtp\SmtpException::class, fn () => $parse($chunks, 2), \Tehsmtp\Reason::ConnectionLost);
    }
});
