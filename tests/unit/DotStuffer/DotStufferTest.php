<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DotStuffer;

/*
 * DotStuffer (§3.9, V6): streaming dot-stuffing equals whole-string stuffing for every split of
 * every CRLF-clean body, including '' chunks, a CR held back across chunks, the empty body and
 * bodies of 65536·k bytes with a "." line at the chunk boundary (the chunk-invariance harness, §9.4).
 */

/** The oracle: whole-string stuffing (RFC 5321 §4.5.2). */
$stuffAll = static fn (string $body): string => (\str_starts_with($body, '.') ? '.' : '') . \str_replace("\r\n.", "\r\n..", $body);

/** Pushes every chunk through one DotStuffer, then finish(). */
$stuffChunks = static function (array $chunks): string {
    $stuffer = new DotStuffer();
    $out = '';
    foreach ($chunks as $chunk) {
        $out .= $stuffer->push($chunk);
    }
    $stuffer->finish();
    return $out;
};

/** A random CRLF-clean body ending in CRLF (or empty), built from dot-heavy tokens. */
$randomBody = static function (Prop $r): string {
    $body = '';
    for ($lines = $r->int(0, 12); $lines > 0; $lines--) {
        $body .= $r->pick(['', '.', '..', '...', '.a', 'a.', 'a', 'a.b', '. ', 'From x']) . $r->from('.a', 0, 3) . "\r\n";
    }
    return $body;
};

$small = [
    'empty' => '',
    'CRLF' => "\r\n",
    'dot line' => ".\r\n",
    'two dots' => "..\r\n",
    'leading dot' => ".a\r\n",
    'dot after line' => "a\r\n.\r\n",
    'blank then dot' => "\r\n.\r\n",
    'dots everywhere' => ".\r\n..\r\n.a.\r\n\r\n.\r\n",
    'terminator-like' => "a\r\n.\r\nb\r\n",
    'mid-line dots' => "a.b.c\r\n",
];

dataset('every split point of a small body gives whole-string stuffing', $small, function (string $body) use ($stuffAll, $stuffChunks): void {
    $expected = $stuffAll($body);
    foreach (Prop::everySplit($body) as $offset => $chunks) {
        Assert::same($expected, $stuffChunks($chunks), "split at {$offset}");
    }
});

dataset('every pair of split points of a small body gives whole-string stuffing', $small, function (string $body) use ($stuffAll, $stuffChunks): void {
    $expected = $stuffAll($body);
    $n = \strlen($body);
    for ($i = 0; $i <= $n; $i++) {
        for ($j = $i; $j <= $n; $j++) {
            $chunks = ['', \substr($body, 0, $i), '', \substr($body, $i, $j - $i), \substr($body, $j), ''];
            Assert::same($expected, $stuffChunks($chunks), "splits at {$i} and {$j}");
        }
    }
});

test('random bodies in random 1-4 byte pieces with \'\' chunks equal whole-string stuffing (V6)', function () use ($stuffAll, $stuffChunks, $randomBody): void {
    Prop::forAll(
        static fn (Prop $r): array => $r->split($randomBody($r), 4, 20),
        static fn (array $chunks): bool => $stuffChunks($chunks) === $stuffAll(\implode('', $chunks)),
        2000,
    );
});

test('random bodies in larger pieces equal whole-string stuffing', function () use ($stuffAll, $stuffChunks, $randomBody): void {
    Prop::forAll(
        static fn (Prop $r): array => $r->split($randomBody($r) . $randomBody($r), 64, 10),
        static fn (array $chunks): bool => $stuffChunks($chunks) === $stuffAll(\implode('', $chunks)),
        500,
    );
});

test('the stuffed data never contains the end-of-data sequence CRLF.CRLF (I5)', function () use ($stuffChunks, $randomBody): void {
    Prop::forAll(
        static fn (Prop $r): array => $r->split($randomBody($r), 5),
        static fn (array $chunks): bool => !\str_contains("\r\n" . $stuffChunks($chunks), "\r\n.\r\n"),
        1000,
    );
});

/**
 * A body of 65536·$k bytes of 64-byte CRLF lines. With $dotAt (a multiple of 64, or 3 less), the
 * 64-byte line holding that offset becomes two lines, so that a dot line starts exactly there.
 */
$sizedBody = static function (int $k, ?int $dotAt): string {
    $body = \str_repeat(\str_repeat('y', 62) . "\r\n", 1024 * $k);
    if ($dotAt !== null) {
        $line = \intdiv($dotAt, 64) * 64;
        $patch = $dotAt === $line ? ".\r\n" . \str_repeat('y', 59) . "\r\n" : \str_repeat('y', 59) . "\r\n.\r\n";
        $body = \substr_replace($body, $patch, $line, 64);
    }
    return $body;
};

foreach ([1, 2, 3] as $k) {
    // For k = 1 the chunk boundary is the end of the data, so the "boundary" dot line is the first line.
    $cases = ['no dot line' => null, 'dot line at a chunk boundary' => $k === 1 ? 0 : 65536, 'dot line ending a chunk' => 65533];
    foreach ($cases as $label => $dotAt) {
        test("a body of 65536·{$k} bytes, {$label}, in 65536-byte chunks with '' chunks", function () use ($k, $dotAt, $sizedBody, $stuffAll, $stuffChunks): void {
            $body = $sizedBody($k, $dotAt);
            Assert::same(65536 * $k, \strlen($body));
            if ($dotAt !== null) {
                Assert::same(".\r\n", \substr($body, $dotAt, 3));
            }
            $headers = "Subject: x\r\nFrom: a@example.org\r\n";
            $chunks = [$headers, "\r\n"];   // as Rendered::chunks() yields them: headers, separator, body
            foreach (\str_split($body, 65536) as $chunk) {
                \array_push($chunks, '', $chunk, '');   // chunks() never yields '', but the stuffer must not care
            }
            Assert::same($stuffAll($headers . "\r\n" . $body), $stuffChunks($chunks));
        });
    }
}

test('a CRLF split across chunks is still seen: the CR is held back', function (): void {
    $s = new DotStuffer();
    Assert::same('a', $s->push("a\r"));
    Assert::same("\r\n..b", $s->push("\n.b"));
    Assert::same("\r\n", $s->push("\r\n"));
    $s->finish();
});

test('a lone CR chunk is held back and changes nothing', function (): void {
    $s = new DotStuffer();
    Assert::same("x\r\n", $s->push("x\r\n"));
    Assert::same('', $s->push("\r"));
    Assert::same('', $s->push(''));
    Assert::same("\r\n..\r\n", $s->push("\n.\r\n"));
    $s->finish();
});

test('an empty chunk never changes the state (P11, Y15)', function (): void {
    $s = new DotStuffer();
    Assert::same("a\r\n", $s->push("a\r\n"));
    Assert::same('', $s->push(''));
    Assert::same('..x', $s->push('.x'), 'still at a line start after the empty chunk');
    Assert::same('', $s->push(''));
    Assert::same('.y', $s->push('.y'), 'mid-line: no stuffing, even after an empty chunk');
    Assert::same("\r\n", $s->push("\r\n"));
    $s->finish();
});

test('the first line is included: a leading dot is doubled', function (): void {
    $s = new DotStuffer();
    Assert::same("..\r\n", $s->push(".\r\n"));
});

test('the empty body finishes cleanly (§3.9: the separator CRLF ends the data)', function (): void {
    $s = new DotStuffer();
    $s->finish();
    $s = new DotStuffer();
    Assert::same('', $s->push(''));
    $s->finish();
});

test('finish() refuses data that does not end with CRLF, or a CR held back', function (): void {
    foreach (['no CRLF' => 'abc', 'bare CR' => "abc\r\n\r", 'dot only' => '.'] as $label => $body) {
        $s = new DotStuffer();
        $s->push($body);
        Assert::throws(\LogicException::class, fn () => $s->finish(), null, 'CRLF');
    }
});
