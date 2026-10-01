<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DotStuffer;
use Tehsmtp\MessageException;

require_once __DIR__ . '/MessageKit.php';

/*
 * The render-side smuggling corpus (§9.4 "Smuggling", I5, P10): text bodies with "\n.\n",
 * "\n.\r\n", "\r\n.\n", "\r.\r" and a leading "." reach the wire as CRLF-only lines, and after
 * dot-stuffing the data holds exactly one end-of-data sequence, the library's final CRLF.CRLF.
 * Bodies of exactly 65536·k octets, with and without a "." line at a chunk boundary, and ''
 * chunks injected at every position give the same stuffed bytes as whole-string stuffing.
 */

/** The DATA bytes: every chunk through a DotStuffer, then the terminator in its own write (§3.7). */
$wire = static function (array $chunks): string {
    $stuffer = new DotStuffer();
    $out = '';
    foreach ($chunks as $chunk) {
        $out .= $stuffer->push($chunk);
    }
    $stuffer->finish();
    return $out . ".\r\n";
};

/** Whole-string stuffing (RFC 5321 §4.5.2), the reference. */
$stuffWhole = static fn (string $data): string => (string) \preg_replace('/^\./m', '..', $data) . ".\r\n";

$corpus = [
    'LF dot LF' => "a\n.\nb",
    'LF dot CRLF' => "a\n.\r\nb",
    'CRLF dot LF' => "a\r\n.\nb",
    'CR dot CR' => "a\r.\rb",
    'CR dot CR LF' => "a\r.\r\nb",
    'a leading dot' => ".first line\n.\n",
    'only a dot' => '.',
    'dot dot' => "..\n",
    'a dot at the end without a newline' => "text\n.",
    'many terminators' => \str_repeat("\r\n.\r\n\n.\n\r.\r", 20),
    'the empty body' => '',
];

dataset('Smuggling: text bodies reach the wire CRLF-only, with exactly one end-of-data sequence', $corpus, function (string $text) use ($wire, $stuffWhole): void {
    if (!\class_exists(DotStuffer::class)) {
        skip('DotStuffer (src/Protocol.php) is not there yet');
    }
    foreach (['text', 'html'] as $setter) {
        $rendered = MessageKit::renderer()->render(MessageKit::message()->from('a@x.example')->to('b@x.example')->{$setter}($text));
        try {
            $bytes = MessageKit::stream($rendered);
            Assert::false((bool) \preg_match('/\r(?!\n)|(?<!\r)\n/', $bytes), "{$setter}: no bare CR or LF in the rendered bytes");
            $data = $wire(\iterator_to_array($rendered->chunks(), false));
            Assert::bytes($stuffWhole($bytes), $data, "{$setter}: streaming stuffing equals whole-string stuffing");
            Assert::same(\strlen($data) - 5, \strpos($data, "\r\n.\r\n"), "{$setter}: the only CRLF.CRLF is the terminator");
            Assert::true(\str_ends_with($data, "\r\n.\r\n"));
        } finally {
            $rendered->spool()->close();
        }
    }
});

test('Smuggling: NUL in a body is refused at the setter (MessageException, injection)', function (): void {
    foreach (["a\0b", "\0", "a\r\n.\0\r\n"] as $text) {
        Assert::true(Assert::throws(MessageException::class, fn () => MessageKit::message()->text($text))->injection);
        Assert::true(Assert::throws(MessageException::class, fn () => MessageKit::message()->html($text))->injection);
    }
});

/** A 7bit body of exactly 65536·$k octets whose later 64 KiB blocks start with $first. */
$blockBody = static function (int $k, string $first): string {
    $line = \str_repeat('x', 78) . "\r\n";
    $blocks = [];
    for ($i = 0; $i < $k; $i++) {
        $block = \str_repeat($line, 819) . \str_repeat('x', 14) . "\r\n";   // 819·80 + 16 = 65536
        $blocks[] = $i > 0 ? \substr_replace($block, $first, 0, \strlen($first)) : $block;
    }
    return \implode('', $blocks);
};

dataset('Smuggling: bodies of 65536·k octets, a "." line at the chunk boundary or not, \'\' chunks at every position', [
    'k=1' => [1, 'x'],
    'k=2' => [2, 'x'],
    'k=3' => [3, 'x'],
    'k=2, a "." line at the boundary' => [2, ".\r\n"],
    'k=3, "." lines at both boundaries' => [3, ".\r\n"],
    'k=3, a line starting with "." at the boundaries' => [3, '.x'],
], function (int $k, string $first) use ($blockBody, $wire, $stuffWhole): void {
    if (!\class_exists(DotStuffer::class)) {
        skip('DotStuffer (src/Protocol.php) is not there yet');
    }
    $body = $blockBody($k, $first);
    Assert::same(65536 * $k, \strlen($body));
    $rendered = MessageKit::renderer()->render(MessageKit::message()->from('a@x.example')->to('b@x.example')->text($body));
    try {
        Assert::same(65536 * $k, $rendered->bodySize, 'the body is exactly 65536·k octets (7bit, already ending in CRLF)');
        $chunks = \iterator_to_array($rendered->chunks(), false);
        Assert::same(2 + $k, \count($chunks), 'headers, CRLF and k full chunks: no empty chunk at the end');
        Assert::same([65536], \array_values(\array_unique(\array_map('strlen', \array_slice($chunks, 2)))));
        $expected = $stuffWhole(\implode('', $chunks));
        Assert::bytes($expected, $wire($chunks));
        for ($at = 0; $at <= \count($chunks); $at++) {
            $withEmpty = $chunks;
            \array_splice($withEmpty, $at, 0, ['']);
            Assert::bytes($expected, $wire($withEmpty), "'' injected at position {$at}");
        }
        $everywhere = [''];
        foreach ($chunks as $chunk) {
            \array_push($everywhere, $chunk, '');
        }
        Assert::bytes($expected, $wire($everywhere), "'' between all chunks");
        if ($first !== 'x') {
            Assert::same($k - 1, \substr_count($expected, "\r\n.."), 'each boundary dot is doubled');
        }
        Assert::same(\strlen($expected) - 5, \strpos($expected, "\r\n.\r\n"), 'one end-of-data sequence');
    } finally {
        $rendered->spool()->close();
    }
});
