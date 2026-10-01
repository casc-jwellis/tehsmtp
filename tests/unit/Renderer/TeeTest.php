<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Renderer;
use Tehsmtp\Spool;

require_once __DIR__ . '/MessageKit.php';

/*
 * The validator tee (§6.1, §9.4 chunk-invariance harness): every body byte the Renderer writes
 * passes Renderer::write() on its way into the Spool, which checks the wire rules (no NUL, no
 * octet above 0x7F, CR and LF only as CRLF, lines of at most 998 octets, a non-empty body ending
 * in CRLF). A breach is a library bug (\LogicException). The verdict and the spooled bytes must
 * not depend on how the body is split into writes, '' writes included, so the tee is driven here
 * directly (white-box, through reflection) at every split point and at random splits.
 */

/**
 * Feeds $pieces through a Renderer's tee into a fresh Spool, then the end-of-body check.
 * Returns the spooled bytes, or the \LogicException's message.
 *
 * @param list<string> $pieces
 */
$tee = static function (array $pieces): string {
    $renderer = MessageKit::renderer();
    $spool = Spool::open(null, 1 << 20);
    $property = new \ReflectionProperty(Renderer::class, 'spool');
    $property->setValue($renderer, $spool);
    try {
        foreach ($pieces as $piece) {
            $renderer->write($piece);
        }
        (new \ReflectionMethod(Renderer::class, 'finishBody'))->invoke($renderer);
        $spool->rewind();
        $out = '';
        while (($chunk = $spool->read(65536)) !== '') {
            $out .= $chunk;
        }
        return $out;
    } catch (\LogicException $e) {
        return 'breach: ' . $e->getMessage();
    } finally {
        $property->setValue($renderer, null);
        $spool->close();
    }
};

$valid = [
    'the empty body' => '',
    'one line' => "abc\r\n",
    'blank lines' => "\r\n\r\n\r\n",
    'a 998-octet line' => \str_repeat('x', 998) . "\r\n",
    'two 998-octet lines' => \str_repeat(\str_repeat('y', 998) . "\r\n", 2),
    'controls other than CR, LF and NUL' => "\x01\x07\t\x0C\x1B\x7F\r\n",
    'dots and From' => ".\r\n..\r\nFrom x\r\n",
];

$invalid = [
    'a bare LF' => ["a\nb\r\n", 'a bare CR or LF'],
    'a bare CR' => ["a\rb\r\n", 'a bare CR or LF'],
    'LF CR' => ["a\n\r\n", 'a bare CR or LF'],
    'CR CR LF' => ["a\r\r\n", 'a bare CR or LF'],
    'a CR at the very end' => ["a\r\n\r", 'a bare CR at the end'],
    'NUL' => ["a\0\r\n", 'octet 0x00'],
    'an 8-bit octet (S1)' => ["caf\xC3\xA9\r\n", 'octet 0xC3'],
    'a 999-octet line' => [\str_repeat('x', 999) . "\r\n", 'longer than 998'],
    'a 999-octet last line' => ["a\r\n" . \str_repeat('x', 999), 'longer than 998'],
    'no final CRLF' => ["a\r\nb", 'does not end in CRLF'],
];

dataset('Renderer tee: valid bodies pass unchanged, whatever the split (empty writes included)', $valid, function (string $body) use ($tee): void {
    Assert::bytes($body, $tee([$body]), 'in one write');
    foreach (Prop::everySplit($body) as $pieces) {
        Assert::bytes($body, $tee($pieces), 'split at offset ' . \strlen($pieces[0]));
    }
    Assert::bytes($body, $tee(\str_split($body) ?: ['']), 'one byte per write');
});

dataset('Renderer tee: each breach is caught at every split point', $invalid, function (string $body, string $contains) use ($tee): void {
    Assert::contains($contains, $tee([$body]));
    foreach (Prop::everySplit($body) as $pieces) {
        Assert::contains($contains, $tee($pieces), 'split at offset ' . \strlen($pieces[0]));
    }
    Assert::contains($contains, $tee(\str_split($body)), 'one byte per write');
});

test('Renderer tee: large bodies at random splits, with \'\' writes (65536·k bytes and a 998-octet line across a split)', function () use ($tee): void {
    $line = \str_repeat('z', 78) . "\r\n";
    $bodies = [];
    foreach ([1, 2, 3] as $k) {
        $block = \str_repeat($line, 819) . \str_repeat('z', 14) . "\r\n";   // exactly 65536 octets
        $bodies[] = \str_repeat($block, $k);
    }
    $bodies[] = \str_repeat(\str_repeat('w', 998) . "\r\n", 200);
    Prop::forAll(
        static fn (Prop $r): array => [$r->int(0, \count($bodies) - 1), $r->next()],
        static function (array $case) use ($bodies, $tee): bool {
            [$index, $seed] = $case;
            $r = new Prop((string) $seed);
            $body = $bodies[$index];
            Assert::bytes($body, $tee($r->split($body, 4096)));
            $broken = \substr_replace($body, "\n", $r->int(0, \strlen($body) - 1), 1);
            $verdict = $tee($r->split($broken, 4096));
            Assert::true($verdict === $broken || \str_starts_with($verdict, 'breach: '), 'a replaced byte is either harmless or caught');
            return true;
        },
        40,
    );
});
