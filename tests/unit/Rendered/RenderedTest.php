<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DkimCanon;
use Tehsmtp\Message;
use Tehsmtp\Rendered;
use Tehsmtp\Spool;

require_once __DIR__ . '/../Renderer/MessageKit.php';

/*
 * Rendered (§2.6, §6.1, I4): the immutable trust boundary. size() is exactly the bytes chunks()
 * streams (the SIZE= value and the DATA bytes before dot-stuffing); chunks() never yields '';
 * withPrepended() shares the SAME Spool and carries the bodyHash() cache (D32); bodyHash() is
 * DkimCanon over the spooled body. The constructor refuses a header section that breaks §6.1.
 */

/** A spool holding $body (php://temp). */
$spoolOf = static function (string $body): Spool {
    $spool = Spool::open(null, 1 << 20);
    $spool->write($body);
    return $spool;
};

/** The body octets of a Rendered (everything after the headers and the blank line). */
$bodyOf = static fn (Rendered $r): string => \substr(MessageKit::stream($r), \strlen($r->headers) + 2);

test('Rendered: size() equals the streamed bytes for random messages, any chunk size (I4, property)', function () use ($bodyOf): void {
    Prop::forAll(
        static function (Prop $r): array {
            return [
                'text' => $r->chance(70) ? $r->utf8(0, 400) . $r->pick(['', "\n", "\r\n", "\r"]) : null,
                'html' => $r->chance(50) ? '<p>' . $r->ascii(0, 300) . '</p>' : null,
                'attachments' => \array_map(static fn (): string => $r->bytes(0, $r->pick([10, 200, 3000])), \range(1, $r->int(0, 3))),
                'size' => $r->pick([1, 7, 76, 4096, 65536, 1 << 20]),
            ];
        },
        static function (array $case) use ($bodyOf): bool {
            $m = MessageKit::message()->from('a@x.example')->to('b@x.example')->subject('size');
            if ($case['text'] !== null) {
                $m->text($case['text']);
            }
            if ($case['html'] !== null) {
                $m->html($case['html']);
            }
            foreach ($case['attachments'] as $i => $bytes) {
                $m->attachData($bytes, "a{$i}.bin");
            }
            $rendered = MessageKit::renderer()->render($m);
            try {
                $bytes = MessageKit::stream($rendered, $case['size']);
                Assert::same($rendered->size(), \strlen($bytes), 'size() is the octets streamed');
                Assert::same(\strlen($rendered->headers) + 2 + $rendered->bodySize, $rendered->size());
                Assert::bytes($bytes, MessageKit::stream($rendered), 'every iteration starts from the beginning, any chunk size');
                Assert::same($rendered->bodySize, \strlen($bodyOf($rendered)));
            } finally {
                $rendered->spool()->close();
            }
            return true;
        },
        150,
    );
});

test('Rendered: chunks() yields the headers, then "\r\n", then body chunks of exactly $size octets; never \'\'', function (): void {
    $rendered = MessageKit::renderer()->render(MessageKit::simple()->attachData(\str_repeat('b', 200000), 'b.bin'));
    try {
        $chunks = \iterator_to_array($rendered->chunks(1000), false);
        Assert::same([$rendered->headers, "\r\n"], \array_slice($chunks, 0, 2));
        $body = \array_slice($chunks, 2);
        Assert::same([1000], \array_values(\array_unique(\array_map('strlen', \array_slice($body, 0, -1)))));
        Assert::true(\strlen(\end($body)) >= 1 && \strlen(\end($body)) <= 1000);
        Assert::throws(\LogicException::class, fn () => $rendered->chunks(0), null, 'at least 1');
    } finally {
        $rendered->spool()->close();
    }
    $empty = MessageKit::renderer()->render(MessageKit::message()->from('a@x.example'));
    try {
        Assert::same(0, $empty->bodySize);
        Assert::same([$empty->headers, "\r\n"], \iterator_to_array($empty->chunks(), false), 'an empty body yields no chunk at all');
    } finally {
        $empty->spool()->close();
    }
});

test('Rendered: withPrepended() puts fields on top and shares the SAME Spool; the unsigned one closes nothing (D32)', function () use ($bodyOf): void {
    $rendered = MessageKit::renderer()->render(MessageKit::simple());
    $signed = $rendered->withPrepended("DKIM-Signature: v=1; a=rsa-sha256;\r\n\tb=AAAA\r\n", "X-Second: two\r\n");
    Assert::same($rendered->spool(), $signed->spool(), 'the same Spool object');
    Assert::same("DKIM-Signature: v=1; a=rsa-sha256;\r\n\tb=AAAA\r\nX-Second: two\r\n" . $rendered->headers, $signed->headers);
    Assert::same($rendered->size() + \strlen("DKIM-Signature: v=1; a=rsa-sha256;\r\n\tb=AAAA\r\nX-Second: two\r\n"), $signed->size());
    Assert::same([$rendered->bodySize, $rendered->needsSmtpUtf8, $rendered->messageId, $rendered->warnings],
        [$signed->bodySize, $signed->needsSmtpUtf8, $signed->messageId, $signed->warnings]);
    $body = $bodyOf($rendered);
    unset($rendered);
    \gc_collect_cycles();
    try {
        Assert::bytes($body, $bodyOf($signed), 'the body is still readable after the unsigned Rendered is gone');
        $again = $signed->withPrepended("X-Third: 3\r\n")->withPrepended("X-Fourth: 4\r\n");
        Assert::true(\str_starts_with($again->headers, "X-Fourth: 4\r\nX-Third: 3\r\nDKIM-Signature:"));
        Assert::bytes($body, $bodyOf($again));
    } finally {
        $signed->spool()->close();
    }
});

dataset('Rendered: withPrepended() takes only complete header fields (a library bug otherwise)', [
    'no CRLF' => ["X-A: b"],
    'a bare LF' => ["X-A: b\n"],
    'two fields in one' => ["X-A: b\r\nX-B: c\r\n"],
    'a blank line' => ["X-A: b\r\n\r\n"],
    'not a field' => ["just text\r\n"],
    'a leading fold' => ["\tX-A: b\r\n"],
    'an empty string' => [''],
    'a bad fold' => ["X-A: b\r\nc\r\n"],
], function (string $field): void {
    $rendered = MessageKit::renderer()->render(MessageKit::simple());
    try {
        Assert::throws(\LogicException::class, fn () => $rendered->withPrepended($field));
    } finally {
        $rendered->spool()->close();
    }
});

test('Rendered: bodyHash() is DkimCanon over the spooled body, cached, and the cache survives withPrepended()', function () use ($bodyOf): void {
    $rendered = MessageKit::renderer()->render(MessageKit::simple()->text("  leading\tand  inner  \r\n\r\ntrailing  \n\n\n"));
    $body = $bodyOf($rendered);
    foreach ([true, false] as $relaxed) {
        $canon = new DkimCanon($relaxed);
        $canon->push($body);
        Assert::bytes($canon->digest(), $rendered->bodyHash($relaxed), $relaxed ? 'relaxed' : 'simple');
    }
    Assert::same(32, \strlen($rendered->bodyHash(true)), 'the raw SHA-256');
    Assert::notSame($rendered->bodyHash(true), $rendered->bodyHash(false));
    $rendered->spool()->close();
    Assert::same(32, \strlen($rendered->bodyHash(false)), 'cached: no read after close()');

    $fresh = MessageKit::renderer()->render(MessageKit::simple());
    $relaxedHash = $fresh->bodyHash(true);   // only relaxed is computed before withPrepended()
    $signed = $fresh->withPrepended("X-A: b\r\n");
    $fresh->spool()->close();
    Assert::same($relaxedHash, $signed->bodyHash(true), 'carried by withPrepended(): not read again (the spool is closed now)');
    Assert::throws(\LogicException::class, fn () => $signed->bodyHash(false), null, 'closed');
});

test('Rendered: the empty body hashes to the RFC 6376 values (relaxed "", simple "\r\n")', function (): void {
    $rendered = MessageKit::renderer()->render(MessageKit::message()->from('a@x.example'));
    try {
        Assert::same('47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=', \base64_encode($rendered->bodyHash(true)));
        Assert::same('frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=', \base64_encode($rendered->bodyHash(false)));
    } finally {
        $rendered->spool()->close();
    }
});

dataset('Rendered: the constructor refuses header sections that break §6.1 (a library bug)', [
    'empty' => ['', false],
    'no final CRLF' => ["X-A: b", false],
    'a bare LF' => ["X-A: b\nX-B: c\r\n", false],
    'a bare CR' => ["X-A: b\rc\r\n", false],
    'a blank line' => ["X-A: b\r\n\r\nX-B: c\r\n", false],
    'a whitespace-only line' => ["X-A: b\r\n \r\n", false],
    'a continuation first' => [" X-A: b\r\n", false],
    'a line that is not a field' => ["X-A: b\r\nnot a field\r\n", false],
    'NUL' => ["X-A: b\0\r\n", false],
    'a line of 999 octets' => ['X-A: ' . \str_repeat('b', 994) . "\r\n", false],
    '8-bit without needsSmtpUtf8' => ["From: jürgen@example.de\r\n", false],
    'invalid UTF-8 with needsSmtpUtf8' => ["From: j\xFCrgen@example.de\r\n", true],
], function (string $headers, bool $utf8) use ($spoolOf): void {
    $spool = $spoolOf("x\r\n");
    try {
        Assert::throws(\LogicException::class, fn () => new Rendered($headers, $spool, 3, $utf8, '<a@b>', []), null, 'a tehsmtp bug');
    } finally {
        $spool->close();
    }
});

test('Rendered: the constructor accepts a valid section, UTF-8 only with needsSmtpUtf8, and checks bodySize', function () use ($spoolOf): void {
    $spool = $spoolOf("x\r\n");
    try {
        $r = new Rendered("From: jürgen@example.de\r\nX-A: b\r\n\tc\r\nX-B: " . \str_repeat('b', 993) . "\r\n", $spool, 3, true, '<a@b>', ['w: x']);
        Assert::same([3, true, '<a@b>', ['w: x']], [$r->bodySize, $r->needsSmtpUtf8, $r->messageId, $r->warnings]);
        Assert::throws(\LogicException::class, fn () => new Rendered("X-A: b\r\n", $spool, 4, false, '<a@b>', []), null, 'bodySize 4');
    } finally {
        $spool->close();
    }
});
