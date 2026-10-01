<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\MessageException;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;

require_once __DIR__ . '/../Renderer/MessageKit.php';

/*
 * Attachments and inline parts (§6.2, §6.6; §9.4 "Attachment paths"): attach() and embed() take
 * only a file path, checked at the call and streamed at every render; names are cleaned; the
 * MIME type is the caller's (validated, parameters and composite types refused) or inferred
 * (finfo, the extension map, application/octet-stream; an inferred message/* or multipart/*
 * becomes application/octet-stream).
 */

/** An .eml that finfo recognises as message/rfc822. */
const ATTACH_EML = "From: Ann <a@x.example>\r\nTo: b@y.example\r\nSubject: hi\r\nDate: Fri, 02 Jan 2026 03:04:05 +0000\r\n"
    . "Message-ID: <1@x.example>\r\n\r\nHello\r\n";

/** The attachment and inline leaves of a rendered message (everything after the first leaf). */
$files = static fn (array $entity): array => \array_values(\array_filter(MimeDecoder::leaves($entity),
    static fn (array $leaf): bool => MimeDecoder::header($leaf, 'Content-Disposition') !== null));

dataset('Message: attach() and embed() check the path at the call: MessageException(attachment[i])', [
    'a missing file' => [static fn (string $dir): string => $dir . '/missing.pdf', 'not a file'],
    'a directory' => [static fn (string $dir): string => $dir, 'not a file'],
    'the empty path' => [static fn (string $dir): string => '', 'give a file path'],
    'a php:// stream' => [static fn (string $dir): string => 'php://memory', 'give a file path'],
    'an http:// URL' => [static fn (string $dir): string => 'http://example.com/x.pdf', 'give a file path'],
    'a file:// URL' => [static fn (string $dir): string => 'file://' . $dir . '/a.txt', 'give a file path'],
    'a compress.zlib:// wrapper' => [static fn (string $dir): string => 'compress.zlib://' . $dir . '/a.txt', 'give a file path'],
], function (\Closure $path, string $contains): void {
    MessageKit::withDir('attach', function (string $dir) use ($path, $contains): void {
        MessageKit::file($dir, 'a.txt', 'a');
        $m = MessageKit::message()->attach($dir . '/a.txt');
        $e = Assert::throws(MessageException::class, fn () => $m->attach($path($dir)), null, $contains);
        Assert::same(['attachment[1]', false], [$e->field, $e->injection], 'attach(): the index of the new attachment');
        $e = Assert::throws(MessageException::class, fn () => $m->embed($path($dir)), null, $contains);
        Assert::same(['attachment[0]', false], [$e->field, $e->injection], 'embed(): the index of the new inline part');
        Assert::count(1, $m->snapshot()['attachments'], 'nothing was added');
        Assert::count(0, $m->snapshot()['inline']);
    });
});

test('Message: an unreadable file is refused at the call (POSIX permissions)', function (): void {
    if (\PHP_OS_FAMILY === 'Windows') {
        skip('Windows has no permission bits that make a file unreadable to its owner (chmod only sets read-only)');
    }
    MessageKit::withDir('attach', function (string $dir): void {
        $path = MessageKit::file($dir, 'secret.pdf', 'x');
        \chmod($path, 0);
        try {
            if (\is_readable($path)) {
                skip('running as a user who can read any file (root)');
            }
            Assert::same('attachment[0]', Assert::throws(MessageException::class, fn () => MessageKit::message()->attach($path), null, 'not readable')->field);
            Assert::same('attachment[0]', Assert::throws(MessageException::class, fn () => MessageKit::message()->embed($path), null, 'not readable')->field);
        } finally {
            \chmod($path, 0600);
        }
    });
});

test('Message: a path with a control character is injection', function (): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->attach("a.pdf\0.txt"));
    Assert::same(['attachment[0]', true], [$e->field, $e->injection]);
    Assert::true(Assert::throws(MessageException::class, fn () => MessageKit::message()->embed("a\r\n.png"))->injection);
});

test('Message: names come from the path (directory parts stripped) or the name: override (RFC 2231)', function () use ($files): void {
    MessageKit::withDir('attach', function (string $dir) use ($files): void {
        \mkdir($dir . '/sub');
        $plain = MessageKit::file($dir . '/sub', 'invoice-1042.pdf', "%PDF-1.4\n");
        $other = MessageKit::file($dir, 'ueberweisung.bin', 'data');
        $m = MessageKit::simple()->attach($plain)->attach($other, name: 'Überweisung.pdf', type: 'application/pdf')
            ->attachData('x', '../../etc/passwd')->attachData('y', 'C:\\Users\\ann\\Q3 report.xlsx');
        $leaves = $files(MessageKit::decode($m));
        Assert::same(['invoice-1042.pdf', 'Überweisung.pdf', 'passwd', 'Q3 report.xlsx'],
            \array_map(static fn (array $l): string => Rfc2231Decoder::parse((string) MimeDecoder::header($l, 'Content-Disposition'))['params']['filename*']
                ?? Rfc2231Decoder::parse((string) MimeDecoder::header($l, 'Content-Disposition'))['params']['filename'], $leaves));
        $disposition = Rfc2231Decoder::parse((string) MimeDecoder::header($leaves[1], 'Content-Disposition'));
        Assert::same(['attachment', '_berweisung.pdf', 'Überweisung.pdf'], [$disposition['value'], $disposition['params']['filename'], $disposition['params']['filename*']],
            'filename*=utf-8\'\'... plus the ASCII fallback');
        Assert::same(['_berweisung.pdf', 'Überweisung.pdf'], [$leaves[1]['params']['name'], $leaves[1]['params']['name*']], 'Content-Type name= matches');
        Assert::same(['application/pdf', "data"], [$leaves[1]['type'], $leaves[1]['content']], 'the type: override is used as given');
        Assert::same('"Q3 report.xlsx"', \explode('filename=', (string) MimeDecoder::header($leaves[3], 'Content-Disposition'))[1], 'an ASCII name with SP is a quoted-string');
    });
});

dataset('Message: bad attachment names are refused (field attachment[i].name)', [
    'CRLF' => ["a\r\nContent-Type: text/html", true],
    'NUL' => ["a\0.pdf", true],
    'a C1 control' => ["a\u{85}.pdf", true],
    'only directories' => ['dir/', false],
    'dot-dot' => ['..', false],
    'empty' => ['', false],
    'spaces only' => ['   ', false],
    'invalid UTF-8' => ["\xFF.pdf", false],
], function (string $name, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->attachData('x', 'ok.txt')->attachData('x', $name));
    Assert::same(['attachment[1].name', $injection], [$e->field, $e->injection]);
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->embedData('x', $name));
    Assert::same(['attachment[0].name', $injection], [$e->field, $e->injection]);
});

dataset('Message: explicit MIME types: type/subtype tokens only, lower-cased; no parameters, no composites (§6.6)', [
    'parameters (charset and name belong to the library)' => ['text/plain; name="x.exe"', true, 'without parameters'],
    'a parameter without a space' => ['text/plain;charset=utf-8', true, 'without parameters'],
    'quotes' => ['"text/plain"', true, 'without parameters'],
    'no subtype' => ['text', false, 'type/subtype'],
    'an empty subtype' => ['text/', false, 'type/subtype'],
    'two slashes' => ['text/plain/x', false, 'type/subtype'],
    'SP' => ['text/ plain', true, 'type/subtype'],
    'CRLF' => ["text/plain\r\nX-A: b", true, 'control character'],
    'non-ASCII' => ['text/plaïn', true, 'type/subtype'],
    'message/rfc822 (base64 would break RFC 2046)' => ['message/rfc822', false, 'cannot be attached'],
    'Message/RFC822 in any case' => ['Message/RFC822', false, 'cannot be attached'],
    'message/global' => ['message/global', false, 'cannot be attached'],
    'multipart/mixed' => ['multipart/mixed', false, 'cannot be attached'],
], function (string $type, bool $injection, string $contains): void {
    MessageKit::withDir('attach', function (string $dir) use ($type, $injection, $contains): void {
        $path = MessageKit::file($dir, 'x.bin', 'x');
        foreach ([
            'attach' => fn () => MessageKit::message()->attach($path, type: $type),
            'attachData' => fn () => MessageKit::message()->attachData('x', 'x.bin', $type),
            'embed' => fn () => MessageKit::message()->embed($path, type: $type),
            'embedData' => fn () => MessageKit::message()->embedData('x', 'x.bin', $type),
        ] as $setter => $call) {
            $e = Assert::throws(MessageException::class, $call, null, $contains);
            Assert::same(['attachment[0].type', $injection], [$e->field, $e->injection], $setter);
        }
    });
});

test('Message: an explicit type is lower-cased and used as given (TEXT/CSV)', function (): void {
    $leaf = MimeDecoder::leaves(MessageKit::decode(MessageKit::simple()->attachData("a,b\r\n", 'items.csv', 'TEXT/CSV')))[1];
    Assert::same(['text/csv', 'base64', "a,b\r\n"], [$leaf['type'], $leaf['cte'], $leaf['content']], 'even a text type is base64 and never normalised');
    Assert::same("Content-Type: text/csv; name=items.csv\r\n", $leaf['headers'][0][1]);
});

test('Message: inferred types: finfo for paths (when loaded), then the extension map, then application/octet-stream', function (): void {
    MessageKit::withDir('attach', function (string $dir): void {
        $pdf = MessageKit::file($dir, 'report', "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n1 0 obj\n<<>>\nendobj\n");
        // Fixed, not random_bytes(): about 1 random 64-byte file in 80 is something finfo names (x-dosexec, text/plain, ...).
        $unknown = MessageKit::file($dir, 'blob.xyz', \hash('sha256', 'attach', true) . \hash('sha256', 'blob', true));
        $m = MessageKit::simple()->attach($pdf)->attach($unknown)
            ->attachData('x', 'photo.JPG')->attachData('x', 'notes.txt')->attachData('x', 'archive.tar.gz')->attachData('x', 'no-extension');
        $types = \array_column(\array_slice(MimeDecoder::leaves(MessageKit::decode($m)), 1), 'type');
        $expected = [\extension_loaded('fileinfo') ? 'application/pdf' : 'application/octet-stream', 'application/octet-stream',
            'image/jpeg', 'text/plain', 'application/gzip', 'application/octet-stream'];
        Assert::same($expected, $types, 'a path without an extension needs finfo; bytes in memory use the map');
    });
});

test('Message: attach("x.eml") with an inferred message/rfc822 goes as application/octet-stream, base64, no exception (M50)', function () use ($files): void {
    MessageKit::withDir('attach', function (string $dir) use ($files): void {
        $eml = MessageKit::file($dir, 'x.eml', ATTACH_EML);
        if (\extension_loaded('fileinfo')) {
            Assert::same('message/rfc822', \finfo_file(\finfo_open(\FILEINFO_MIME_TYPE), $eml), 'the fixture is one finfo calls message/rfc822');
        }
        $m = MessageKit::simple()->attach($eml)->attachData(ATTACH_EML, 'y.eml');
        foreach ($files(MessageKit::decode($m)) as $i => $leaf) {
            Assert::same(['application/octet-stream', 'base64', ATTACH_EML], [$leaf['type'], $leaf['cte'], $leaf['content']], "part {$i}");
            Assert::same(['x.eml', 'y.eml'][$i], $leaf['params']['name']);
        }
        Assert::throws(MessageException::class, fn () => MessageKit::message()->attach($eml, type: 'message/rfc822'), null, 'cannot be attached');
    });
});

test('Message: every render re-opens the path: the file as it is then; deleted → Local, Transient, Prepare, nothing left', function (): void {
    // No MessageKit::withDir() here: its Closure argument would sit in the trace of the
    // exception whose serialisation is checked (V7).
    $dir = Runner::tempDir('attach');
    try {
        $path = MessageKit::file($dir, 'data.bin', 'first');
        $spool = $dir . '/spool';
        \mkdir($spool);
        $m = MessageKit::simple()->attach($path);
        $content = static fn (): string => MimeDecoder::leaves(MessageKit::decode($m, MessageKit::renderer(spoolDir: $spool)))[1]['content'];
        Assert::same('first', $content());
        \file_put_contents($path, 'second, longer');
        Assert::same('second, longer', $content(), 'changed since attach(): sent as it is at this render');
        $clone = clone $m;
        \unlink($path);
        foreach ([$m, $clone] as $message) {
            $e = Assert::throws(SmtpException::class, fn () => MessageKit::renderer(spoolDir: $spool)->render($message), Reason::Local, 'can no longer be opened');
            Assert::same([\Tehsmtp\Outcome::Transient, \Tehsmtp\Stage::Prepare, \Tehsmtp\Scope::Transaction, true],
                [$e->outcome, $e->stage, $e->scope, $e->retrySafe]);
            Assert::true(\is_string(\serialize($e)), 'the exception serialises (§8.4)');
        }
        Assert::same([], MessageKit::listing($spool), 'the failed render removed its spool file');
        \mkdir($path);
        Assert::throws(SmtpException::class, fn () => MessageKit::renderer()->render($m), Reason::Local, 'can no longer be opened');
    } finally {
        Runner::removeTree($dir);
    }
});

test('Message: an empty file and empty data give valid empty base64 parts (checklist 7.19)', function () use ($files): void {
    MessageKit::withDir('attach', function (string $dir) use ($files): void {
        $m = MessageKit::simple()->attach(MessageKit::file($dir, 'empty.txt', ''))->attachData('', 'empty.bin');
        $leaves = $files(MessageKit::decode($m));
        Assert::same(['', ''], [$leaves[0]['content'], $leaves[1]['content']]);
        Assert::same(['', ''], [$leaves[0]['body'], $leaves[1]['body']]);
    });
});

test('Message: file content is streamed as base64 in exact 76-character lines, never normalised', function () use ($files): void {
    MessageKit::withDir('attach', function (string $dir) use ($files): void {
        $bytes = \str_repeat("line\nwith\rbare\r\nendings\x00\xFF", 9000);   // 234000 octets: several 57 KiB blocks
        $m = MessageKit::simple()->attach(MessageKit::file($dir, 'x.bin', $bytes))->attachData($bytes, 'y.bin');
        foreach ($files(MessageKit::decode($m)) as $leaf) {
            Assert::same($bytes, $leaf['content']);
            $lines = \explode("\r\n", $leaf['body']);
            $last = \array_pop($lines);
            Assert::same([76], \array_values(\array_unique(\array_map('strlen', $lines))), 'every line but the last is 76 characters');
            Assert::true(\strlen($last) > 0 && \strlen($last) <= 76);
        }
    });
});
