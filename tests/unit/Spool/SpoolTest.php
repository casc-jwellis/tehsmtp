<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Spool;
use Tehsmtp\Stage;
use Tehsmtp\UsageException;

require_once __DIR__ . '/../Renderer/MessageKit.php';

/*
 * Spool (§2.6, §6.8, D32): owns one stream, php://temp/maxmemory:<n> or a tempnam() file in the
 * spoolDir; the only code that fcloses or unlinks it. close() is idempotent and never throws;
 * the destructor is the backstop when the last holder lets go; reads after close are a bug.
 * Property (§9.4): after any withPrepended() chain the spool stays readable until close(), and
 * close() removes a spoolDir file.
 */

/** Everything left in the spool from its start. */
$all = static function (Spool $spool): string {
    $spool->rewind();
    $out = '';
    while (($chunk = $spool->read(1000)) !== '') {
        $out .= $chunk;
    }
    return $out;
};

dataset('Spool: write, rewind and read back exactly, in memory and file-backed', [
    'php://temp' => [false, 1 << 20],
    'php://temp spilling to a file (maxmemory 0)' => [false, 0],
    'a spoolDir file' => [true, 0],
], function (bool $fileBacked, int $memory) use ($all): void {
    MessageKit::withDir('spool', function (string $dir) use ($fileBacked, $memory, $all): void {
        $spool = Spool::open($fileBacked ? $dir : null, $memory);
        Assert::same(0, $spool->size());
        Assert::same($fileBacked ? 1 : 0, \count(MessageKit::listing($dir)), 'a spoolDir file exists while the spool is open');
        $bytes = '';
        foreach (['', 'a', \str_repeat("\x00\xFFb\r\n", 30000), '', 'z'] as $piece) {
            $spool->write($piece);
            $bytes .= $piece;
        }
        Assert::same(\strlen($bytes), $spool->size());
        Assert::bytes($bytes, $all($spool));
        Assert::bytes($bytes, $all($spool), 'read again from the start');
        $spool->rewind();
        Assert::same(\substr($bytes, 0, 7), $spool->read(7), 'exactly $max octets');
        Assert::same(\substr($bytes, 7, 70000), $spool->read(70000), 'across PHP\'s 8 KiB stream chunks');
        Assert::throws(\LogicException::class, fn () => $spool->write('more'), null, 'after reading started');
        Assert::throws(\LogicException::class, fn () => $spool->read(0), null, 'at least 1');
        $spool->close();
        $spool->close();
        Assert::same([], MessageKit::listing($dir), 'close() removes the spoolDir file');
        Assert::throws(\LogicException::class, fn () => $spool->read(1), null, 'closed');
        Assert::throws(\LogicException::class, fn () => $spool->rewind(), null, 'closed');
        Assert::throws(\LogicException::class, fn () => $spool->write('x'), null, 'closed');
        Assert::same(\strlen($bytes), $spool->size(), 'size() stays known');
    });
});

test('Spool: the destructor closes and unlinks when the last holder lets go (D32)', function (): void {
    MessageKit::withDir('spool', function (string $dir): void {
        $spool = Spool::open($dir, 0);
        $spool->write('x');
        $holder = [$spool];
        unset($spool);
        Assert::count(1, MessageKit::listing($dir), 'still held');
        unset($holder);
        Assert::same([], MessageKit::listing($dir), 'released: closed and unlinked');
    });
});

test('Spool: a spoolDir that cannot hold files is SmtpException(Local, Transient, Prepare, retrySafe)', function (): void {
    MessageKit::withDir('spool', function (string $dir): void {
        $missing = $dir . \DIRECTORY_SEPARATOR . 'missing';
        $e = Assert::throws(SmtpException::class, fn () => Spool::open($missing, 0), Reason::Local, 'cannot create the render spool');
        Assert::same([Outcome::Transient, Stage::Prepare, true], [$e->outcome, $e->stage, $e->retrySafe]);
        Assert::true(isset($e->details['phpWarnings']), 'tempnam()\'s notice about the fallback directory is kept');
        $file = MessageKit::file($dir, 'a-file', 'x');
        Assert::throws(SmtpException::class, fn () => Spool::open($file, 0), Reason::Local);
        Assert::same(['a-file'], MessageKit::listing($dir), 'nothing was left behind');
        Assert::throws(\LogicException::class, fn () => Spool::open(null, -1), null, 'negative memory limit');
    });
});

test('Spool: a Spool is shared, never copied or serialised; an unserialized one is inert (§8.4)', function (): void {
    $spool = Spool::open(null, 1024);
    try {
        Assert::throws(\LogicException::class, fn () => clone $spool, null, 'cannot be cloned');
        $serialized = \serialize($spool);
        Assert::same('O:13:"Tehsmtp\Spool":1:{s:5:"spool";s:18:"[not serialisable]";}', $serialized);
        $copy = \unserialize($serialized);
        Assert::throws(UsageException::class, fn () => $copy->size(), null, 'unserialized');
        Assert::throws(UsageException::class, fn () => $copy->read(1), null, 'unserialized');
        Assert::throws(UsageException::class, fn () => $copy->write('x'), null, 'unserialized');
        $copy->close();   // never throws
    } finally {
        $spool->close();
    }
});

test('Spool: after any withPrepended() chain the spool stays readable until close(), which removes the file (property)', function () use ($all): void {
    MessageKit::withDir('spool', function (string $dir) use ($all): void {
        Prop::forAll(
            static fn (Prop $r): array => ['text' => $r->ascii(0, 500), 'steps' => $r->int(0, 6), 'drop' => $r->chance(50)],
            static function (array $case) use ($dir, $all): bool {
                $rendered = MessageKit::renderer(spoolDir: $dir)->render(MessageKit::simple()->text($case['text'])->attachData($case['text'], 'a.txt'));
                $body = $all($rendered->spool());
                $chain = [$rendered];
                for ($i = 0; $i < $case['steps']; $i++) {
                    $chain[] = \end($chain)->withPrepended("X-Step: {$i}\r\n");
                }
                $last = \end($chain);
                if ($case['drop']) {
                    $chain = [];   // every earlier Rendered goes away
                    unset($rendered);
                    \gc_collect_cycles();
                }
                Assert::count(1, MessageKit::listing($dir), 'the spool file is still there');
                Assert::bytes($body, $all($last->spool()), 'and readable through the last Rendered');
                Assert::same($last->size(), \strlen(MessageKit::stream($last)));
                $last->spool()->close();
                Assert::same([], MessageKit::listing($dir), 'close() removed it');
                return true;
            },
            60,
        );
    });
});
