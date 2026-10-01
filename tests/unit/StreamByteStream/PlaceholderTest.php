<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\StreamByteStream;

/*
 * StreamByteStream without a network (§2.6, §8.4): what it accepts, its serialisation placeholder,
 * and the inert object an unserialize gives. ByteStream methods never throw (I13), so an inert
 * stream fails every call the way a closed one does instead of raising UsageException. The socket
 * behaviour is tested on real sockets in tests/stream/.
 */

$pair = static fn (): array => \stream_socket_pair(\PHP_OS_FAMILY === 'Windows' ? \STREAM_PF_INET : \STREAM_PF_UNIX,
    \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);

dataset('the constructor refuses anything but an open stream resource (a library bug)', [
    'null' => [static fn () => null],
    'a string' => [static fn () => 'tcp://127.0.0.1:25'],
    'a stream context' => [static fn () => \stream_context_create()],
    'a closed stream' => [static function () {
        $f = \fopen('php://memory', 'r+b');
        \fclose($f);
        return $f;
    }],
], function (\Closure $make): void {
    $value = $make();
    Assert::throws(\LogicException::class, static fn () => new StreamByteStream($value), null, 'open stream resource');
});

test('StreamByteStream serialises to a one-key placeholder: no resource, no socket details (§8.4)', function () use ($pair): void {
    [$a, $b] = $pair();
    try {
        $io = new StreamByteStream($a);
        Assert::same('O:24:"Tehsmtp\StreamByteStream":1:{s:6:"stream";s:10:"[redacted]";}', \serialize($io));
        $e = (static fn (StreamByteStream $s): \RuntimeException => new \RuntimeException('in a frame that holds the stream'))($io);
        Assert::contains('s:6:"stream";s:10:"[redacted]"', \serialize($e), 'a trace argument serialises as the placeholder');
    } finally {
        \fclose($a);
        \fclose($b);
    }
});

test('an unserialized StreamByteStream is inert: every call fails as closed, nothing throws', function () use ($pair): void {
    [$a, $b] = $pair();
    try {
        $inert = \unserialize(\serialize(new StreamByteStream($a)));
        Assert::instanceOf(StreamByteStream::class, $inert);
        Assert::same(IoEvent::Error, $inert->readSome(10, 1.0));
        Assert::count(1, $inert->lastWarnings());
        Assert::contains('unserialized', $inert->lastWarnings()[0]);
        Assert::same(IoEvent::Error, $inert->writeSome('QUIT', 1.0));
        Assert::same(['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []], $inert->enableTls([], 0));
        Assert::same(-1, $inert->unreadBytes());
        Assert::true($inert->pollReadable(), 'an error forces a probe read, which reports it');
        Assert::same(null, $inert->localName());
        Assert::same(null, $inert->peerName());
        Assert::same([], $inert->lastDeprecations());
        $inert->close();
        Assert::same([], $inert->lastWarnings(), 'close() of nothing is a quiet no-op');
        \fwrite($b, 'x');
        Assert::same('x', \fread($a, 1), 'the original socket was never touched');
    } finally {
        \fclose($a);
        \fclose($b);
    }
});

test('lastWarnings() and lastDeprecations() describe the last call only', function () use ($pair): void {
    [$a, $b] = $pair();
    try {
        $io = new StreamByteStream($a);
        Assert::same(IoEvent::Error, $io->readSome(0, 1.0));
        Assert::count(1, $io->lastWarnings());
        \fwrite($b, 'ok');
        Assert::same('ok', $io->readSome(10, 1.0));
        Assert::same([], $io->lastWarnings());
        Assert::same([], $io->lastDeprecations());
    } finally {
        \fclose($a);
        \fclose($b);
    }
});
