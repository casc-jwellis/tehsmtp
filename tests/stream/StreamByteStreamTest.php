<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Reason;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\StreamByteStream;
use Tehsmtp\SystemClock;
use Tehsmtp\Wire;

/*
 * The real StreamByteStream on a SocketPair (§9.3): partial lines, EOF mid-reply, unread_bytes,
 * warnings after close, a closed resource (IoEvent::Error, never a throw: I13) and the socket type
 * (I9). Timing assertions are loose: Windows waits in steps of about 15 ms.
 */

/** Runs $fn with a fresh pair and closes it afterwards. */
$withPair = static function (\Closure $fn): void {
    $pair = SocketPair::open();
    try {
        $fn($pair, $pair->byteStream());
    } finally {
        $pair->close();
    }
};

/** Seconds $fn takes. */
$time = static function (\Closure $fn, mixed &$result = null): float {
    $start = \hrtime(true);
    $result = $fn();
    return (\hrtime(true) - $start) / 1e9;
};

test('the socket is a plain "stream", never a "persistent stream" (I9)', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair): void {
        Assert::same('stream', \get_resource_type($pair->client));
    });
});

test('readSome returns whatever arrived, a partial line included, without waiting for LF', function () use ($withPair, $time): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io) use ($time): void {
        $pair->send('250-par');
        $seconds = $time(static fn () => $io->readSome(32768, 2.0), $first);
        Assert::same('250-par', $first);
        Assert::true($seconds < 0.5, "returned at once ({$seconds} s)");
        $pair->send("tial\r\n250 done\r\n");
        Assert::same("tial\r\n250 done\r\n", $io->readSome(32768, 2.0));
        Assert::same([], $io->lastWarnings());
    });
});

test('readSome never returns more than $max', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $pair->send('0123456789');
        Assert::same('0123', $io->readSome(4, 1.0));
        Assert::same('456789', $io->readSome(32768, 1.0));
    });
});

test('readSome with nothing to read waits its timeout and returns Timeout', function () use ($withPair, $time): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io) use ($time): void {
        $seconds = $time(static fn () => $io->readSome(32768, 0.2), $result);
        Assert::same(IoEvent::Timeout, $result);
        Assert::true($seconds >= 0.15 && $seconds < 1.5, "waited about 0.2 s ({$seconds} s)");
        Assert::same([], $io->lastWarnings());
    });
});

test('readSome with no time left returns Timeout at once, without a read (V9)', function () use ($withPair, $time): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io) use ($time): void {
        $pair->send("250 waiting\r\n");
        foreach ([0.0, -1.0, \NAN] as $timeout) {
            $seconds = $time(static fn () => $io->readSome(32768, $timeout), $result);
            Assert::same(IoEvent::Timeout, $result);
            Assert::true($seconds < 0.1);
        }
        Assert::same("250 waiting\r\n", $io->readSome(32768, 1.0), 'nothing was consumed');
    });
});

test('a nearly spent deadline is still a bounded wait, never "no timeout" (V9)', function () use ($withPair, $time): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io) use ($time): void {
        foreach ([1e-9, 4e-7, 0.000001] as $timeout) {
            $seconds = $time(static fn () => $io->readSome(32768, $timeout), $result);
            Assert::same(IoEvent::Timeout, $result, (string) $timeout);
            Assert::true($seconds < 0.5, "{$timeout}: {$seconds} s");
        }
    });
});

test('EOF: buffered bytes come first, then Eof on every read', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $pair->send("421 4.4.2 bye\r\n");
        $pair->closeServer();
        Assert::same("421 4.4.2 bye\r\n", $io->readSome(32768, 1.0));
        Assert::same(IoEvent::Eof, $io->readSome(32768, 1.0));
        Assert::same(IoEvent::Eof, $io->readSome(32768, 1.0));
        Assert::true($io->pollReadable(), 'EOF is readable');
    });
});

test('Wire over a real socket: a reply split across sends, then EOF mid-reply is ConnectionLost', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $wire = new Wire($io, new SystemClock(), null);
        $pair->send("250-mx.test\r\n250-PIPE");
        $pair->send("LINING\r\n250 SIZE 100\r\n550 5.1.1 no\r\n250-a\r\n250-");
        $wire->readReply(Stage::Ehlo, 2.0, false, [], $raw);
        Assert::same(['mx.test', 'PIPELINING', 'SIZE 100'], $raw);
        Assert::same('5.1.1', $wire->readReply(Stage::Rcpt, 2.0, true)->enhanced);
        $pair->closeServer();
        $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 2.0, true), Reason::ConnectionLost);
        Assert::same(['S: 250-mx.test', 'S: 250-PIPELINING', 'S: 250 SIZE 100', 'S: 550 5.1.1 no', 'S: 250-a'], $e->transcript);
    });
});

test('Wire over a real socket: the absolute deadline holds against a silent server', function () use ($withPair, $time): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io) use ($time): void {
        $wire = new Wire($io, new SystemClock(), null);
        $pair->send('250 no line end');
        $seconds = $time(static fn () => Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rset, 0.3, true), Reason::Timeout));
        Assert::true($seconds >= 0.25 && $seconds < 2.0, "{$seconds} s");
    });
});

test('with the read buffer at 0 a partial read leaves nothing in PHP\'s buffer (V8)', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $pair->send('0123456789');
        Assert::same('012', $io->readSome(3, 1.0));
        Assert::same(0, $io->unreadBytes(), 'the rest waits in the kernel, where select sees it');
        Assert::true($io->pollReadable());
    });
});

test('bytes in PHP\'s buffer: unreadBytes() reports them and readSome() reads exactly them, promptly (V8)', function () use ($time): void {
    [$client, $server] = \stream_socket_pair(\PHP_OS_FAMILY === 'Windows' ? \STREAM_PF_INET : \STREAM_PF_UNIX,
        \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);
    try {
        \fwrite($server, "220 go ahead\r\nMAIL FROM:<injected@x>\r\n");
        \usleep(50000);
        Assert::same('2', \fread($client, 1), 'a buffered read pulls everything into PHP\'s buffer');
        $io = new StreamByteStream($client);
        Assert::same(37, $io->unreadBytes());
        $seconds = $time(static fn () => $io->readSome(32768, 5.0), $data);
        Assert::same("20 go ahead\r\nMAIL FROM:<injected@x>\r\n", $data);
        Assert::true($seconds < 1.0, "no stall waiting for more than was buffered ({$seconds} s)");
        Assert::same(0, $io->unreadBytes());
    } finally {
        \fclose($server);
        if (\is_resource($client)) {
            \fclose($client);
        }
    }
});

test('Wire::assertNothingBeforeTls sees bytes buffered inside PHP (STARTTLS injection, §4.4)', function (): void {
    [$client, $server] = \stream_socket_pair(\PHP_OS_FAMILY === 'Windows' ? \STREAM_PF_INET : \STREAM_PF_UNIX,
        \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);
    try {
        \fwrite($server, "220 go ahead\r\nMAIL FROM:<injected@x>\r\n");
        \usleep(50000);
        \fread($client, 1);   // PHP now buffers the rest, as a buffered stream would after the 220
        $wire = new Wire(new StreamByteStream($client), new SystemClock(), null);
        Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Injection);
    } finally {
        \fclose($server);
        if (\is_resource($client)) {
            \fclose($client);
        }
    }
});

test('pollReadable is false when idle and true when data is pending', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        Assert::false($io->pollReadable());
        $pair->send('x');
        \usleep(20000);
        Assert::true($io->pollReadable());
        $io->readSome(1, 1.0);
        Assert::false($io->pollReadable());
    });
});

test('writeSome writes and returns the count; the peer receives the bytes', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        Assert::same(18, $io->writeSome("EHLO client.test\r\n", 2.0));
        Assert::same("EHLO client.test\r\n", $pair->receive());
        Assert::same([], $io->lastWarnings());
    });
});


test('writeSome and readSome refuse nonsense arguments with Error, not an exception', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        Assert::same(IoEvent::Error, $io->writeSome('', 1.0));
        Assert::same(IoEvent::Error, $io->readSome(0, 1.0));
        Assert::same(IoEvent::Timeout, $io->writeSome('x', 0.0));
    });
});

test('warnings after the peer closed are collected, never raised; the application handler is never called', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $pair->closeServer();
        $calls = 0;
        \set_error_handler(static function () use (&$calls): bool {
            $calls++;
            throw new \ErrorException('the application handler must not run');
        });
        try {
            $results = [];
            for ($i = 0; $i < 4; $i++) {
                $results[] = $io->writeSome("NOOP\r\n", 1.0);
                if (\end($results) === IoEvent::Error) {
                    break;
                }
            }
        } finally {
            \restore_error_handler();
        }
        Assert::same(0, $calls);
        Assert::same(IoEvent::Error, \end($results), 'a write eventually fails: ' . Assert::export($results));
        Assert::true(\count($io->lastWarnings()) >= 1);
        Assert::matches('/\Afwrite\(\): /', $io->lastWarnings()[0]);
    });
});

test('a closed resource: every call returns Error or its sentinel, never a TypeError (I13)', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        \fclose($pair->client);   // behind the stream's back
        Assert::same(IoEvent::Error, $io->writeSome("secret\r\n", 1.0));
        Assert::matches('/\ATypeError: .*not a valid stream resource\z/', $io->lastWarnings()[0]);
        Assert::same(IoEvent::Error, $io->readSome(32768, 1.0));
        Assert::matches('/\ATypeError: /', $io->lastWarnings()[0]);
        Assert::true($io->pollReadable(), 'an error forces a probe read');
        Assert::same(-1, $io->unreadBytes());
        Assert::same(null, $io->localName());
        Assert::same(null, $io->peerName());
        Assert::false($io->enableTls(['verify_peer' => true], \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT)['ok']);
        $io->close();
        Assert::matches('/\ATypeError: /', $io->lastWarnings()[0]);
    });
});

test('a credential written to a closed resource: ConnectionLost, no revealed bytes anywhere (I13)', function (): void {
    // No $withPair here: a Closure argument anywhere up the call chain would make serialize($e)
    // fail for the test's own frames (gotcha 5), hiding what this test checks.
    $pair = SocketPair::open();
    try {
        $io = $pair->byteStream();
        \fclose($pair->client);
        $wire = new Wire($io, new SystemClock(), null);
        $password = 'aHVudGVyMi1wYXNzd29yZA==';
        $e = Assert::throws(SmtpException::class, fn () => $wire->writeSecretLine(Secret::of($password), 1.0, '[redacted 24 octets]'),
            Reason::ConnectionLost);
        Assert::contains('TypeError', $e->details['phpWarnings'][0]);
        $everything = \serialize($e) . \print_r($e->getTrace(), true) . \print_r($e->details, true) . $e->getMessage();
        Assert::notContains($password, $everything);
        Assert::notContains(\base64_decode($password, true), $everything);
    } finally {
        $pair->close();
    }
});

test('close() is idempotent; afterwards every call fails as closed', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $io->close();
        $io->close();
        Assert::false(\is_resource($pair->client), 'the socket was really closed');
        Assert::same(IoEvent::Error, $io->readSome(10, 1.0));
        Assert::same(['the stream is closed'], $io->lastWarnings());
        Assert::same(IoEvent::Error, $io->writeSome('x', 1.0));
        Assert::true($io->pollReadable());
        Assert::same(-1, $io->unreadBytes());
        Assert::same(null, $io->localName());
    });
});

test('local and peer names are the raw stream_socket_get_name() strings (§5.1)', function () use ($withPair): void {
    if (\PHP_OS_FAMILY !== 'Windows') {
        skip('a UNIX socket pair has no IP names; ServerProcess covers them');
    }
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        Assert::matches('/\A127\.0\.0\.1:\d{1,5}\z/', (string) $io->localName());
        Assert::matches('/\A127\.0\.0\.1:\d{1,5}\z/', (string) $io->peerName());
        Assert::same(\stream_socket_get_name($pair->client, false), $io->localName());
        Assert::same('127.0.0.1', \Tehsmtp\Text::socketIp($io->peerName()));
    });
});

test('enableTls on a stream without crypto support fails with warnings, never throws', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $result = $io->enableTls(['peer_name' => 'mx.test', 'verify_peer' => true], \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
        Assert::same(['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []], $result);
        Assert::notSame([], $io->lastWarnings());
        Assert::same([], \stream_context_get_options(\stream_context_get_default()), 'the default context is untouched (I9)');
    });
});

test('Wire::assertQuiescent over a real socket: quiet, then an unsolicited 421, then EOF (§3.6)', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $wire = new Wire($io, new SystemClock(), null);
        Assert::same(null, $wire->assertQuiescent(), 'nothing readable: no probe');
        $pair->send("421 4.4.2 idle too long\r\n");
        \usleep(20000);
        Assert::same(421, $wire->assertQuiescent()?->code);
        $pair->closeServer();
        \usleep(20000);
        Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::ConnectionLost);
    });
});

test('Wire::assertNothingBeforeTls over a real socket: bytes still in the kernel are found by the probe (§4.4)', function () use ($withPair): void {
    $withPair(static function (SocketPair $pair, StreamByteStream $io): void {
        $wire = new Wire($io, new SystemClock(), null);
        $pair->send("220 go ahead\r\n");
        Assert::same(220, $wire->readReply(Stage::StartTls, 2.0, true)->code);
        $wire->assertNothingBeforeTls();
        $pair->send("250 injected\r\n");
        \usleep(20000);
        Assert::same(0, $io->unreadBytes(), 'the read buffer is off: the bytes are in the kernel');
        $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Injection);
        Assert::contains('14 bytes arrived', $e->getMessage());
    });
});
