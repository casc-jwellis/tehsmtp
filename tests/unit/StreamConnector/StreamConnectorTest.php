<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\StreamByteStream;
use Tehsmtp\StreamConnector;

/*
 * StreamConnector (§2.6, §3.2) against listening sockets in this process: tcp:// with
 * STREAM_CLIENT_CONNECT and a context of its own, the read buffer off (V8), never a persistent
 * socket (I9), the connect timeout also bounding the TLS handshake (V10), bindTo, and write
 * timeouts on a real connection (a socket pair cannot show them, see SocketPair). A listening
 * socket completes the TCP handshake from its backlog, so nothing has to call accept() for the
 * client to connect. Always 127.0.0.1, never "localhost" (§9.3).
 */

/**
 * Runs $fn with a listening socket on $host and its port. One listener per host serves the whole
 * file and is closed only at exit: on Windows PHP's close of a listening socket waits 500 ms for a
 * POLLOUT that never comes, which would add half a second to every test.
 *
 * @param \Closure(resource, int): void $fn
 */
$listen = static function (\Closure $fn, string $host = '127.0.0.1'): void {
    static $servers = [];
    if (!isset($servers[$host])) {
        $server = \stream_socket_server("tcp://{$host}:0", $errno, $errstr);
        if ($server === false) {
            Assert::fail("cannot listen on {$host}: {$errstr}");
        }
        $servers[$host] = $server;
    }
    $name = (string) \stream_socket_get_name($servers[$host], false);
    $fn($servers[$host], (int) \substr($name, \strrpos($name, ':') + 1));
};

/**
 * Accepts the server end of $io's connection; connections that earlier tests left in the shared
 * listener's backlog are closed on the way.
 *
 * @param resource $server
 * @return resource
 */
$accept = static function ($server, StreamByteStream $io) {
    $wanted = $io->localName();
    for ($i = 0; $i < 100; $i++) {
        $peer = \stream_socket_accept($server, 2.0);
        if ($peer === false) {
            break;
        }
        if (\stream_socket_get_name($peer, true) === $wanted) {
            return $peer;
        }
        \fclose($peer);
    }
    Assert::fail("the listener never produced the connection from {$wanted}");
};

/** A port on 127.0.0.1 with nothing listening (bound once, then released). */
$closedPort = static function (): int {
    $server = \stream_socket_server('tcp://127.0.0.1:0');
    $name = (string) \stream_socket_get_name($server, false);
    \fclose($server);
    return (int) \substr($name, \strrpos($name, ':') + 1);
};

/** The socket inside a StreamByteStream (test-only reflection). @return resource|null */
$socketOf = static fn (StreamByteStream $io): mixed => (new \ReflectionProperty(StreamByteStream::class, 'stream'))->getValue($io);

/** Seconds $fn takes. */
$time = static function (\Closure $fn, mixed &$result = null): float {
    $start = \hrtime(true);
    $result = $fn();
    return (\hrtime(true) - $start) / 1e9;
};

test('connect() hands out a StreamByteStream on a plain, non-persistent "stream" socket (I9)', function () use ($listen, $socketOf): void {
    $listen(static function ($server, int $port) use ($socketOf): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, null);
        Assert::instanceOf(StreamByteStream::class, $io);
        $socket = $socketOf($io);
        Assert::same('stream', \get_resource_type($socket));
        Assert::same(\extension_loaded('openssl') ? 'tcp_socket/ssl' : 'tcp_socket', \stream_get_meta_data($socket)['stream_type'],
            'tcp://, which ext-openssl makes ready for STARTTLS');
        Assert::true(\stream_get_meta_data($socket)['blocked']);
        $io->close();
    });
});

test('the read buffer is off: a short read leaves the rest in the kernel, where select sees it (V8)', function () use ($listen, $accept): void {
    $listen(static function ($server, int $port) use ($accept): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, null);
        $peer = $accept($server, $io);
        try {
            \fwrite($peer, "220 mx.test ESMTP\r\n");
            Assert::same('220', $io->readSome(3, 2.0));
            Assert::same(0, $io->unreadBytes(), 'a buffered stream would hold the other 16 bytes');
            Assert::true($io->pollReadable());
            Assert::same(" mx.test ESMTP\r\n", $io->readSome(32768, 2.0));
            Assert::same(10, $io->writeSome("EHLO a.b\r\n", 2.0));
            Assert::same("EHLO a.b\r\n", \fread($peer, 100));
        } finally {
            \fclose($peer);
            $io->close();
        }
    });
});

test('local and peer names are raw "ip:port" strings of the real connection (§5.1)', function () use ($listen): void {
    $listen(static function ($server, int $port): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, null);
        Assert::same("127.0.0.1:{$port}", $io->peerName());
        Assert::matches('/\A127\.0\.0\.1:\d{1,5}\z/', (string) $io->localName());
        Assert::same('127.0.0.1', \Tehsmtp\Text::socketIp($io->peerName()));
        $io->close();
    });
});

test('IPv6: a literal with or without brackets is dialled as [addr] (§4.3)', function () use ($listen): void {
    $probe = @\stream_socket_server('tcp://[::1]:0');
    if ($probe === false) {
        skip('no IPv6 loopback on this host');
    }
    \fclose($probe);
    $listen(static function ($server, int $port): void {
        foreach (['::1', '[::1]'] as $address) {
            $io = (new StreamConnector())->connect($address, $port, 2.0, null);
            Assert::same("[::1]:{$port}", $io->peerName(), $address);
            Assert::same('::1', \Tehsmtp\Text::socketIp($io->peerName()));
            $io->close();
        }
    }, '[::1]');
});

test('a refused or unreachable connection is SmtpException(Connect, Transient, retrySafe) with errno and errstr', function () use ($closedPort): void {
    $port = $closedPort();
    // Windows retries a refused loopback SYN until the timeout (errno 10060); elsewhere it is instant (111).
    // Timed inline: a Closure argument up the call chain would make serialize($e) fail (gotcha 5).
    $start = \hrtime(true);
    $e = Assert::throws(SmtpException::class, static fn () => (new StreamConnector())->connect('127.0.0.1', $port, 0.5, null),
        Reason::Connect);
    $seconds = (\hrtime(true) - $start) / 1e9;
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Connect, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same(null, $e->command);
    Assert::true($e->retrySafe);
    Assert::true(\is_int($e->details['errno']) && $e->details['errno'] !== 0, Assert::export($e->details));
    Assert::notSame('', $e->details['errstr']);
    Assert::contains("cannot connect to 127.0.0.1:{$port}", $e->getMessage());
    Assert::contains("(errno {$e->details['errno']})", $e->getMessage());
    Assert::true($seconds < 3.0, "bounded by the 0.5 s timeout ({$seconds} s)");
    Assert::true(\strlen(\serialize($e)) > 0, 'serialisable (§8.4)');
});

test('the connect timeout also bounds the TLS handshake, afresh (V10: stream_socket_client\'s timeout argument)', function () use ($listen, $time): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $listen(static function ($server, int $port) use ($time): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 0.5, null);
        \usleep(300000);   // idle time after the connect does not shorten the handshake budget
        $context = ['peer_name' => 'mx.test', 'verify_peer' => true, 'verify_peer_name' => true];
        $seconds = $time(static fn () => $io->enableTls($context, \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT), $result);
        Assert::same(['ok' => false, 'timedOut' => true, 'info' => null, 'peer' => null, 'chain' => []], $result);
        Assert::true($seconds >= 0.45 && $seconds < 2.0, "the handshake gave up after the 0.5 s connect timeout ({$seconds} s)");
        Assert::contains('SSL: Handshake timed out', \implode("\n", $io->lastWarnings()));
        $io->close();
    });
});

test('writes to a peer that never reads are bounded by the timeout (§3.10) and end in Timeout, not Error', function () use ($listen, $accept, $time): void {
    $listen(static function ($server, int $port) use ($accept, $time): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, null);
        $peer = $accept($server, $io);   // accepted, never read
        try {
            $slice = \str_repeat('x', 1 << 20);
            $results = [];
            $slowest = 0.0;
            for ($i = 0; $i < 256; $i++) {
                $slowest = \max($slowest, $time(static fn () => $io->writeSome($slice, 0.3), $result));
                $results[] = \is_int($result) ? $result : $result->name;
                if (!\is_int($result)) {
                    break;
                }
            }
            Assert::same(IoEvent::Timeout, $result, 'the kernel buffers filled up: ' . Assert::export($results));
            Assert::true($slowest < 2.0, "no write took much longer than its 0.3 s timeout ({$slowest} s)");
        } finally {
            \fclose($peer);
            $io->close();
        }
    });
});

test('bindTo "127.0.0.1:0" binds the local end', function () use ($listen): void {
    $listen(static function ($server, int $port): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, '127.0.0.1:0');
        Assert::matches('/\A127\.0\.0\.1:\d{1,5}\z/', (string) $io->localName());
        $io->close();
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 2.0, '0.0.0.0:0');
        Assert::same('127.0.0.1', \Tehsmtp\Text::socketIp($io->localName()), 'the unspecified address accepts any source');
        $io->close();
    });
});

test('a bindTo PHP cannot honour fails the connect instead of silently using another source', function () use ($listen): void {
    $listen(static function ($server, int $port): void {
        // PHP only warns "Failed to bind" and connects from another address; 192.0.2.1 (TEST-NET-1) is never local.
        $e = Assert::throws(SmtpException::class, static fn () => (new StreamConnector())->connect('127.0.0.1', $port, 2.0, '192.0.2.1:0'),
            Reason::Connect);
        Assert::contains('could not be bound to 192.0.2.1:0', $e->getMessage());
        Assert::contains('Failed to bind', \implode("\n", $e->details['phpWarnings']));
        Assert::true($e->retrySafe);
    });
});

test('every connection gets a context of its own: TLS options never reach the default context (I9)', function () use ($listen): void {
    $before = \stream_context_get_options(\stream_context_get_default());
    $listen(static function ($server, int $port): void {
        $io = (new StreamConnector())->connect('127.0.0.1', $port, 0.3, null);
        if (\extension_loaded('openssl')) {
            $io->enableTls(['peer_name' => 'mx.test', 'capture_peer_cert' => true], \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT);
        }
        $io->close();
    });
    Assert::same($before, \stream_context_get_options(\stream_context_get_default()));
});

dataset('arguments the Mailer\'s validation refuses are library bugs here (LogicException)', [
    'space in the address' => ['mx .test', 25, 1.0, null],
    'CRLF in the address' => ["mx.test\r\nX", 25, 1.0, null],
    'a URL' => ['tcp://mx.test', 25, 1.0, null],
    'empty address' => ['', 25, 1.0, null],
    'port 0' => ['127.0.0.1', 0, 1.0, null],
    'port 65536' => ['127.0.0.1', 65536, 1.0, null],
    'zero timeout' => ['127.0.0.1', 25, 0.0, null],
    'NAN timeout' => ['127.0.0.1', 25, \NAN, null],
    'infinite timeout' => ['127.0.0.1', 25, \INF, null],
    'bindTo without a port' => ['127.0.0.1', 25, 1.0, '127.0.0.1'],
    'bindTo a name' => ['127.0.0.1', 25, 1.0, 'localhost:0'],
], function (string $address, int $port, float $timeout, ?string $bindTo): void {
    Assert::throws(\LogicException::class, static fn () => (new StreamConnector())->connect($address, $port, $timeout, $bindTo),
        null, 'StreamConnector: invalid');
});
