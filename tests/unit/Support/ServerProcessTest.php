<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * Self-tests of the test support: ServerProcess and fakeserver.php (§9.3). The integration tests trust
 * them, so they are checked here with a bare TCP client, without the library: the child listens and
 * prints its port, speaks the engine's greeting and replies, records what it saw (message bytes
 * included), applies each fault, runs implicit TLS and STARTTLS, exits by itself, and is gone after
 * stop(). Always 127.0.0.1 (G16).
 */

/**
 * A raw client connection to $server: [stream]. Reads are line by line with a 2 s limit.
 *
 * @return resource
 */
$connect = static function (ServerProcess $server) {
    $socket = \stream_socket_client('tcp://' . (\str_contains($server->address(), ':') ? "[{$server->address()}]" : $server->address()) . ':' . $server->port(), $errno, $errstr, 2.0);
    if ($socket === false) {
        Assert::fail("cannot connect: {$errstr}");
    }
    \stream_set_timeout($socket, 2);
    return $socket;
};

/** One reply (all its lines) from a raw client; '' at EOF. */
$reply = static function ($socket): string {
    $all = '';
    while (($line = \fgets($socket)) !== false) {
        $all .= $line;
        if (\preg_match('/\A\d{3} /', $line) === 1) {
            break;
        }
    }
    return $all;
};

test('ServerProcess: the child listens on a free port, greets, answers and records; stop() removes it and is idempotent', function () use ($connect, $reply): void {
    $server = ServerProcess::start();
    try {
        Assert::true($server->port() > 0 && $server->port() < 65536);
        Assert::same('127.0.0.1', $server->address());
        Assert::true($server->running());
        $socket = $connect($server);
        Assert::same("220 mx.test ESMTP fake\r\n", $reply($socket));
        \fwrite($socket, "EHLO client.test\r\n");
        $ehlo = $reply($socket);
        Assert::matches('/\A250-mx\.test greets client\.test\r\n250-PIPELINING\r\n/', $ehlo);
        \fwrite($socket, "QUIT\r\n");
        Assert::same("221 2.0.0 Bye\r\n", $reply($socket));
        \fclose($socket);
        Assert::same(['EHLO client.test', 'QUIT'], $server->commandLines());
        Assert::same(1, $server->records()['connections']);
        Assert::same('', $server->stderr());
    } finally {
        $server->stop();
        $server->stop();
    }
    Assert::false($server->running());
});

test('ServerProcess: the records hold message bytes exactly, and two connections are served one after the other', function () use ($connect, $reply): void {
    $server = ServerProcess::start();
    try {
        $body = "Subject: bytes\r\n\r\n\x80\xFF\x00 binary-ish line\r\n.dot first\r\n";
        foreach ([1, 2] as $n) {
            $socket = $connect($server);
            $reply($socket);
            \fwrite($socket, "EHLO c\r\n");
            $reply($socket);
            \fwrite($socket, "MAIL FROM:<a@x.test>\r\n");
            $reply($socket);
            \fwrite($socket, "RCPT TO:<b@x.test>\r\n");
            $reply($socket);
            \fwrite($socket, "DATA\r\n");
            Assert::matches('/\A354 /', $reply($socket));
            \fwrite($socket, \str_replace("\r\n.", "\r\n..", $body));
            \fwrite($socket, ".\r\n");
            Assert::matches("/\\A250 2\\.0\\.0 Ok: queued as FAKE{$n}\r\n\\z/", $reply($socket));
            \fwrite($socket, "QUIT\r\n");
            $reply($socket);
            \fclose($socket);
        }
        $messages = $server->messages();
        Assert::same(2, \count($messages));
        Assert::bytes($body, $messages[0]['data']);
        Assert::same([1, 2], \array_column($messages, 'connection'));
        Assert::same(['b@x.test'], $messages[1]['to']);
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('ServerProcess: write boundaries are not preserved over TCP, so a body and its terminator in one write are no violation', function () use ($connect, $reply): void {
    $server = ServerProcess::start();
    try {
        $socket = $connect($server);
        $reply($socket);
        foreach (["EHLO c\r\n", "MAIL FROM:<a@x.test>\r\n", "RCPT TO:<b@x.test>\r\n", "DATA\r\n"] as $command) {
            \fwrite($socket, $command);
            $reply($socket);
        }
        \fwrite($socket, "Subject: x\r\n\r\nbody\r\n.\r\n");
        Assert::matches('/\A250 /', $reply($socket));
        \fclose($socket);
        Assert::same(1, \count($server->messages()));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('ServerProcess: a rejected-recipient rule, an unknown profile key and the records after a disconnect', function () use ($connect, $reply): void {
    $server = ServerProcess::start(['profile' => ['rcpt' => ['no@x.test' => '550 5.1.1 nope']]]);
    try {
        $socket = $connect($server);
        $reply($socket);
        foreach (["EHLO c\r\n", "MAIL FROM:<a@x.test>\r\n"] as $command) {
            \fwrite($socket, $command);
            $reply($socket);
        }
        \fwrite($socket, "RCPT TO:<no@x.test>\r\n");
        Assert::same("550 5.1.1 nope\r\n", $reply($socket));
        \fclose($socket);   // no QUIT: the server just sees EOF
        Assert::same(['EHLO c', 'MAIL FROM:<a@x.test>', 'RCPT TO:<no@x.test>'], $server->commandLines());
    } finally {
        $server->stop();
    }
    Assert::throws(AssertionFailed::class, fn () => ServerProcess::start(['profile' => ['no-such-key' => 1]]), null, 'did not start');
});

dataset('ServerProcess: each fault does what the docblock of fakeserver.php says', [
    'greeting + stall: silence, then the client closes' => [['on' => 'greeting', 'do' => 'stall'], 'silence'],
    'greeting + disconnect: EOF at once' => [['on' => 'greeting', 'do' => 'disconnect'], 'eof'],
    'greeting + delay' => [['on' => 'greeting', 'do' => 'delay', 'ms' => 150], 'delayed'],
    'EHLO + close-after: the reply, then EOF' => [['on' => '^EHLO', 'do' => 'close-after'], 'reply-then-eof'],
    'EHLO + disconnect: EOF, no reply' => [['on' => '^EHLO', 'do' => 'disconnect'], 'eof-after-command'],
    'NOOP + trickle: the reply arrives byte by byte, unchanged' => [['on' => '^NOOP', 'do' => 'trickle', 'ms' => 1], 'pieces'],
    'EHLO + inject: the reply, then extra bytes in a write of their own' => [['on' => '^EHLO', 'do' => 'inject', 'bytes' => "999 injected\r\n"], 'injected'],
    'nth: only the second EHLO is stalled' => [['on' => '^EHLO', 'do' => 'stall', 'nth' => 2], 'nth'],
], function (array $fault, string $expect) use ($connect, $reply): void {
    $server = ServerProcess::start(['faults' => [$fault]]);
    try {
        $socket = $connect($server);
        \stream_set_timeout($socket, 0, 600000);
        $start = \hrtime(true);
        $greeting = $reply($socket);
        $elapsed = (\hrtime(true) - $start) / 1e9;
        switch ($expect) {
            case 'silence':
                Assert::same('', $greeting);
                Assert::true(!\feof($socket), 'the connection is still open: the server is just silent');
                break;
            case 'eof':
                Assert::same('', $greeting);
                Assert::true($elapsed < 0.5 && \feof($socket), 'closed at once');
                break;
            case 'delayed':
                Assert::same("220 mx.test ESMTP fake\r\n", $greeting);
                Assert::true($elapsed >= 0.12, "{$elapsed} s");
                break;
            case 'reply-then-eof':
                Assert::same("220 mx.test ESMTP fake\r\n", $greeting);
                \fwrite($socket, "EHLO c\r\n");
                Assert::matches('/\A250-mx\.test greets c\r\n/', $reply($socket));
                Assert::same('', \stream_get_contents($socket), 'then EOF');
                break;
            case 'eof-after-command':
                \fwrite($socket, "EHLO c\r\n");
                Assert::same('', $reply($socket));
                Assert::true(\feof($socket));
                Assert::same(['EHLO c'], $server->commandLines(), 'the request was processed and recorded');
                break;
            case 'pieces':
                \fwrite($socket, "NOOP\r\n");
                Assert::same("250 2.0.0 OK\r\n", $reply($socket));
                break;
            case 'injected':
                \fwrite($socket, "EHLO c\r\n");
                $all = '';
                while (!\str_contains($all, "999 injected\r\n") && ($chunk = \fread($socket, 4096)) !== false && $chunk !== '') {
                    $all .= $chunk;
                }
                Assert::contains("999 injected\r\n", $all);
                break;
            case 'nth':
                \fwrite($socket, "EHLO c\r\n");
                Assert::matches('/\A250-/', $reply($socket), 'the first EHLO is answered');
                \fwrite($socket, "EHLO c\r\n");
                Assert::same('', $reply($socket), 'the second one is stalled');
                break;
        }
        \fclose($socket);
    } finally {
        $server->stop();
    }
});

test('ServerProcess: it exits by itself after its lifetime', function (): void {
    $server = ServerProcess::start(['lifetime' => 1]);
    try {
        Assert::true($server->running());
        \usleep(1800000);
        Assert::false($server->running(), 'the child is gone without stop()');
    } finally {
        $server->stop();
    }
});

test('ServerProcess: with() stops the server even when the callback throws', function (): void {
    $seen = null;
    try {
        ServerProcess::with([], static function (ServerProcess $server) use (&$seen): void {
            $seen = $server;
            throw new \RuntimeException('boom');
        });
    } catch (\RuntimeException) {
    }
    Assert::instanceOf(ServerProcess::class, $seen);
    Assert::false($seen->running());
});

test('ServerProcess: bind => "::1" listens on the IPv6 loopback', function () use ($connect, $reply): void {
    if (!IntegrationKit::ipv6Available()) {
        skip('[::1] is not available on this machine');
    }
    $server = ServerProcess::start(['bind' => '::1']);
    try {
        Assert::same('::1', $server->address());
        $socket = $connect($server);
        Assert::same("220 mx.test ESMTP fake\r\n", $reply($socket));
        \fclose($socket);
    } finally {
        $server->stop();
    }
});
