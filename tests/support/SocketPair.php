<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\StreamByteStream;

/**
 * Two connected sockets in this process (§9.3), for testing the real StreamByteStream: the
 * client end is wrapped like StreamConnector does it (read buffer 0), the server end is driven by
 * the test. Windows needs STREAM_PF_INET (real loopback TCP sockets); Linux and macOS refuse an
 * AF_INET pair, so they get a UNIX pair, which has no IP peer name (peer-IP tests use ServerProcess).
 * No TLS: enable_crypto is refused on a socket pair.
 *
 * Write backpressure cannot be tested here: on Windows a socket-pair socket is blocking at the OS
 * level, so a write the peer never drains blocks forever whatever stream_set_timeout says (seen on
 * 8.3). A stream_socket_client() socket is non-blocking underneath and PHP's poll honours the
 * timeout, so StreamConnectorTest tests write timeouts on a real loopback connection.
 */
final class SocketPair
{
    /** @var resource */
    public $client;

    /** @var resource */
    public $server;

    /** @param resource $client @param resource $server */
    private function __construct($client, $server)
    {
        $this->client = $client;
        $this->server = $server;
    }

    public static function open(): self
    {
        $domain = \PHP_OS_FAMILY === 'Windows' ? \STREAM_PF_INET : \STREAM_PF_UNIX;
        $pair = \stream_socket_pair($domain, \STREAM_SOCK_STREAM, \STREAM_IPPROTO_IP);
        if ($pair === false) {
            Assert::fail('stream_socket_pair() failed');
        }
        [$client, $server] = $pair;
        if (\stream_set_read_buffer($client, 0) !== 0) {
            Assert::fail('stream_set_read_buffer(0) failed on the client end');
        }
        \stream_set_timeout($server, 2);
        return new self($client, $server);
    }

    /** The real StreamByteStream on the client end. */
    public function byteStream(): StreamByteStream
    {
        return new StreamByteStream($this->client);
    }

    /** Writes all bytes from the server end (the kernel buffer holds about 64 KiB). */
    public function send(string $bytes): void
    {
        for ($offset = 0, $n = \strlen($bytes); $offset < $n; $offset += $written) {
            $written = \fwrite($this->server, \substr($bytes, $offset));
            if (!\is_int($written) || $written < 1) {
                Assert::fail('SocketPair: the server end could not write');
            }
        }
    }

    /** Reads what the client wrote so far, waiting up to $timeout for the first byte. */
    public function receive(float $timeout = 1.0): string
    {
        $read = [$this->server];
        $write = $except = null;
        $sec = (int) $timeout;
        if (\stream_select($read, $write, $except, $sec, (int) (($timeout - $sec) * 1e6)) !== 1) {
            return '';
        }
        $data = \fread($this->server, 1 << 20);
        return \is_string($data) ? $data : '';
    }

    /** Closes the server end: the client then sees EOF. */
    public function closeServer(): void
    {
        if (\is_resource($this->server)) {
            \fclose($this->server);
        }
    }

    /** Closes both ends (whatever is still open). */
    public function close(): void
    {
        $this->closeServer();
        if (\is_resource($this->client)) {
            \fclose($this->client);
        }
    }
}
