<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * A FakeSmtpServer behind a real TCP socket, in a child process (§9.3): tests/support/fakeserver.php
 * does the serving (trickle, stall, stop-reading, disconnect, implicit TLS and STARTTLS are its
 * options; the file docblock lists them all). The child binds 127.0.0.1:0 (or [::1]:0) and prints
 * "PORT n", which start() reads with a blocking read, so there is no polling and no race. Its
 * stderr goes to a file, it exits by itself after `lifetime` seconds (10), and stop() terminates
 * it in any case. Always use 127.0.0.1, never "localhost", which Windows tries as ::1 first (G16).
 *
 *     $server = ServerProcess::start(['profile' => ['auth' => ['PLAIN']], 'tls' => 'starttls', 'cert' => $leaf['both']]);
 *     try {
 *         $mailer = new Mailer('127.0.0.1', port: $server->port(), caFile: CertFactory::ca()['cert']);
 *         $result = $mailer->send($message);
 *         $mailer->close();
 *         Assert::count(1, $server->messages());
 *         $server->assertClean();
 *     } finally {
 *         $server->stop();
 *     }
 *
 * records() is what the server knows, read from the file the child rewrites BEFORE each reply that
 * changed it: once the client has its last reply, the records are complete. Do not wrap the call
 * in with(): a test that serialize()s an exception must not have a Closure in its call chain (V7).
 *
 * The child serves ONE connection at a time (a client that reconnects closes the old connection
 * first, so a Mailer never needs more): close a Mailer before another one connects to the same
 * server. running() tells whether the child is alive, which it is not after its lifetime or stop().
 */
final class ServerProcess
{
    /** @var resource|null */
    private $process;

    /** @var array<int, resource> */
    private array $pipes = [];

    private bool $stopped = false;

    private function __construct(private string $dir, private int $port, private string $bind)
    {
    }

    /**
     * Starts the server and returns once it listens.
     *
     * @param array $config see tests/support/fakeserver.php: profile, bind, tls, cert, sni, tlsVersions, lifetime, faults
     */
    public static function start(array $config = []): self
    {
        $dir = Runner::tempDir('server');
        $config['records'] = "{$dir}/records.json";
        \file_put_contents("{$dir}/config.json", \json_encode($config, \JSON_THROW_ON_ERROR));
        $process = \proc_open(
            [\PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', '-d', 'log_errors=0', __DIR__ . '/fakeserver.php', "{$dir}/config.json"],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', "{$dir}/stderr.log", 'w']],
            $pipes,
        );
        if (!\is_resource($process)) {
            Runner::removeTree($dir);
            Assert::fail('ServerProcess: proc_open failed');
        }
        $bind = (string) ($config['bind'] ?? '127.0.0.1');
        $line = \fgets($pipes[1]);   // blocking: the child prints its port once it listens (no polling)
        if (!\is_string($line) || \preg_match('/\APORT (\d+)\r?\n\z/', $line, $m) !== 1) {
            $stderr = (string) @\file_get_contents("{$dir}/stderr.log");
            \proc_terminate($process);
            \proc_close($process);
            Runner::removeTree($dir);
            Assert::fail('ServerProcess: the server did not start: ' . Assert::export($line) . ($stderr === '' ? '' : " stderr: {$stderr}"));
        }
        $server = new self($dir, (int) $m[1], $bind);
        $server->process = $process;
        $server->pipes = $pipes;
        return $server;
    }

    /** The TCP port. */
    public function port(): int
    {
        return $this->port;
    }

    /** The address the server is bound to: "127.0.0.1" or "::1". */
    public function address(): string
    {
        return $this->bind;
    }

    /** True while the child process is alive (it exits by itself after its lifetime, and on stop()). */
    public function running(): bool
    {
        return \is_resource($this->process) && \proc_get_status($this->process)['running'];
    }

    /**
     * What the server recorded: messages (each: connection, from, mailParams, to, data as raw bytes),
     * commands, auths, violations, writes, connections and events.
     *
     * @return array{messages: list<array>, commands: list<array>, auths: list<array>, violations: list<string>,
     *               writes: list<int>, connections: int, events: list<string>}
     */
    public function records(): array
    {
        $file = "{$this->dir}/records.json";
        for ($attempt = 0; $attempt < 50; $attempt++) {
            $json = \is_file($file) ? \file_get_contents($file) : false;
            $records = \is_string($json) ? \json_decode($json, true) : null;
            if (\is_array($records)) {
                foreach ($records['messages'] as $i => $message) {
                    $records['messages'][$i]['data'] = (string) \base64_decode($message['data'], true);
                }
                return $records;
            }
            \usleep(10000);   // the child was rewriting the file at that instant
        }
        Assert::fail('ServerProcess: the records file is unreadable: ' . Assert::export($json));
    }

    /** @return list<array{connection: int, from: string, mailParams: list<string>, to: list<string>, data: string}> */
    public function messages(): array
    {
        return $this->records()['messages'];
    }

    /** Every command line the server received, as plain strings (the "connection" numbers are in records()). */
    public function commandLines(): array
    {
        return \array_column($this->records()['commands'], 'line');
    }

    /** @return list<string> */
    public function events(): array
    {
        return $this->records()['events'];
    }

    /** Fails when the client broke the protocol (the engine's violations, §9.3). */
    public function assertClean(): void
    {
        $violations = $this->records()['violations'];
        if ($violations !== []) {
            Assert::fail("the client broke the protocol:\n  " . \implode("\n  ", $violations));
        }
    }

    /** What the child printed on stderr (PHP warnings of the server itself). */
    public function stderr(): string
    {
        return (string) @\file_get_contents("{$this->dir}/stderr.log");
    }

    /** Terminates the child and removes its files; idempotent. Call it in finally. */
    public function stop(): void
    {
        if ($this->stopped) {
            return;
        }
        $this->stopped = true;
        foreach ($this->pipes as $pipe) {
            if (\is_resource($pipe)) {
                \fclose($pipe);
            }
        }
        if (\is_resource($this->process)) {
            \proc_terminate($this->process);
            \proc_close($this->process);
        }
        Runner::removeTree($this->dir);
    }

    /**
     * start(), $fn($server), stop(). Convenient, but its Closure is in the trace of everything thrown
     * inside $fn, so a test that serialize()s an exception must use start() and stop() itself.
     */
    public static function with(array $config, \Closure $fn): mixed
    {
        $server = self::start($config);
        try {
            return $fn($server);
        } finally {
            $server->stop();
        }
    }
}
