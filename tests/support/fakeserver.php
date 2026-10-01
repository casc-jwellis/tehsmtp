<?php
/**
 * fakeserver.php: FakeSmtpServer's engine served over real TCP (§9.3), for ServerProcess and the
 * examples. It is a test support script, not a test: php tests/support/fakeserver.php <config.json>
 *
 * The process binds <bind>:0, prints "PORT <n>" on stdout, then accepts one client at a time (a
 * client that reconnects closes the old connection first) until `lifetime` seconds have passed,
 * and exits by itself, so an orphan never outlives a test run. Warnings go to stderr, which
 * ServerProcess sends to a file.
 *
 * The config is one JSON object, every key optional except `records`:
 *   records    path of the records file: the server rewrites it (JSON) BEFORE it sends any reply that
 *              changed the records, so a client that has read its last reply can trust it. Message data
 *              is base64 in "data" (ServerProcess::records() decodes it).
 *   profile    a FakeSmtpServer profile (JSON-able keys only: no hooks); `starttls` is set by tls=starttls
 *   bind       '127.0.0.1' (default) or '::1'
 *   tls        'none' (default) | 'implicit' (TLS before the greeting) | 'starttls' (advertised; the
 *              handshake follows the 220 to STARTTLS)
 *   cert       PEM file with the certificate (and chain) and private key: the server certificate
 *   sni        name => PEM file: certificates served for a client's SNI name; cert answers any other
 *   tlsVersions '1.2' | '1.3' | 'any' (default)
 *   lifetime   seconds before the process exits (default 10)
 *   faults     list of transport behaviours, each {on, do, ms?, nth?, connection?, bytes?}:
 *                on          'greeting' | 'tls' (right after a handshake, before anything is read) | 'data' (a chunk
 *                            of message data) | 'final' (the chunk that completes the message: the terminator) |
 *                            a regular expression (no delimiters, case-insensitive) matched against the
 *                            first command line of a chunk ("^EHLO")
 *                do          'stall'         process the request, send no reply, then wait (ms, default: until the client
 *                                            closes or the process exits)
 *                            'disconnect'    process the request, close the connection without a reply
 *                            'close-after'   send the reply, then close the connection
 *                            'trickle'       send the reply one byte at a time, ms apart
 *                            'delay'         wait ms, then send the reply
 *                            'stop-reading'  send the reply, then never read again, deaf to every client (ms, default: until
 *                                            exit; the server is single-threaded, so give ms when a test reconnects)
 *                            'inject'        send the reply and then `bytes` in a write of their own
 *                nth         apply at the n-th match on the connection (default 1)
 *                connection  only on this connection (1-based; default: every one)
 *
 * Records file: {messages, commands, auths, violations, writes, connections, events}; events are
 * transport notes ("connection 2: TLS handshake failed: ...", "connection 1: TLS TLSv1.3 ...").
 *
 * Over TCP the client's write boundaries are not preserved, so the profile gets `tcp => true`: the
 * engine then skips its "terminator in a write of its own" check (TerminatorWriteTest covers it in memory).
 */

declare(strict_types=1);

namespace Tehsmtp\Tests;

\spl_autoload_register(static function (string $class): void {
    $prefix = 'Tehsmtp\\Tests\\';
    if (\str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/' . \substr($class, \strlen($prefix)) . '.php';
        if (\is_file($file)) {
            require $file;
        }
    }
});

/** One run of the server; see the file docblock. */
final class TcpFakeServer
{
    /** @var resource|null */
    private $listener = null;

    private float $end;
    private string $records;
    private string $lastDump = '';

    /** @var list<string> */
    private array $events = [];

    /** @var array<string, int> "connection:fault index" => matches so far */
    private array $matches = [];

    private FakeSmtpServer $engine;

    public function __construct(private array $config)
    {
        $this->end = \microtime(true) + (float) ($config['lifetime'] ?? 10);
        $this->records = (string) ($config['records'] ?? '');
        $profile = ($config['profile'] ?? []) + ['tcp' => true];
        if (($config['tls'] ?? 'none') === 'starttls') {
            $profile['starttls'] = true;
        }
        $this->engine = new FakeSmtpServer($profile);
    }

    public function run(): int
    {
        $bind = (string) ($this->config['bind'] ?? '127.0.0.1');
        $address = \str_contains($bind, ':') ? "[{$bind}]" : $bind;
        $ssl = [];
        if (($this->config['tls'] ?? 'none') !== 'none') {
            $ssl = ['local_cert' => $this->config['cert'], 'verify_peer' => false, 'verify_peer_name' => false];
            if (isset($this->config['sni'])) {
                $ssl['SNI_server_certs'] = $this->config['sni'];
            }
        }
        $this->listener = \stream_socket_server("tcp://{$address}:0", $errno, $errstr, \STREAM_SERVER_BIND | \STREAM_SERVER_LISTEN,
            \stream_context_create($ssl === [] ? [] : ['ssl' => $ssl]));
        if ($this->listener === false) {
            \fwrite(\STDERR, "fakeserver: cannot listen on {$address}: {$errstr}\n");
            return 1;
        }
        $name = (string) \stream_socket_get_name($this->listener, false);
        echo 'PORT ', \substr($name, (int) \strrpos($name, ':') + 1), "\n";
        \fflush(\STDOUT);
        $this->dump();
        while (($left = $this->end - \microtime(true)) > 0) {
            $connection = @\stream_socket_accept($this->listener, \min($left, 1.0));
            if ($connection !== false) {
                $this->serve($connection);
            }
        }
        return 0;   // the listener is not closed: on Windows that alone takes 500 ms
    }

    /** @param resource $conn */
    private function serve($conn): void
    {
        \stream_set_timeout($conn, 1);
        $index = $this->engine->connections() + 1;
        if (($this->config['tls'] ?? 'none') === 'implicit' && !$this->handshake($conn, $index)) {
            $this->finish($conn);
            return;
        }
        $greeting = $this->engine->connect();
        $fault = $this->fault($index, 'greeting', '');
        if ($fault !== null && $this->act($conn, $fault, $greeting) === false) {
            $this->finish($conn);
            return;
        }
        if ($fault === null && !$this->send($conn, $greeting)) {
            $this->finish($conn);
            return;
        }
        $inData = false;
        $drain = false;
        while (\microtime(true) < $this->end) {
            $chunk = \fread($conn, 65536);
            if (!\is_string($chunk) || $chunk === '') {
                $meta = \stream_get_meta_data($conn);
                if (!empty($meta['timed_out']) && !$meta['eof']) {
                    continue;   // idle: keep waiting until the lifetime ends
                }
                break;   // EOF: the client closed
            }
            $line = $inData ? '' : \rtrim((string) \strtok($chunk, "\n"), "\r");
            $out = $this->engine->receive($chunk);
            $candidates = $inData ? ['data'] : ['command'];
            if ($inData && $out !== '') {
                $candidates[] = 'final';
            }
            if (!$inData && \preg_match('/\A354[ -]/', $out) === 1) {
                $inData = true;
            } elseif ($inData && $out !== '') {
                $inData = false;
            }
            $fault = null;
            foreach ($candidates as $kind) {
                $fault ??= $this->fault($index, $kind, $line);
            }
            if ($out !== '') {
                $this->dump();
            }
            if ($fault !== null) {
                if ($this->act($conn, $fault, $out) === false) {
                    break;
                }
            } elseif ($out !== '' && !$this->send($conn, $out)) {
                break;
            }
            if ($this->engine->tlsPending() && !$this->handshake($conn, $index)) {
                break;
            }
            if ($this->engine->closing()) {
                $drain = true;   // 221 or 421 sent: a polite close
                break;
            }
        }
        $this->finish($conn, $drain);
    }

    /**
     * The fault for this trigger (kind: greeting, command, data or final; the command line is matched only
     * for 'command'), if one is due: matches are counted per connection and fault.
     *
     * @return array<string, mixed>|null
     */
    private function fault(int $connection, string $kind, string $commandLine): ?array
    {
        foreach ($this->config['faults'] ?? [] as $i => $fault) {
            if (isset($fault['connection']) && $fault['connection'] !== $connection) {
                continue;
            }
            $on = (string) $fault['on'];
            $match = \in_array($on, ['greeting', 'tls', 'data', 'final'], true)
                ? $on === $kind
                : $kind === 'command' && \preg_match('~' . \str_replace('~', '\~', $on) . '~i', $commandLine) === 1;
            if (!$match) {
                continue;
            }
            $key = "{$connection}:{$i}";
            $this->matches[$key] = ($this->matches[$key] ?? 0) + 1;
            if ($this->matches[$key] === (int) ($fault['nth'] ?? 1)) {
                return $fault;
            }
        }
        return null;
    }

    /**
     * Applies a fault to the reply $out; false ends the connection.
     *
     * @param resource $conn
     */
    private function act($conn, array $fault, string $out): bool
    {
        $ms = isset($fault['ms']) ? (int) $fault['ms'] : null;
        switch ($fault['do']) {
            case 'stall':
                $this->wait($ms, $conn);
                return false;
            case 'disconnect':
                return false;
            case 'trickle':
                foreach (\str_split($out) as $byte) {
                    if (!$this->send($conn, $byte)) {
                        return false;
                    }
                    \usleep(($ms ?? 50) * 1000);
                }
                return true;
            case 'delay':
                \usleep(($ms ?? 100) * 1000);
                return $this->send($conn, $out);
            case 'stop-reading':
                if ($out !== '' && !$this->send($conn, $out)) {
                    return false;
                }
                $this->wait($ms, null);
                return false;
            case 'inject':
                return $this->send($conn, $out) && $this->send($conn, (string) $fault['bytes']);
            case 'close-after':
                $this->send($conn, $out);
                return false;
        }
        throw new \LogicException('fakeserver: unknown fault action ' . $fault['do']);
    }

    /**
     * Waits $ms milliseconds, or until the process lifetime ends. With $conn the wait ends early when the client
     * closes (whatever it still sends is discarded), so a client that gave up can reconnect at once; without it
     * the server is deaf for the whole time, which is what 'stop-reading' means.
     *
     * @param resource|null $conn
     */
    private function wait(?int $ms, $conn): void
    {
        $until = $ms === null ? $this->end : \min($this->end, \microtime(true) + $ms / 1000);
        while (\microtime(true) < $until) {
            if ($conn === null) {
                \usleep(20000);
                continue;
            }
            $read = [$conn];
            $write = $except = null;
            if (\stream_select($read, $write, $except, 0, 50000) > 0) {
                $data = \fread($conn, 65536);
                if (!\is_string($data) || $data === '') {
                    return;   // the client closed
                }
            }
        }
    }

    /** @param resource $conn */
    private function send($conn, string $bytes): bool
    {
        for ($offset = 0, $n = \strlen($bytes); $offset < $n;) {
            $written = @\fwrite($conn, \substr($bytes, $offset));
            if (!\is_int($written) || $written < 1) {
                return false;
            }
            $offset += $written;
        }
        return true;
    }

    /**
     * The server side of the handshake (implicit TLS, or after the 220 to STARTTLS).
     *
     * @param resource $conn
     */
    private function handshake($conn, int $index): bool
    {
        $mask = match ($this->config['tlsVersions'] ?? 'any') {
            '1.2' => \STREAM_CRYPTO_METHOD_TLSv1_2_SERVER,
            '1.3' => \STREAM_CRYPTO_METHOD_TLSv1_3_SERVER,
            default => \STREAM_CRYPTO_METHOD_TLSv1_2_SERVER | \STREAM_CRYPTO_METHOD_TLSv1_3_SERVER,
        };
        \stream_set_blocking($conn, true);
        \stream_set_timeout($conn, 3);
        $warnings = [];
        \set_error_handler(static function (int $type, string $message) use (&$warnings): bool {
            $warnings[] = $message;
            return true;
        });
        try {
            $ok = \stream_socket_enable_crypto($conn, true, $mask) === true;
        } finally {
            \restore_error_handler();
        }
        \stream_set_timeout($conn, 1);
        if (!$ok) {
            $this->events[] = "connection {$index}: TLS handshake failed: " . \implode(' | ', $warnings);
            $this->dump();
            return false;
        }
        $crypto = \stream_get_meta_data($conn)['crypto'] ?? [];
        $this->events[] = "connection {$index}: TLS " . ($crypto['protocol'] ?? '?') . ' ' . ($crypto['cipher_name'] ?? '?');
        if ($this->engine->tlsPending()) {
            $this->engine->tlsStarted();
        }
        $this->dump();
        $fault = $this->fault($index, 'tls', '');
        return $fault === null || $this->act($conn, $fault, '');
    }

    /**
     * Closes a connection. After a 221 or 421 the client's last bytes are read first ($drain), so that
     * closing with unread data does not turn into a reset that discards the reply in flight (G22); a
     * fault (disconnect, stall) closes at once.
     *
     * @param resource $conn
     */
    private function finish($conn, bool $drain = false): void
    {
        if ($drain) {
            \stream_set_timeout($conn, 0, 300000);
            @\fread($conn, 65536);
        }
        @\fclose($conn);
    }

    /** Writes the records file when it changed. */
    private function dump(): void
    {
        if ($this->records === '') {
            return;
        }
        $messages = \array_map(static fn (array $m): array => ['data' => \base64_encode($m['data'])] + $m, $this->engine->messages());
        $json = \json_encode([
            'messages' => $messages,
            'commands' => $this->engine->commands(),
            'auths' => $this->engine->auths(),
            'violations' => $this->engine->violations(),
            'writes' => $this->engine->writes(),
            'connections' => $this->engine->connections(),
            'events' => $this->events,
        ], \JSON_INVALID_UTF8_SUBSTITUTE | \JSON_PARTIAL_OUTPUT_ON_ERROR);
        if ($json !== false && $json !== $this->lastDump) {
            \file_put_contents($this->records, $json);
            $this->lastDump = $json;
        }
    }
}

$config = \json_decode((string) @\file_get_contents($argv[1] ?? ''), true);
if (!\is_array($config)) {
    \fwrite(\STDERR, "usage: php fakeserver.php <config.json> (see the file docblock)\n");
    exit(2);
}
exit((new TcpFakeServer($config))->run());
