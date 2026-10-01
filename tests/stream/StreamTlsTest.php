<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\StreamByteStream;
use Tehsmtp\StreamConnector;
use Tehsmtp\SystemClock;
use Tehsmtp\Wire;

/*
 * The real StreamConnector + StreamByteStream (+ Wire) against a small server in a child process,
 * over plaintext and TLS: the spike rules K1-K3 (V8-V10) checked on the shipped code. A handshake
 * verified against a test CA (the §2.2 enableTls shape), TLS reads of at most one record, bytes a
 * select moved into PHP's buffer read without a stall, session tickets as a benign probe Timeout,
 * a server close as Eof, a trickling server against the absolute deadline, and the warnings that
 * §4.2/§4.3 classify. Always 127.0.0.1 (§9.3); the child exits by itself after 20 s.
 */

/** The child server. Commands are read one per line; it serves one client. */
$serverScript = <<<'PHP'
<?php
/*
 * StreamTlsTest server. Usage: php server.php <tls|tls12|plain|greet> [cert key]
 *   tls: TLS 1.2 or 1.3; tls12: TLS 1.2 only; plain: no TLS; greet: plaintext "220" at once.
 * Binds 127.0.0.1:0, prints "PORT n", accepts one client, then one command per line:
 *   SAY <text>           text CRLF in one write
 *   BLOB <n>             n pattern bytes in ONE write
 *   TRICKLE <ms> <text>  text CRLF one byte per write, ms apart
 *   LATER <ms> <text>    wait, then text CRLF in one write
 *   CLOSE                close the connection (TLS: close_notify + FIN) and exit
 */
declare(strict_types=1);
[$mode, $cert, $key] = array_slice($argv, 1) + ['plain', '', ''];
$end = microtime(true) + 20;
$tls = $mode === 'tls' || $mode === 'tls12';
$ctx = stream_context_create($tls ? ['ssl' => ['local_cert' => $cert, 'local_pk' => $key, 'verify_peer' => false]] : []);
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND | STREAM_SERVER_LISTEN, $ctx);
if ($server === false) {
    fwrite(STDERR, "cannot listen: $errstr\n");
    exit(1);
}
$name = stream_socket_get_name($server, false);
echo 'PORT ', substr($name, strrpos($name, ':') + 1), "\n";
fflush(STDOUT);
$conn = stream_socket_accept($server, 10);
if ($conn === false) {
    exit(1);
}
stream_set_timeout($conn, 20);
if ($mode === 'greet') {
    fwrite($conn, "220 plaintext ESMTP\r\n");
}
if ($tls) {
    $mask = STREAM_CRYPTO_METHOD_TLSv1_2_SERVER | ($mode === 'tls' ? STREAM_CRYPTO_METHOD_TLSv1_3_SERVER : 0);
    if (stream_socket_enable_crypto($conn, true, $mask) !== true) {
        fwrite(STDERR, "server handshake failed\n");
        exit(0);
    }
}
while (microtime(true) < $end && ($line = fgets($conn)) !== false) {
    [$command, $arg] = explode(' ', rtrim($line, "\r\n"), 2) + ['', ''];
    switch ($command) {
        case 'SAY':
            fwrite($conn, "$arg\r\n");
            break;
        case 'BLOB':
            $data = '';
            for ($i = 0; strlen($data) < (int) $arg; $i++) {
                $data .= sprintf('%07d|', $i);
            }
            fwrite($conn, substr($data, 0, (int) $arg));
            break;
        case 'TRICKLE':
            [$ms, $text] = explode(' ', $arg, 2);
            foreach (str_split("$text\r\n") as $byte) {
                if (@fwrite($conn, $byte) !== 1) {
                    exit(0);
                }
                usleep((int) $ms * 1000);
            }
            break;
        case 'LATER':
            [$ms, $text] = explode(' ', $arg, 2);
            usleep((int) $ms * 1000);
            fwrite($conn, "$text\r\n");
            break;
        case 'CLOSE':
            fclose($conn);
            usleep(2000000);
            exit(0);
    }
}
PHP;

/** A CA and a leaf for localhost / 127.0.0.1 (EC P-256: fast), written to $dir. @return array{string, string, string} ca, cert, key */
$certificates = static function (string $dir): array {
    $cnf = "{$dir}/openssl.cnf";   // Windows has no default openssl.cnf (G27)
    \file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n"
        . "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
        . "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
        . "subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityKeyIdentifier=keyid\n");
    // private_key_bits means nothing for an EC key, but PHP checks it against 384 for every key type.
    $options = ['config' => $cnf, 'digest_alg' => 'sha256', 'private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1',
        'private_key_bits' => 2048];
    $caKey = \openssl_pkey_new($options);
    $ca = \openssl_csr_sign(\openssl_csr_new(['commonName' => 'tehsmtp test CA'], $caKey, $options), null, $caKey, 1,
        $options + ['x509_extensions' => 'v3_ca'], 1);
    $leafKey = \openssl_pkey_new($options);
    $leaf = \openssl_csr_sign(\openssl_csr_new(['commonName' => 'localhost'], $leafKey, $options), $ca, $caKey, 1,
        $options + ['x509_extensions' => 'v3_leaf'], 2);
    if ($ca === false || $leaf === false || !\openssl_x509_export($ca, $caPem) || !\openssl_x509_export($leaf, $leafPem)
        || !\openssl_pkey_export($leafKey, $keyPem, null, ['config' => $cnf])) {
        Assert::fail('certificate generation failed');
    }
    while (\openssl_error_string() !== false) {
        // stale entries from the config lookups; they would confuse later diagnostics (G27)
    }
    $files = ["{$dir}/ca.pem" => $caPem, "{$dir}/leaf.pem" => $leafPem, "{$dir}/leaf.key" => $keyPem];
    foreach ($files as $path => $pem) {
        \file_put_contents($path, $pem);
    }
    return \array_keys($files);
};

/**
 * Starts the child server in $mode, connects with the real StreamConnector (timeout 2 s) and runs
 * $fn(StreamByteStream, string $caFile); stops the child and removes its files afterwards.
 */
$serve = static function (string $mode, \Closure $fn) use ($serverScript, $certificates): void {
    $tls = $mode !== 'plain' && $mode !== 'greet';
    if (($tls || $mode === 'greet') && !\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $dir = Runner::tempDir('stream-tls');
    $process = null;
    $pipes = [];
    try {
        \file_put_contents("{$dir}/server.php", $serverScript);
        [$ca, $cert, $key] = $tls ? $certificates($dir) : ['', '', ''];
        $process = \proc_open([\PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', "{$dir}/server.php",
            $mode, $cert, $key], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', "{$dir}/server.err", 'w']], $pipes);
        if (!\is_resource($process)) {
            Assert::fail('proc_open failed');
        }
        $line = \fgets($pipes[1]);   // blocking: the child prints its port once it listens (no polling)
        if (!\is_string($line) || \preg_match('/\APORT (\d+)/', $line, $m) !== 1) {
            Assert::fail('the server did not start: ' . Assert::export($line) . ' ' . \file_get_contents("{$dir}/server.err"));
        }
        $io = (new StreamConnector())->connect('127.0.0.1', (int) $m[1], 2.0, null);
        try {
            $fn($io, $ca);
        } finally {
            $io->close();
        }
    } finally {
        foreach ($pipes as $pipe) {
            \fclose($pipe);
        }
        if (\is_resource($process)) {
            \proc_terminate($process);
            \proc_close($process);
        }
        Runner::removeTree($dir);
    }
};

/** The client side of §4.3, verified against the test CA. */
$context = static fn (string $ca, string $peerName = 'localhost'): array => [
    'cafile' => $ca, 'peer_name' => $peerName, 'verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false,
    'SNI_enabled' => true, 'disable_compression' => true, 'capture_peer_cert' => true, 'capture_peer_cert_chain' => true,
];

$mask = \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;   // 97, §4.3

/** Seconds $fn takes. */
$time = static function (\Closure $fn, mixed &$result = null): float {
    $start = \hrtime(true);
    $result = $fn();
    return (\hrtime(true) - $start) / 1e9;
};

/** Writes a whole command to the server (it is short: one writeSome suffices). */
$tell = static function (StreamByteStream $io, string $commands): void {
    Assert::same(\strlen($commands), $io->writeSome($commands, 2.0), 'the command was written');
};

test('enableTls: a verified handshake returns ok, the protocol, the peer certificate and the chain (§2.2)', function () use ($serve, $context, $mask, $tell): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($context, $mask, $tell): void {
        $defaults = \stream_context_get_options(\stream_context_get_default());
        $result = $io->enableTls($context($ca), $mask);
        Assert::true($result['ok'], \implode("\n", $io->lastWarnings()));
        Assert::false($result['timedOut']);
        Assert::same([], $io->lastWarnings());
        Assert::contains($result['info']['protocol'], ['TLSv1.2', 'TLSv1.3']);
        Assert::notSame('', $result['info']['cipher_name']);
        Assert::instanceOf(\OpenSSLCertificate::class, $result['peer']);
        Assert::same('localhost', \openssl_x509_parse($result['peer'])['subject']['CN']);
        Assert::true(\count($result['chain']) >= 1, 'capture_peer_cert_chain');
        foreach ($result['chain'] as $certificate) {
            Assert::instanceOf(\OpenSSLCertificate::class, $certificate);
        }
        Assert::same($defaults, \stream_context_get_options(\stream_context_get_default()), 'the options went to the stream\'s own context (I9)');
        $tell($io, "SAY 250 hello over TLS\r\n");
        $wire = new Wire($io, new SystemClock(), null);
        Assert::same(['hello over TLS'], $wire->readReply(Stage::Ehlo, 2.0, false)->lines);
    });
});

test('TLS reads return at most one record (16 KiB) and drain it: no stall, nothing left inside OpenSSL (V8)', function () use ($serve, $context, $mask, $tell, $time): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($context, $mask, $tell, $time): void {
        Assert::true($io->enableTls($context($ca), $mask)['ok']);
        $tell($io, "BLOB 40000\r\n");
        $data = '';
        $sizes = [];
        $slowest = 0.0;
        while (\strlen($data) < 40000) {
            $slowest = \max($slowest, $time(static fn () => $io->readSome(Wire::READ_CHUNK, 2.0), $chunk));
            Assert::true(\is_string($chunk), 'bytes, not ' . Assert::export($chunk));
            $sizes[] = \strlen($chunk);
            $data .= $chunk;
        }
        Assert::same(40000, \strlen($data));
        Assert::same('0000000|0000001|', \substr($data, 0, 16));
        Assert::true(\max($sizes) <= 16384, 'read sizes ' . \implode(', ', $sizes));
        Assert::true($slowest < 1.0, "no read waited for more than was there ({$slowest} s)");
        Assert::same(0, $io->unreadBytes());
    });
});

test('bytes a select moved from OpenSSL into PHP\'s buffer are read at once, never after a stall (V8)', function () use ($serve, $context, $mask, $tell, $time): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($context, $mask, $tell, $time): void {
        Assert::true($io->enableTls($context($ca), $mask)['ok']);
        $tell($io, 'SAY 421 4.4.2 ' . \str_repeat('z', 90) . "\r\n");   // a 102-byte line in one record
        $first = $io->readSome(64, 2.0);
        Assert::true(\is_string($first) && \strlen($first) === 64, 'a deliberately short read: ' . Assert::export($first));
        Assert::same(0, $io->unreadBytes(), 'the rest is inside OpenSSL');
        Assert::true($io->pollReadable(), 'select sees it');
        Assert::same(38, $io->unreadBytes(), 'and moved it into PHP\'s buffer');
        $seconds = $time(static fn () => $io->readSome(Wire::READ_CHUNK, 5.0), $rest);
        Assert::same(\str_repeat('z', 36) . "\r\n", $rest);
        Assert::true($seconds < 1.0, "read min(max, unread_bytes) at once, not after the 5 s timeout ({$seconds} s)");
    });
});

test('after a TLS 1.3 handshake the session tickets make the socket readable; the probe finds a benign Timeout (V9)', function () use ($serve, $context, $mask, $tell, $time): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($context, $mask, $tell, $time): void {
        $result = $io->enableTls($context($ca), $mask);
        Assert::true($result['ok']);
        if ($result['info']['protocol'] !== 'TLSv1.3') {
            skip('TLS 1.3 was not negotiated');
        }
        $readable = false;
        for ($i = 0; $i < 50 && !$readable; $i++) {
            \usleep(20000);
            $readable = $io->pollReadable();
        }
        Assert::true($readable, 'the tickets made the socket readable');
        $wire = new Wire($io, new SystemClock(), null);
        $seconds = $time(static fn () => $wire->assertQuiescent(), $found);
        Assert::same(null, $found, 'a probe Timeout is benign');
        Assert::true($seconds >= Wire::PROBE - 0.05 && $seconds < 1.5, "the probe waited PROBE seconds ({$seconds} s)");
        Assert::same(null, $wire->assertQuiescent(), 'still quiet');
        $tell($io, "SAY 250 2.0.0 still in step\r\n");
        Assert::same('still in step', $wire->readReply(Stage::Rset, 2.0, true)->text(), 'nothing was lost');
    });
});

test('a nearly spent deadline on TLS is still a bounded wait: never stream_set_timeout(0, 0), which is none (V9)', function () use ($serve, $context, $mask, $tell, $time): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($context, $mask, $tell, $time): void {
        Assert::true($io->enableTls($context($ca), $mask)['ok']);
        $tell($io, "LATER 1500 250 late\r\n");   // bounds the damage if the clamp were missing: a 1.5 s wait, not forever
        foreach ([1e-9, 4e-7] as $timeout) {
            $seconds = $time(static fn () => $io->readSome(Wire::READ_CHUNK, $timeout), $result);
            Assert::same(IoEvent::Timeout, $result, (string) $timeout);
            Assert::true($seconds < 0.5, "{$timeout} s became a wait of {$seconds} s");
        }
    });
});

test('TLS 1.2 sends no session tickets: the socket stays quiet after the handshake (V9)', function () use ($serve, $context, $mask): void {
    $serve('tls12', static function (StreamByteStream $io, string $ca) use ($context, $mask): void {
        $result = $io->enableTls($context($ca), $mask);
        Assert::true($result['ok']);
        Assert::same('TLSv1.2', $result['info']['protocol']);
        \usleep(100000);
        Assert::false($io->pollReadable());
    });
});

dataset('a server close reads as Eof after the data sent before it; later writes fail (V9, K2-d)', ['plain' => 'plain', 'tls' => 'tls'],
    function (string $mode) use ($serve, $context, $mask, $tell): void {
        $serve($mode, static function (StreamByteStream $io, string $ca) use ($mode, $context, $mask, $tell): void {
            if ($mode === 'tls') {
                Assert::true($io->enableTls($context($ca), $mask)['ok']);
            }
            $tell($io, "SAY 421 4.3.2 shutting down\r\nCLOSE\r\n");
            $wire = new Wire($io, new SystemClock(), null);
            Assert::same(421, $wire->readReply(Stage::Rcpt, 2.0, true)->code, 'the line sent before the close comes first');
            $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 2.0, true), Reason::ConnectionLost);
            Assert::contains('the server closed the connection', $e->getMessage());
            Assert::same(IoEvent::Eof, $io->readSome(Wire::READ_CHUNK, 1.0), 'and Eof again');
            $results = [];
            for ($i = 0; $i < 10; $i++) {
                $results[] = $written = $io->writeSome("NOOP\r\n", 1.0);
                if ($written === IoEvent::Error) {
                    break;
                }
                \usleep(50000);
            }
            Assert::same(IoEvent::Error, \end($results), 'a write after the close eventually fails: ' . Assert::export($results));
        });
    });

dataset('an idle server close is Eof, with or without a select first (PHP flags eof on TLS only sometimes)', [
    'plain, read at once' => ['plain', false], 'plain, after a select' => ['plain', true],
    'tls, read at once' => ['tls', false], 'tls, after a select' => ['tls', true],
], function (string $mode, bool $select) use ($serve, $context, $mask, $tell): void {
    $serve($mode, static function (StreamByteStream $io, string $ca) use ($mode, $select, $context, $mask, $tell): void {
        if ($mode === 'tls') {
            Assert::true($io->enableTls($context($ca), $mask)['ok']);
        }
        $tell($io, "CLOSE\r\n");
        \usleep(100000);
        if ($select) {
            Assert::true($io->pollReadable(), 'a close is readable');
        }
        Assert::same(IoEvent::Eof, $io->readSome(Wire::READ_CHUNK, 1.0), 'the session tickets, if any, are absorbed on the way');
    });
});

dataset('a trickling server cannot stretch the absolute reply deadline (§3.6, I6, D7)', ['plain' => 'plain', 'tls' => 'tls'],
    function (string $mode) use ($serve, $context, $mask, $tell, $time): void {
        $serve($mode, static function (StreamByteStream $io, string $ca) use ($mode, $context, $mask, $tell, $time): void {
            if ($mode === 'tls') {
                Assert::true($io->enableTls($context($ca), $mask)['ok']);
            }
            $tell($io, 'TRICKLE 30 250 ' . \str_repeat('t', 300) . "\r\n");   // about 9 s of bytes, 30 ms apart
            $wire = new Wire($io, new SystemClock(), null);
            $seconds = $time(static fn () => Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Data, 0.6, true),
                Reason::Timeout));
            Assert::true($seconds >= 0.55 && $seconds < 1.6, "stopped at the 0.6 s deadline while bytes kept coming ({$seconds} s)");
            Assert::true($wire->bufferedBytes() > 4, 'bytes did arrive in the meantime');
        });
    });

dataset('a certificate that fails verification: ok false with the reason in the warnings, never a throw (§4.3)', [
    'wrong name' => ['wrong.example', true, 'did not match expected CN'],
    'untrusted CA' => ['localhost', false, 'certificate verify failed'],
], function (string $peerName, bool $withCa, string $warning) use ($serve, $context, $mask): void {
    $serve('tls', static function (StreamByteStream $io, string $ca) use ($peerName, $withCa, $warning, $context, $mask): void {
        $options = $context($ca, $peerName);
        if (!$withCa) {
            unset($options['cafile']);   // the platform store, which does not know the test CA
        }
        $result = $io->enableTls($options, $mask);
        Assert::same(['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []], $result);
        Assert::contains($warning, \implode("\n", $io->lastWarnings()));
    });
});

test('implicit TLS against a plaintext server: "wrong version number" in the warnings (the §4.2 hint)', function () use ($serve, $mask): void {
    $serve('greet', static function (StreamByteStream $io) use ($mask): void {
        \usleep(50000);   // the "220" is already waiting when the ClientHello goes out
        $result = $io->enableTls(['peer_name' => 'localhost', 'verify_peer' => true], $mask);
        Assert::false($result['ok']);
        Assert::false($result['timedOut']);
        Assert::contains('wrong version number', \implode("\n", $io->lastWarnings()));
    });
});
