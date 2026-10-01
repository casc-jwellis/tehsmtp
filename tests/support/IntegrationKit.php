<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Tls;

/**
 * Builders for the integration tests (§9.2): the real Mailer over real sockets against a
 * ServerProcess, with deterministic Message-IDs and Content-IDs (SeededRandom) and the EHLO
 * identity client.test. Real sockets need the real clock, so no Clock is injected.
 *
 *     $server = ServerProcess::start();
 *     $mailer = IntegrationKit::mailer($server);                    // Tls::None, 127.0.0.1
 *     $secure = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, ...IntegrationKit::verified()]);
 *
 * Mailer options are named arguments and win over the defaults.
 */
final class IntegrationKit
{
    public const HELO = 'client.test';
    public const FROM = 'ann@example.test';
    public const TO = 'bob@example.test';

    /**
     * A Mailer for $server: host 127.0.0.1 (the server's address), its port, Tls::None, helo client.test.
     *
     * @param array<string, mixed> $options Mailer named arguments
     */
    public static function mailer(ServerProcess $server, array $options = []): Mailer
    {
        $host = $server->address();
        $defaults = ['host' => \str_contains($host, ':') ? "[{$host}]" : $host, 'port' => $server->port(), 'tls' => Tls::None,
            'helo' => self::HELO, 'random' => new SeededRandom('integration')];
        return new Mailer(...($options + $defaults));
    }

    /**
     * Mailer options that verify a TLS server whose certificate names localhost: host "localhost" is
     * verified, 127.0.0.1 is dialled (Windows tries ::1 first for "localhost", G16), the test CA is the
     * only trust anchor. Merge with mailer()'s $options.
     *
     * @return array<string, mixed>
     */
    public static function verified(?string $connectAddress = '127.0.0.1'): array
    {
        return ['host' => 'localhost', 'connectAddress' => $connectAddress, 'caFile' => CertFactory::ca()['cert']];
    }

    /**
     * A ServerProcess speaking TLS in $mode ('implicit' or 'starttls') with the CertFactory leaf $leaf
     * (default: the localhost certificate, names localhost, 127.0.0.1 and ::1).
     *
     * @param array<string, mixed> $config ServerProcess::start() keys; they win
     */
    public static function tlsServer(string $mode, array $config = [], ?array $leaf = null): ServerProcess
    {
        CertFactory::require();
        return ServerProcess::start($config + ['tls' => $mode, 'cert' => ($leaf ?? CertFactory::leaf('localhost'))['both']]);
    }

    /**
     * A one-part text message from ann@example.test to $to (default bob@example.test), reproducible.
     */
    public static function message(string $to = self::TO, string $text = "Hi!\nBye.\n"): Message
    {
        return (new Message(new SeededRandom('message')))->from('Ann <' . self::FROM . '>')->to($to)->subject('Hello')->text($text);
    }

    /** A temporary file of $bytes bytes of a repeating pattern under tests/.tmp, for attachments. */
    public static function patternFile(string $dir, string $name, int $bytes): string
    {
        $path = "{$dir}/{$name}";
        $handle = \fopen($path, 'wb');
        $block = \str_repeat('0123456789abcdef', 4096);   // 64 KiB
        for ($written = 0; $written < $bytes; $written += \strlen($block)) {
            \fwrite($handle, \substr($block, 0, \min(\strlen($block), $bytes - $written)));
        }
        \fclose($handle);
        return $path;
    }

    /** True when an IPv6 loopback listener can be opened here (Ipv6Test skips otherwise). */
    public static function ipv6Available(): bool
    {
        return self::canListen('::1');
    }

    /**
     * True when a listener can be bound to $address here: "::1", "127.0.0.2" (Linux and Windows accept the whole
     * 127/8; macOS needs an alias) or a LAN address. Nothing stays open.
     */
    public static function canListen(string $address): bool
    {
        $warnings = [];
        $host = \str_contains($address, ':') ? "[{$address}]" : $address;
        $socket = \Tehsmtp\Guard::run(static fn () => \stream_socket_server("tcp://{$host}:0", $errno, $errstr), $warnings);
        if (!\is_resource($socket)) {
            return false;
        }
        \fclose($socket);
        return true;
    }

    /**
     * This machine's outgoing non-loopback IPv4 address (what the routing table picks for a public
     * destination; a UDP socket is "connected" without sending a packet), or null without a route.
     */
    public static function lanAddress(): ?string
    {
        $warnings = [];
        $socket = \Tehsmtp\Guard::run(static fn () => \stream_socket_client('udp://192.0.2.1:53', $errno, $errstr, 1), $warnings);
        if (!\is_resource($socket)) {
            return null;
        }
        $name = (string) \stream_socket_get_name($socket, false);
        \fclose($socket);
        $ip = \substr($name, 0, (int) \strrpos($name, ':'));
        return $ip === '' || \str_starts_with($ip, '127.') || $ip === '0.0.0.0' ? null : $ip;
    }

    /** The command lines one client connection sent, in order (connection numbers are 1-based). */
    public static function commandsOf(ServerProcess $server, int $connection = 1): array
    {
        $lines = [];
        foreach ($server->records()['commands'] as $command) {
            if ($command['connection'] === $connection) {
                $lines[] = $command['line'];
            }
        }
        return $lines;
    }

    /**
     * The command verbs of $lines ("EHLO", "STARTTLS", "AUTH", ...): what a test wants to compare when
     * the arguments vary.
     *
     * @param list<string> $lines
     * @return list<string>
     */
    public static function verbs(array $lines): array
    {
        return \array_map(static fn (string $line): string => \strtoupper(\explode(' ', $line, 2)[0]), $lines);
    }
}
