<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Connector;
use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Tls;

/**
 * Builds Mailers for the protocol flows (§9.3, §9.4): the real Mailer, Session and Wire over a
 * ScriptedConnector or a FakeSmtpServer, with a FixedClock, a SeededRandom, the EHLO identity
 * client.test and a logger that records every line. Plus script fragments for the usual
 * exchanges, in pipelined or serial form.
 *
 *     [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, [
 *         ['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<bob@example.test>', '250 ok']]),
 *         ...MailerHarness::data(), ...MailerHarness::quit()]);
 *     [$mailer, $log] = MailerHarness::mailer($connector, $clock);
 *     $result = $mailer->send(MailerHarness::message());
 *     $mailer->close();
 *     $connector->assertDone();
 *
 * Tests that serialize() an exception must build the Mailer inline instead: a frame of mailer()
 * holds the connector, and the FakeSmtpServer's is an anonymous class (§8.4, gotcha 5).
 */
final class MailerHarness
{
    public const HOST = 'mx.test';
    public const HELO = 'client.test';
    public const FROM = 'ann@example.test';
    public const TO = 'bob@example.test';

    /**
     * A Mailer with deterministic seams. $options are Mailer named arguments and win over the
     * defaults: host mx.test, port 25, Tls::None, helo client.test, the recording logger
     * ('logger' => null for none).
     *
     * @return array{Mailer, \ArrayObject<int, string>} the Mailer and the logged lines
     */
    public static function mailer(Connector $connector, FixedClock $clock, array $options = []): array
    {
        $log = new \ArrayObject();
        $logger = static function (string $line) use ($log): void {
            $log[] = $line;
        };
        $defaults = ['host' => self::HOST, 'port' => 25, 'tls' => Tls::None, 'helo' => self::HELO, 'clock' => $clock,
            'random' => new SeededRandom('mailer'), 'connector' => $connector, 'logger' => $logger];
        return [new Mailer(...($options + $defaults)), $log];
    }

    /**
     * A ScriptedConnector over one script per connection, sharing one FixedClock that moves 1 ms
     * per call (so deadline loops end).
     *
     * @param string|list<string>|ScriptedStream ...$scripts
     * @return array{ScriptedConnector, FixedClock}
     */
    public static function scripted(string|array|ScriptedStream ...$scripts): array
    {
        $clock = new FixedClock(step: 0.001);
        return [new ScriptedConnector($scripts, $clock), $clock];
    }

    /** A FakeSmtpServer's in-memory connector with the clock to give the Mailer. */
    public static function served(FakeSmtpServer $server): array
    {
        $clock = new FixedClock(step: 0.001);
        return [$server->connector($clock), $clock];
    }

    /** A one-part text message from ann@example.test to $to (default bob@example.test), reproducible. */
    public static function message(string ...$to): Message
    {
        return (new Message(new SeededRandom('message')))
            ->from('Ann <' . self::FROM . '>')
            ->to(...($to === [] ? [self::TO] : $to))
            ->subject('Hello')
            ->text("Hello Bob,\n.a line with a leading dot\nbye\n");
    }

    /**
     * The greeting and the EHLO exchange advertising $extensions.
     *
     * @param list<string> $extensions
     * @return list<string>
     */
    public static function setup(array $extensions = ['PIPELINING', 'ENHANCEDSTATUSCODES']): array
    {
        return [...SessionHarness::greeting(), ...SessionHarness::ehlo($extensions)];
    }

    /**
     * MAIL and RCPT: pipelined, ONE write with every command and then the replies in order;
     * serial, each command followed by its reply. Give the pairs the client really sends in
     * that mode (serial mode sends no RCPT after a failed MAIL or after a limit reply).
     *
     * @param list<array{string, string}> $pairs [command, reply line]
     * @return list<string>
     */
    public static function tx(bool $pipelined, array $pairs): array
    {
        if (!$pipelined) {
            $lines = [];
            foreach ($pairs as [$command, $reply]) {
                $lines[] = "C: {$command}";
                $lines[] = "S: {$reply}";
            }
            return $lines;
        }
        return ['C* ' . \implode(' ⏎ ', \array_column($pairs, 0)), ...\array_map(static fn (string $r): string => "S: {$r}",
            \array_column($pairs, 1))];
    }

    /**
     * The usual envelope of message(): MAIL FROM ann, RCPT TO each of $to, all accepted.
     *
     * @return list<array{string, string}>
     */
    public static function accepted(string ...$to): array
    {
        $pairs = [['MAIL FROM:<' . self::FROM . '>', '250 2.1.0 ok']];
        foreach ($to === [] ? [self::TO] : $to as $rcpt) {
            $pairs[] = ["RCPT TO:<{$rcpt}>", '250 2.1.5 ok'];
        }
        return $pairs;
    }

    /**
     * DATA, 354, the message data, the terminator in its own write, the final reply.
     *
     * @return list<string>
     */
    public static function data(string $final = '250 2.0.0 Ok: queued as 42'): array
    {
        return ['C: DATA', 'S: 354 go ahead', '!body', 'C: .', "S: {$final}"];
    }

    /** @return list<string> */
    public static function quit(): array
    {
        return ['C: QUIT', 'S: 221 bye'];
    }

    /** STARTTLS accepted and the handshake done, then EHLO again with $extensions. */
    public static function starttls(array $extensions = ['PIPELINING', 'ENHANCEDSTATUSCODES']): array
    {
        return ['C: STARTTLS', 'S: 220 2.0.0 ready', '!tls ok', ...SessionHarness::ehlo($extensions)];
    }

    /** The AUTH PLAIN line with the initial response for $user and $password (RFC 4616). */
    public static function plain(string $user = FakeSmtpServer::USER, string $password = FakeSmtpServer::PASSWORD): string
    {
        return 'AUTH PLAIN ' . \base64_encode("\0{$user}\0{$password}");
    }

    /** The XOAUTH2 response line (base64 of user=U ^A auth=Bearer T ^A ^A). */
    public static function xoauth2(string $token, string $user = FakeSmtpServer::USER): string
    {
        return \base64_encode("user={$user}\x01auth=Bearer {$token}\x01\x01");
    }

    /** Every logged line joined with "\n". */
    public static function logText(\ArrayObject $log): string
    {
        return \implode("\n", $log->getArrayCopy());
    }

    /** The Mailer's current Session (for forgePid() and state checks), read through reflection. */
    public static function session(Mailer $mailer): ?\Tehsmtp\Session
    {
        return (new \ReflectionProperty(Mailer::class, 'session'))->getValue($mailer);
    }
}
