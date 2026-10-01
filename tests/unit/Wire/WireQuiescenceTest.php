<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Reply;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Wire;

/*
 * Wire::assertQuiescent (§3.6, P45) and Wire::assertNothingBeforeTls (§4.4, P2, CVE-2011-0411).
 * Both probes read READ_CHUNK (V8) and wait PROBE seconds; a probe Timeout is benign (V9).
 */

/**
 * @param string|list<string> $script
 * @return array{Wire, ScriptedStream}
 */
$open = static function (string|array $script): array {
    $io = new ScriptedStream($script);
    return [new Wire($io, $io->clock(), null), $io];
};

test('assertQuiescent: nothing readable is quiet', function () use ($open): void {
    [$wire, $io] = $open('C: RSET');
    Assert::same(null, $wire->assertQuiescent());
    Assert::same([], $io->reads(), 'no read without a readable socket');
    $wire->writeLine('RSET', 30.0);
    $io->assertDone();
});

test('assertQuiescent: bytes left in the own buffer are a Protocol error (desync or wrong reply count)', function () use ($open): void {
    [$wire] = $open(['S| 250 ok\r\n250 extra\r\n']);
    $wire->readReply(Stage::Rset, 30.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::Protocol);
    Assert::contains('11 unexpected bytes', $e->getMessage());
    Assert::same(Stage::Idle, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same(Outcome::Transient, $e->outcome);
});

test('assertQuiescent: a probe Timeout is benign (a TLS 1.3 session ticket, V9)', function () use ($open): void {
    [$wire, $io] = $open(['!ticket-after-tls', 'C: MAIL FROM:<a@x>']);
    $before = $io->clock()->monotonic();
    Assert::same(null, $wire->assertQuiescent());
    Assert::same([[Wire::READ_CHUNK, Wire::PROBE]], $io->reads(), 'one probe of READ_CHUNK, not 64 bytes (V8)');
    Assert::true(\abs($io->clock()->monotonic() - $before - Wire::PROBE) < 1e-9, 'the probe waited PROBE seconds');
    $wire->writeLine('MAIL FROM:<a@x>', 30.0);
    $io->assertDone();
});

test('assertQuiescent: EOF while idle is ConnectionLost', function () use ($open): void {
    [$wire, $io] = $open(['!readable', '!eof']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::ConnectionLost);
    Assert::contains('idle', $e->getMessage());
    Assert::same(Stage::Idle, $e->stage);
    $io->assertDone();
});

test('assertQuiescent: a read error while idle is ConnectionLost with warnings', function () use ($open): void {
    [$wire] = $open(['!readable', '!read-error fread(): SSL: forcibly closed']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::ConnectionLost);
    Assert::same(['fread(): SSL: forcibly closed'], $e->details['phpWarnings']);
});

test('assertQuiescent: an unsolicited 421 is returned, to be handled as a 421 (Broken, Transient)', function () use ($open): void {
    [$wire, $io] = $open(['!readable', 'S: 421 4.4.2 mx.test closing: idle timeout']);
    $reply = $wire->assertQuiescent();
    Assert::instanceOf(Reply::class, $reply);
    Assert::same(421, $reply->code);
    Assert::same('4.4.2', $reply->enhanced);
    Assert::same(['S: 421 4.4.2 mx.test closing: idle timeout'], $wire->transcript());
    $io->assertDone();
});

test('assertQuiescent: a multi-line 421 arriving in pieces is read whole within PROBE', function () use ($open): void {
    [$wire, $io] = $open(['!readable', 'S| 421-4.7.0 too many', 'S| \r\n421 4.7.0 bye\r\n']);
    Assert::same(421, $wire->assertQuiescent()?->code);
    $io->assertDone();
});

test('assertQuiescent: any other unsolicited reply is a Protocol error with the reply attached', function () use ($open): void {
    [$wire] = $open(['!readable', 'S: 250 2.0.0 surprise']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::Protocol);
    Assert::same(250, $e->reply?->code);
    Assert::contains('unsolicited 250', $e->getMessage());
});

test('assertQuiescent: unsolicited garbage is a Protocol error', function () use ($open): void {
    [$wire] = $open(['!readable', 'S: HTTP/1.1 400 Bad Request']);
    Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::Protocol);
});

test('assertQuiescent: an incomplete unsolicited line is a Protocol error once PROBE has passed', function () use ($open): void {
    [$wire] = $open(['!readable', 'S| 421 4.4.2 bye without an end', '!timeout']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::Protocol);
    Assert::contains('incomplete', $e->getMessage());
});

test('assertQuiescent: an unsolicited line cut off by EOF is ConnectionLost', function () use ($open): void {
    [$wire] = $open(['!readable', 'S| 421 4.4.2 bye', '!eof']);
    Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::ConnectionLost);
});

test('assertQuiescent forgets replies still owed: a quiescence check means none are', function () use ($open): void {
    [$wire] = $open(['C: NOOP', '!readable', '!eof']);
    $wire->writeLine('NOOP', 30.0);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertQuiescent(), Reason::ConnectionLost);
    Assert::same(null, $e->command);
});

test('assertNothingBeforeTls: a clean stream passes without a read', function () use ($open): void {
    [$wire, $io] = $open(['C: STARTTLS', 'S: 220 2.0.0 go ahead', '!tls ok']);
    $wire->writeLine('STARTTLS', 30.0);
    Assert::same(220, $wire->readReply(Stage::StartTls, 30.0, true)->code);
    $wire->assertNothingBeforeTls();
    Assert::count(1, $io->reads(), 'only the reply was read');
    Assert::true($io->enableTls([], 0)['ok']);
    $io->assertDone();
});

test('assertNothingBeforeTls: bytes in the own buffer after the 220 are an Injection (Permanent)', function () use ($open): void {
    [$wire] = $open(['C: STARTTLS', 'S| 220 go ahead\r\nMAIL FROM:<evil@x>\r\n']);
    $wire->writeLine('STARTTLS', 30.0);
    $wire->readReply(Stage::StartTls, 30.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Injection);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::StartTls, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same('STARTTLS', $e->command);
    Assert::contains('20 bytes arrived', $e->getMessage());
    Assert::contains('no handshake', $e->getMessage());
});

test('assertNothingBeforeTls: bytes in PHP\'s stream buffer (unreadBytes) are an Injection', function () use ($open): void {
    [$wire] = $open(['C: STARTTLS', 'S: 220 go ahead', '!pending 14']);
    $wire->writeLine('STARTTLS', 30.0);
    $wire->readReply(Stage::StartTls, 30.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Injection);
    Assert::contains('14 bytes', $e->getMessage());
});

test('assertNothingBeforeTls: bytes that a probe finds are an Injection, and are shown sanitised', function () use ($open): void {
    [$wire, $io] = $open(['C: STARTTLS', 'S: 220 go ahead', '!readable', 'S| 250 injected\r\n']);
    $wire->writeLine('STARTTLS', 30.0);
    $wire->readReply(Stage::StartTls, 30.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Injection);
    Assert::same([Wire::READ_CHUNK, Wire::PROBE], $io->reads()[1]);
    Assert::same('S: 250 injected\x0D\x0A', $e->transcript[\count($e->transcript) - 1]);
    $io->assertDone();
});

test('assertNothingBeforeTls: a readable socket whose probe times out passes', function () use ($open): void {
    [$wire, $io] = $open(['C: STARTTLS', 'S: 220 go ahead', '!readable', '!timeout']);
    $wire->writeLine('STARTTLS', 30.0);
    $wire->readReply(Stage::StartTls, 30.0, true);
    $wire->assertNothingBeforeTls();
    $io->assertDone();
});

test('assertNothingBeforeTls: EOF is ConnectionLost, never benign', function () use ($open): void {
    [$wire] = $open(['C: STARTTLS', 'S: 220 go ahead', '!readable', '!eof']);
    $wire->writeLine('STARTTLS', 30.0);
    $wire->readReply(Stage::StartTls, 30.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::ConnectionLost);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same('STARTTLS', $e->command);
});

test('assertNothingBeforeTls: a stream that cannot report its buffer fails closed (Reason::Tls)', function (): void {
    $io = new class () extends NullStream {
        public function unreadBytes(): int
        {
            return -1;
        }
    };
    $wire = new Wire($io, new FixedClock(), null);
    $e = Assert::throws(SmtpException::class, fn () => $wire->assertNothingBeforeTls(), Reason::Tls);
    Assert::same(Outcome::Transient, $e->outcome);
});
