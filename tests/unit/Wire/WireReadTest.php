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
 * Wire::readReply (§3.6): buffering, grammar, caps, absolute deadlines, failures. The RFC 5321
 * reply vectors are in tests/vectors/Rfc5321Test.php, the line splitter's chunk invariance in
 * LineSplitTest.php.
 */

/**
 * A Wire on a ScriptedStream. Scripts with S| escapes are single-quoted strings or lists of lines:
 * in a double-quoted PHP string, a CR or LF escape would be a real line break of the script.
 *
 * @param string|list<string> $script
 * @return array{Wire, ScriptedStream}
 */
$open = static function (string|array $script, ?\Closure $logger = null): array {
    $io = new ScriptedStream($script);
    return [new Wire($io, $io->clock(), $logger), $io];
};

test('readReply returns a single-line reply and the raw texts', function () use ($open): void {
    [$wire, $io] = $open('S: 250 2.1.0 Sender <a@x> ok');
    $reply = $wire->readReply(Stage::Mail, 300.0, true, [], $raw);
    Assert::instanceOf(Reply::class, $reply);
    Assert::same(250, $reply->code);
    Assert::same('2.1.0', $reply->enhanced);
    Assert::same(['2.1.0 Sender <a@x> ok'], $reply->lines);
    Assert::same(['2.1.0 Sender <a@x> ok'], $raw);
    Assert::same(0, $wire->bufferedBytes());
    $io->assertDone();
});

test('a multi-line reply split across many reads is reassembled (research item 38)', function () use ($open): void {
    [$wire, $io] = $open('S| 25|0-mx.test Hello\r|\n250-PIPE|LINING\r\n2|50 SIZE 1000|\r|\n');
    $reply = $wire->readReply(Stage::Ehlo, 300.0, false, [], $raw);
    Assert::same(['mx.test Hello', 'PIPELINING', 'SIZE 1000'], $raw);
    Assert::same(['mx.test Hello', 'PIPELINING', 'SIZE 1000'], $reply->lines);
    Assert::count(7, $io->reads());
    $io->assertDone();
});

test('several replies in one read are split by order; the rest stays buffered', function () use ($open): void {
    [$wire, $io] = $open('S| 250 2.1.0 ok\r\n250 2.1.5 one\r\n550 5.1.1 two\r\n250 2.1');
    Assert::same(250, $wire->readReply(Stage::Mail, 300.0, true)->code);
    Assert::same('2.1.5', $wire->readReply(Stage::Rcpt, 300.0, true)->enhanced);
    Assert::same(15 + 7, $wire->bufferedBytes(), 'the third reply and the start of a fourth');
    $third = $wire->readReply(Stage::Rcpt, 300.0, true);
    Assert::same(550, $third->code);
    Assert::same(7, $wire->bufferedBytes(), 'the start of a fourth reply stays in the own buffer');
    Assert::count(1, $io->reads(), 'one read served three replies');
    $io->assertDone();
});

test('every read asks for READ_CHUNK with the time left before the ABSOLUTE deadline (V8, I6)', function () use ($open): void {
    // "!advance" moves the clock inside the call that reaches it, as if that read had waited.
    [$wire, $io] = $open(['S| 250-a\r\n', '!advance 100', 'S| 250-b\r\n', '!advance 50', 'S: 250 c']);
    $wire->readReply(Stage::Rset, 300.0, true);
    Assert::same([[Wire::READ_CHUNK, 300.0], [Wire::READ_CHUNK, 300.0], [Wire::READ_CHUNK, 200.0]], $io->reads());
    $io->assertDone();
});

test('each reply gets its own deadline', function () use ($open): void {
    [$wire, $io] = $open("!advance 250\nS: 250 first\n!advance 250\nS: 250 second");
    Assert::same(250, $wire->readReply(Stage::Mail, 300.0, true)->code);
    Assert::same(250, $wire->readReply(Stage::Rcpt, 300.0, true)->code);
    $io->assertDone();
});

test('a trickling server cannot stretch the deadline (§3.6: fgets would re-arm per read)', function () use ($open): void {
    $script = [];
    foreach (\str_split('250 slowly but surely') as $byte) {
        $script[] = 'S| ' . $byte;
        $script[] = '!advance 10';
    }
    [$wire, $io] = $open($script);
    $start = $io->clock()->monotonic();
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Data, 120.0, true), Reason::Timeout);
    Assert::same(120.0, $io->clock()->monotonic() - $start, 'it stopped at the deadline, bytes still arriving');
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Data, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::contains('timed out after 120 s', $e->getMessage());
    Assert::notSame([], $io->remaining(), 'the rest of the trickle was never read');
});

test('a Timeout from the stream loops until the deadline, then fails with Reason::Timeout', function () use ($open): void {
    [$wire, $io] = $open("C: DATA\n!timeout");
    $wire->writeLine('DATA', 10.0);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Data, 120.0, true), Reason::Timeout);
    Assert::same('DATA', $e->command, 'the command whose reply was awaited');
    Assert::same('timed out after 120 s waiting for the reply to DATA', $e->getMessage());
    Assert::same(['C: DATA'], $e->transcript);
    Assert::same(false, $e->retrySafe);
    $io->assertDone();
});

test('a greeting timeout names the greeting and has no command', function () use ($open): void {
    [$wire] = $open('!timeout');
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Greeting, 300.0, false), Reason::Timeout);
    Assert::same(null, $e->command);
    Assert::same(Scope::Session, $e->scope);
    Assert::contains('the server greeting', $e->getMessage());
});

test('no time at all: the buffer is still served, but nothing is read', function () use ($open): void {
    [$wire, $io] = $open('S| 250 a\r\n250 b\r\n');
    $wire->readReply(Stage::Rcpt, 300.0, true);
    Assert::same(250, $wire->readReply(Stage::Rcpt, 0.0, true)->code, 'a buffered reply needs no time');
    Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 0.0, true), Reason::Timeout);
    Assert::count(1, $io->reads(), 'no read without time left');
});

dataset('a negative or NAN timeout never becomes a read (I6)', ['negative' => -1.0, 'NAN' => \NAN], function (float $timeout) use ($open): void {
    [$wire, $io] = $open('S: 250 never read');
    Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, $timeout, true), Reason::Timeout);
    Assert::same([], $io->reads());
});

test('EOF before or during a reply is ConnectionLost (research item 40)', function () use ($open): void {
    [$wire, $io] = $open(['S| 250-first line\r\n250-sec', '!eof']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 300.0, true), Reason::ConnectionLost);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::contains('the server closed the connection', $e->getMessage());
    Assert::same(['S: 250-first line'], $e->transcript, 'complete lines are in the transcript');
    $io->assertDone();
});

test('a read error is ConnectionLost with the stream\'s warnings in details', function () use ($open): void {
    [$wire] = $open("!read-error fread(): SSL: An existing connection was forcibly closed by the remote host\x1B");
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Final, 600.0, true), Reason::ConnectionLost);
    Assert::same(['fread(): SSL: An existing connection was forcibly closed by the remote host\x1B'], $e->details['phpWarnings']);
    Assert::contains('forcibly closed', $e->getMessage());
    Assert::same(Stage::Final, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
});

test('a bare LF ends a line, with the warning bare-lf-from-server once (research item 37)', function () use ($open): void {
    [$wire] = $open('S| 250-a\n250-b\r\n250 c\n');
    Assert::same(['a', 'b', 'c'], $wire->readReply(Stage::Rcpt, 300.0, true)->lines);
    Assert::same(['bare-lf-from-server: the server ended a reply line with LF instead of CRLF'], $wire->takeWarnings());
    Assert::same([], $wire->takeWarnings(), 'taken');
});

test('a bare CR is never a line end', function () use ($open): void {
    [$wire] = $open('S| 250-a\r250 b\r\n250 c\r\n');
    $reply = $wire->readReply(Stage::Rcpt, 300.0, true, [], $raw);
    Assert::same(["a\r250 b", 'c'], $raw);
    Assert::same(['a\x0D250 b', 'c'], $reply->lines);
});

test('only one trailing CR is stripped', function () use ($open): void {
    [$wire] = $open('S| 250 x\r\r\n');
    $wire->readReply(Stage::Rcpt, 300.0, true, [], $raw);
    Assert::same(["x\r"], $raw);
});

test('a line of exactly MAX_LINE bytes is accepted; one byte more is a Protocol error', function () use ($open): void {
    $text = \str_repeat('x', Wire::MAX_LINE - 4);
    [$wire] = $open('S| 250 ' . $text . '\r\n');
    $wire->readReply(Stage::Rcpt, 300.0, true, [], $raw);
    Assert::same([$text], $raw);
    [$wire] = $open('S| 250 ' . $text . 'y\r\n');
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 300.0, true), Reason::Protocol);
    Assert::contains('longer than 16384', $e->getMessage());
});

test('an over-long line fails as soon as the buffer proves it, without waiting for the LF (I6)', function () use ($open): void {
    [$wire, $io] = $open('S| 250 ' . \str_repeat('z', Wire::MAX_LINE) . "\n!timeout");
    Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 300.0, true), Reason::Protocol);
    Assert::count(1, $io->reads(), 'no second read');
});

test('MAX_LINES lines are accepted; one more is a Protocol error', function () use ($open): void {
    $reply = static fn (int $n): string => 'S| ' . \str_repeat('250-x\r\n', $n - 1) . '250 end\r\n';
    [$wire] = $open($reply(Wire::MAX_LINES));
    Assert::count(Wire::MAX_LINES, $wire->readReply(Stage::Ehlo, 300.0, false)->lines);
    [$wire] = $open($reply(Wire::MAX_LINES + 1));
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Ehlo, 300.0, false), Reason::Protocol);
    Assert::contains('more than 256 lines', $e->getMessage());
});

test('a reply over MAX_REPLY bytes is a Protocol error', function () use ($open): void {
    $line = '250-' . \str_repeat('p', 300) . '\r\n';   // 306 bytes per line
    [$wire] = $open('S| ' . \str_repeat($line, 214) . '250 end\r\n');   // 65,493 bytes
    Assert::same(250, $wire->readReply(Stage::Ehlo, 300.0, false)->code);
    [$wire] = $open('S| ' . \str_repeat($line, 215) . '250 end\r\n');   // 65,799 bytes
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Ehlo, 300.0, false), Reason::Protocol);
    Assert::contains('longer than 65536 bytes', $e->getMessage());
});

test('a code change within one reply is a Protocol error (desync or injection, research item 36)', function () use ($open): void {
    [$wire] = $open("S: 250-mx.test\nS: 550 no");
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Ehlo, 300.0, false), Reason::Protocol);
    Assert::contains('from 250 to 550', $e->getMessage());
    Assert::same(['S: 250-mx.test', 'S: 550 no'], $e->transcript);
});

test('a stray 3yz is a Protocol error with the reply attached; an allowed one is returned', function () use ($open): void {
    [$wire] = $open('S: 354 go ahead');
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Mail, 300.0, true), Reason::Protocol);
    Assert::same(354, $e->reply?->code);
    Assert::contains('unexpected intermediate reply 354', $e->getMessage());
    [$wire] = $open('S: 354 go ahead');
    Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Data, 300.0, true, [334]), Reason::Protocol);
    [$wire] = $open('S: 354 go ahead');
    Assert::same(354, $wire->readReply(Stage::Data, 120.0, true, [354])->code);
});

test('enhanced codes are parsed except in 3yz replies and the greeting, EHLO and HELO replies (RFC 2034)', function () use ($open): void {
    foreach ([Stage::Greeting, Stage::Ehlo, Stage::Helo] as $stage) {
        [$wire] = $open('S: 250 2.0.0 hello');
        Assert::same(null, $wire->readReply($stage, 300.0, true)->enhanced, $stage->name);
    }
    [$wire] = $open('S: 334 2.0.0');
    Assert::same(null, $wire->readReply(Stage::Auth, 300.0, true, [334])->enhanced);
    foreach ([Stage::StartTls, Stage::Auth, Stage::Mail, Stage::Rcpt, Stage::Data, Stage::Final, Stage::Rset, Stage::Quit, Stage::Idle] as $stage) {
        [$wire] = $open('S: 250 2.0.0 ok');
        Assert::same('2.0.0', $wire->readReply($stage, 300.0, true)->enhanced, $stage->name);
    }
});

test('the enhancedAdvertised flag is passed to the Reply', function () use ($open): void {
    [$wire] = $open("S: 250 2.1.0 ok\nS: 250 2.1.5 ok");
    Assert::false($wire->readReply(Stage::Mail, 300.0, false)->enhancedAdvertised);
    Assert::true($wire->readReply(Stage::Rcpt, 300.0, true)->enhancedAdvertised);
});

test('enhanced-code warnings go to takeWarnings()', function () use ($open): void {
    [$wire] = $open(['S: 550 4.1.1 wrong class', 'S| 550-5.1.1 a\r\n550 5.7.1 b\r\n']);
    $wire->readReply(Stage::Rcpt, 300.0, true);
    $reply = $wire->readReply(Stage::Rcpt, 300.0, true);
    Assert::same('5.1.1', $reply->enhanced);
    $warnings = $wire->takeWarnings();
    Assert::count(2, $warnings);
    Assert::matches('/\Aenhanced-code-mismatch: /', $warnings[0]);
    Assert::matches('/\Aenhanced-code-inconsistent: /', $warnings[1]);
});

test('an empty string from readSome() is a ByteStream contract violation (LogicException)', function (): void {
    $io = new class () extends NullStream {
        public function readSome(int $max, float $timeout): string|\Tehsmtp\IoEvent
        {
            return '';
        }
    };
    $wire = new Wire($io, new FixedClock(), null);
    Assert::throws(\LogicException::class, fn () => $wire->readReply(Stage::Rcpt, 300.0, true), null, 'empty string');
});

test('Wire exceptions survive serialize() (§8.4)', function () use ($open): void {
    [$wire] = $open("C: RSET\n!read-error boom\n");
    $wire->writeLine('RSET', 10.0);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rset, 300.0, true), Reason::ConnectionLost);
    $copy = \unserialize(\serialize($e));
    Assert::same($e->getMessage(), $copy->getMessage());
    Assert::same($e->transcript, $copy->transcript);
    Assert::same('RSET', $copy->command);
});
