<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;

/*
 * The scripted fakes themselves (§9.3): every ScriptedStream directive, the write-boundary and
 * full-consumption checks, and ScriptedConnector. Protocol tests trust these, so each directive has
 * a case here. A script violation throws AssertionFailed (Assert::throws re-throws those), so the
 * violation cases catch it by hand.
 */

/** Runs $fn and returns the AssertionFailed it raised. */
$violation = static function (\Closure $fn): AssertionFailed {
    try {
        $fn();
    } catch (AssertionFailed $e) {
        return $e;
    }
    Assert::fail('expected a script violation');
};

test('S: is one server line with CRLF, delivered by one readSome()', function (): void {
    $io = new ScriptedStream("S: 220 mx.test ESMTP\nS: 250 ok");
    Assert::same("220 mx.test ESMTP\r\n", $io->readSome(32768, 1.0));
    Assert::same("250 ok\r\n", $io->readSome(32768, 1.0));
    $io->assertDone();
});

test('S| is raw chunks separated by "|", one readSome() each, with escapes', function (): void {
    $io = new ScriptedStream(['S| 250-A\r|\n250 B\r\n', 'S| a\|b\\\\c\t\x00\xFF|']);
    Assert::same("250-A\r", $io->readSome(32768, 1.0));
    Assert::same("\n250 B\r\n", $io->readSome(32768, 1.0));
    Assert::same("a|b\\c\t\x00\xFF", $io->readSome(32768, 1.0), 'an empty trailing chunk is dropped');
    $io->assertDone();
});

test('a chunk longer than $max is handed out in pieces', function (): void {
    $io = new ScriptedStream('S: 0123456789');
    Assert::same('0123', $io->readSome(4, 1.0));
    Assert::true($io->pollReadable(), 'the rest is readable');
    Assert::same("456789\r\n", $io->readSome(32768, 1.0));
    Assert::same([[4, 1.0], [32768, 1.0]], $io->reads());
    $io->assertDone();
});

test('the script is line-logical: any line ending, indentation, blank lines and comments', function (): void {
    $io = new ScriptedStream("  # a comment\r\n\r\n\tS: 220 a\rC: EHLO b\n");
    Assert::same("220 a\r\n", $io->readSome(100, 1.0));
    Assert::same(8, $io->writeSome("EHLO b\r\n", 1.0));
    $io->assertDone();
});

test('C: is this exact line as ONE write', function () use ($violation): void {
    $io = new ScriptedStream('C: EHLO client.test');
    Assert::same(18, $io->writeSome("EHLO client.test\r\n", 1.0));
    $io->assertDone();
    $io = new ScriptedStream('C: EHLO client.test');
    $e = $violation(static fn () => $io->writeSome('EHLO client.test', 1.0));
    Assert::contains('unexpected write "EHLO client.test"', $e->getMessage());
    $io = new ScriptedStream('C: EHLO client.test');
    $violation(static fn () => $io->writeSome("EHLO client.test\r\nQUIT\r\n", 1.0));
});

test('C* is ONE write holding a pipelined group', function (): void {
    $io = new ScriptedStream('C* MAIL FROM:<a@x> ⏎ RCPT TO:<b@y>');
    Assert::same(32, $io->writeSome("MAIL FROM:<a@x>\r\nRCPT TO:<b@y>\r\n", 1.0));
    $io->assertDone();
});

test('C~ is one line matching a regular expression', function () use ($violation): void {
    $io = new ScriptedStream("C~ ^AUTH PLAIN \\S+$\nC~ ^AUTH PLAIN \\S+$");
    $io->writeSome("AUTH PLAIN AGEAYg==\r\n", 1.0);
    $violation(static fn () => $io->writeSome("AUTH PLAIN\r\n", 1.0));
    Assert::throws(\LogicException::class, static fn () => new ScriptedStream('C~ ^(unclosed'), null, 'invalid pattern');
});

test('a write while a server line is due, or a read while a write is due, is a violation', function () use ($violation): void {
    $io = new ScriptedStream("S: 220 hi\nC: QUIT");
    $violation(static fn () => $io->writeSome("QUIT\r\n", 1.0));
    $io = new ScriptedStream("C: QUIT\nS: 221 bye");
    $e = $violation(static fn () => $io->readSome(100, 1.0));
    Assert::contains('while the script expects C: QUIT', $e->getMessage());
    $io = new ScriptedStream('');
    $violation(static fn () => $io->readSome(100, 1.0));
});

test('assertDone() reports unconsumed steps, unread bytes, and violations even when they were caught', function () use ($violation): void {
    $io = new ScriptedStream("S: 250 ok\nC: QUIT");
    $io->readSome(3, 1.0);
    Assert::same(['the rest of a server chunk: " ok\r\n"', 'C: QUIT'], $io->remaining());
    $e = $violation(static fn () => $io->assertDone());
    Assert::contains('not fully consumed', $e->getMessage());
    $io = new ScriptedStream('C: QUIT');
    try {
        $io->writeSome("NOOP\r\n", 1.0);
    } catch (AssertionFailed) {
        // swallowed, as code under test might do
    }
    $e = $violation(static fn () => $io->assertDone());
    Assert::contains('violated', $e->getMessage());
});

test('!pending N: unreadBytes() reports N until the next readSome()', function (): void {
    $io = new ScriptedStream("S: 220 go\n!pending 14\nS: 250 x");
    Assert::same(0, $io->unreadBytes());
    $io->readSome(100, 1.0);
    Assert::same(14, $io->unreadBytes());
    Assert::same(14, $io->unreadBytes());
    $io->readSome(100, 1.0);
    Assert::same(0, $io->unreadBytes());
    $io->assertDone();
});

test('!readable: pollReadable() is true and the next readSome() gets the next line; otherwise it is false', function (): void {
    $io = new ScriptedStream("S: 250 not yet arrived\n!readable\nS: 421 bye");
    Assert::false($io->pollReadable(), 'a server line alone is not readable yet');
    $io->readSome(100, 1.0);
    Assert::true($io->pollReadable());
    Assert::same("421 bye\r\n", $io->readSome(100, 1.0));
    Assert::false($io->pollReadable());
    $io->assertDone();
});

test('!readable without a poll is simply skipped by the next read', function (): void {
    $io = new ScriptedStream("!readable\nS: 250 x");
    Assert::same("250 x\r\n", $io->readSome(100, 1.0));
    $io->assertDone();
});

test('!tls ok | fail:<warning> | timeout sets the result of the next enableTls()', function () use ($violation): void {
    $io = new ScriptedStream("!tls ok\n!tls fail:certificate verify failed\n!tls timeout");
    $ok = $io->enableTls(['peer_name' => 'mx.test'], 97);
    Assert::same(['ok' => true, 'timedOut' => false, 'info' => ScriptedStream::TLS_INFO, 'peer' => null, 'chain' => []], $ok);
    $failed = $io->enableTls([], 97);
    Assert::false($failed['ok']);
    Assert::false($failed['timedOut']);
    Assert::same(['certificate verify failed'], $io->lastWarnings());
    $timedOut = $io->enableTls([], 97);
    Assert::true($timedOut['timedOut']);
    Assert::contains('Handshake timed out', $io->lastWarnings()[0]);
    Assert::same([[['peer_name' => 'mx.test'], 97], [[], 97], [[], 97]], $io->tlsCalls());
    $io->assertDone();
    $violation(static fn () => (new ScriptedStream('S: 220 x'))->enableTls([], 97));
    Assert::throws(\LogicException::class, static fn () => new ScriptedStream('!tls maybe'));
});

test('!tls ok reports the certificates given to setPeer()', function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $cnf = Runner::tempDir('scripted-peer') . '/openssl.cnf';
    try {
        \file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n");
        $options = ['config' => $cnf, 'private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1', 'private_key_bits' => 2048,
            'digest_alg' => 'sha256'];
        $key = \openssl_pkey_new($options);
        $certificate = \openssl_csr_sign(\openssl_csr_new(['commonName' => 'mx.test'], $key, $options), null, $key, 1, $options);
        while (\openssl_error_string() !== false) {
            // stale config-lookup entries (G27)
        }
        $io = new ScriptedStream('!tls ok');
        $io->setPeer($certificate, [$certificate]);
        $result = $io->enableTls([], 97);
        Assert::same($certificate, $result['peer']);
        Assert::same([$certificate], $result['chain']);
    } finally {
        Runner::removeTree(\dirname($cnf));
    }
});

test('!timeout: readSome() waits its whole timeout (the clock moves) and returns Timeout', function (): void {
    $io = new ScriptedStream('!timeout');
    $start = $io->clock()->monotonic();
    Assert::same(IoEvent::Timeout, $io->readSome(100, 7.5));
    Assert::same(7.5, $io->clock()->monotonic() - $start);
    $io->assertDone();
});

test('!eof: readSome() returns Eof, and so does every later read; the stream is readable', function (): void {
    $io = new ScriptedStream("S: 221 bye\n!eof");
    $io->readSome(100, 1.0);
    Assert::same(IoEvent::Eof, $io->readSome(100, 1.0));
    Assert::same(IoEvent::Eof, $io->readSome(100, 1.0));
    Assert::true($io->pollReadable());
    $io->assertDone();
});

test('!advance N moves the clock as soon as any call reaches it', function (): void {
    $clock = new FixedClock();
    $io = new ScriptedStream("S: 250 a\n!advance 301\nC: RSET", $clock);
    Assert::same($clock, $io->clock());
    $start = $clock->monotonic();
    $io->readSome(100, 1.0);
    Assert::same(0.0, $clock->monotonic() - $start);
    $io->pollReadable();
    Assert::same(301.0, $clock->monotonic() - $start);
    $io->writeSome("RSET\r\n", 1.0);
    $io->assertDone();
});

test('!write-fail after=N: N bytes follow the script, the write past N is partial, then Error', function (): void {
    $io = new ScriptedStream("!write-fail after=10\nC: RSET\nC: QUIT");
    Assert::same(6, $io->writeSome("RSET\r\n", 1.0), 'within the budget: checked against C: RSET');
    Assert::same(4, $io->writeSome("QUIT\r\n", 1.0), 'crosses the budget: accepted up to it');
    Assert::same(IoEvent::Error, $io->writeSome("\r\n", 1.0));
    Assert::contains('errno=10053', $io->lastWarnings()[0]);
    Assert::same(IoEvent::Error, $io->writeSome("NOOP\r\n", 1.0), 'and every later write');
    Assert::same(["RSET\r\n", "QUIT\r\n", "\r\n", "NOOP\r\n"], $io->writes());
    Assert::same(['C: QUIT'], $io->remaining(), 'the cut write matched nothing');
});

test('!write-fail after=0 fails the next write; reads go on', function (): void {
    $io = new ScriptedStream("C: DATA\n!write-fail after=0\nS: 451 4.3.0 sorry");
    $io->writeSome("DATA\r\n", 1.0);
    Assert::same("451 4.3.0 sorry\r\n", $io->readSome(100, 1.0));
    Assert::same(IoEvent::Error, $io->writeSome("QUIT\r\n", 1.0));
    $io->assertDone();
});

test('!write-fail inside !body ends the body at the failure; bodies() holds what was accepted', function (): void {
    $io = new ScriptedStream("!body\n!write-fail after=5\nS: 552 5.3.4 too big");
    Assert::same(3, $io->writeSome('abc', 1.0));
    Assert::same(2, $io->writeSome('defg', 1.0));
    Assert::same(IoEvent::Error, $io->writeSome('fg', 1.0));
    Assert::same(['abcde'], $io->bodies());
    Assert::same("552 5.3.4 too big\r\n", $io->readSome(100, 1.0), 'the server explains (§3.9)');
    $io->assertDone();
});

test('!write-timeout: the next writeSome() waits its timeout and returns Timeout', function (): void {
    $io = new ScriptedStream("!write-timeout\nC: QUIT");
    $start = $io->clock()->monotonic();
    Assert::same(IoEvent::Timeout, $io->writeSome("NOOP\r\n", 30.0));
    Assert::same(30.0, $io->clock()->monotonic() - $start);
    $io->writeSome("QUIT\r\n", 1.0);
    $io->assertDone();
});

test('!ticket-after-tls: readable, then the probe waits and returns Timeout (V9)', function (): void {
    $io = new ScriptedStream("!ticket-after-tls\nS: 250 later");
    Assert::true($io->pollReadable());
    $start = $io->clock()->monotonic();
    Assert::same(IoEvent::Timeout, $io->readSome(32768, 0.2));
    Assert::true(\abs($io->clock()->monotonic() - $start - 0.2) < 1e-9, 'the probe waited its timeout');
    Assert::false($io->pollReadable(), 'absorbed');
    Assert::same("250 later\r\n", $io->readSome(100, 1.0));
    $io->assertDone();
});

test('!ticket-after-tls without a poll is absorbed silently by the next read', function (): void {
    $io = new ScriptedStream("!ticket-after-tls\nS: 250 ok");
    Assert::same("250 ok\r\n", $io->readSome(100, 1.0));
    $io->assertDone();
});

test('!deprecation: the next call raises it inside Guard, so the sink and lastDeprecations() see it', function (): void {
    $io = new ScriptedStream("!deprecation fread(): something is deprecated\nS: 250 ok");
    Assert::same("250 ok\r\n", $io->readSome(100, 1.0));
    $taken = Runner::takeDeprecations();
    Assert::count(1, $taken);
    Assert::matches('/\Afread\(\): something is deprecated \(.+ScriptedStream\.php:\d+\)\z/', $taken[0]);
    Assert::same($taken, $io->lastDeprecations());
    $io->assertDone();
});

test('!body: the writes up to the terminator are message data, in any split', function (): void {
    $io = new ScriptedStream("S: 354 go\n!body\nC: .\nS: 250 queued");
    $io->readSome(100, 1.0);
    $io->writeSome("Subject: x\r\n", 1.0);
    $io->writeSome("\r\n.", 1.0);
    $io->writeSome(".\r\n", 1.0);
    $io->writeSome(".\r\n", 1.0);
    Assert::same(["Subject: x\r\n\r\n..\r\n"], $io->bodies(), 'a "." write that does not follow CRLF is data');
    Assert::same("250 queued\r\n", $io->readSome(100, 1.0));
    $io->assertDone();
});

test('!body with an empty body: the terminator ends it at once', function (): void {
    $io = new ScriptedStream("!body\nC: .");
    $io->writeSome(".\r\n", 1.0);
    Assert::same([''], $io->bodies());
    $io->assertDone();
});

test('!read-error: readSome() returns Error with this warning', function (): void {
    $io = new ScriptedStream('!read-error fread(): SSL: An existing connection was forcibly closed by the remote host');
    Assert::same(IoEvent::Error, $io->readSome(100, 1.0));
    Assert::same(['fread(): SSL: An existing connection was forcibly closed by the remote host'], $io->lastWarnings());
    $io->assertDone();
});

test('names: localName() and peerName() return what the constructor was given', function (): void {
    $io = new ScriptedStream('');
    Assert::same('192.0.2.1:50123', $io->localName());
    Assert::same('192.0.2.25:25', $io->peerName(), 'not loopback by default (§5.1)');
    $io = new ScriptedStream('', null, '[::1]:50000', '127.0.0.1:1025');
    Assert::same('[::1]:50000', $io->localName());
    Assert::same('127.0.0.1:1025', $io->peerName());
});

test('close() is idempotent and any later call is a violation', function () use ($violation): void {
    $io = new ScriptedStream('');
    Assert::false($io->closed());
    $io->close();
    $io->close();
    Assert::true($io->closed());
    $violation(static fn () => $io->pollReadable());
});

dataset('malformed scripts are refused when built', [
    'unknown directive' => '!frobnicate',
    'unknown prefix' => 'X: 250 ok',
    '!pending without a number' => '!pending lots',
    '!advance without a number' => '!advance',
    '!write-fail without a number' => '!write-fail after=x',
    'unknown S| escape' => 'S| a\qb',
], function (string $line): void {
    Assert::throws(\LogicException::class, static fn () => new ScriptedStream($line), null, 'ScriptedStream');
});

test('ScriptedConnector hands out one script per connect(), on a shared clock, and records the calls', function () use ($violation): void {
    $clock = new FixedClock();
    $refused = new SmtpException('refused', Reason::Connect, \Tehsmtp\Outcome::Transient, \Tehsmtp\Stage::Connect, \Tehsmtp\Scope::Session);
    $ready = new ScriptedStream('S: 220 third', $clock);
    $connector = new ScriptedConnector(['S: 220 first', $refused, $ready, ['S: 220 fourth']], $clock);
    $first = $connector->connect('mx.test', 25, 30.0, null);
    Assert::same("220 first\r\n", $first->readSome(100, 1.0));
    Assert::same($refused, Assert::throws(SmtpException::class, static fn () => $connector->connect('mx.test', 25, 30.0, '192.0.2.9:0'),
        Reason::Connect));
    Assert::same($ready, $connector->connect('mx.test', 587, 10.0, null));
    $fourth = $connector->connect('mx.test', 25, 30.0, null);
    Assert::same($clock, $fourth->clock());
    Assert::same([
        ['address' => 'mx.test', 'port' => 25, 'timeout' => 30.0, 'bindTo' => null],
        ['address' => 'mx.test', 'port' => 25, 'timeout' => 30.0, 'bindTo' => '192.0.2.9:0'],
        ['address' => 'mx.test', 'port' => 587, 'timeout' => 10.0, 'bindTo' => null],
        ['address' => 'mx.test', 'port' => 25, 'timeout' => 30.0, 'bindTo' => null],
    ], $connector->calls());
    Assert::count(3, $connector->streams());
    $e = $violation(static fn () => $connector->assertDone());
    Assert::contains('connection #1', $e->getMessage(), 'the third script was never read');
    $ready->readSome(100, 1.0);
    $fourth->readSome(100, 1.0);
    $connector->assertDone();
    $violation(static fn () => $connector->connect('mx.test', 25, 30.0, null));
});

test('ScriptedConnector::assertDone() reports connections never opened', function () use ($violation): void {
    $connector = new ScriptedConnector(['S: 220 a', 'S: 220 b']);
    $connector->connect('mx.test', 25, 30.0, null)->readSome(100, 1.0);
    Assert::contains('1 connection(s) were never opened', $violation(static fn () => $connector->assertDone())->getMessage());
});

test('!tls ok reports the crypto metadata given to setTlsInfo() (default TLS_INFO)', function (): void {
    $io = new ScriptedStream("!tls ok\n!tls ok");
    Assert::same(ScriptedStream::TLS_INFO, $io->enableTls([], 97)['info']);
    $legacy = ['protocol' => 'TLSv1.1', 'cipher_name' => 'ECDHE-RSA-AES128-SHA', 'cipher_bits' => 128, 'cipher_version' => 'TLSv1.0'];
    $io->setTlsInfo($legacy);
    Assert::same($legacy, $io->enableTls([], 97)['info']);
    $io->assertDone();
});
