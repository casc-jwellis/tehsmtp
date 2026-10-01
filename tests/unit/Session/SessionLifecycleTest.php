<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Reason;
use Tehsmtp\Session;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Timeouts;
use Tehsmtp\UsageException;

/*
 * RSET, NOOP, the reuse probe (§3.8 steps 5-6), QUIT and abort (§3.11), idle time, the fork
 * guard, placeholder serialisation (§8.4), warnings and the transcript.
 */

test('reset: 250 leaves the session Ready', function (): void {
    [$s, $io, $log] = SessionHarness::ready(['C: RSET', 'S: 250 2.0.0 ok']);
    $s->reset();
    Assert::same(State::Ready, $s->state());
    Assert::same(['C: RSET', 'S: 250 2.0.0 ok'], \array_slice($log->getArrayCopy(), -2));
    $io->assertDone();
});

dataset('reset: anything but 250 breaks the session (§3.1)', [
    '421' => ['S: 421 4.3.2 bye', Reason::Rejected], '500' => ['S: 500 what?', Reason::Protocol],
    '251' => ['S: 251 odd', Reason::Protocol], 'EOF' => ['!eof', Reason::ConnectionLost], 'timeout' => ['!timeout', Reason::Timeout],
], function (string $step, Reason $reason): void {
    [$s, $io] = SessionHarness::ready(['C: RSET', $step]);
    $e = Assert::throws(SmtpException::class, fn () => $s->reset(), $reason);
    Assert::same(Stage::Rset, $e->stage);
    Assert::same('RSET', $e->command);
    Assert::true($e->retrySafe);
    Assert::false($e->connectionUsable);
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('reset: the quiescence check runs first; an unsolicited 421 closes before RSET is written', function (): void {
    [$s, $io] = SessionHarness::ready(['!readable', 'S: 421 4.4.2 idle too long']);
    $e = Assert::throws(SmtpException::class, fn () => $s->reset(), Reason::ConnectionLost);
    Assert::same(421, $e->reply?->code);
    Assert::count(1, $io->writes(), 'only the EHLO');
    Assert::same(State::Broken, $s->state());
});

test('noop: 250 is true; the session stays Ready', function (): void {
    [$s, $io] = SessionHarness::ready(['C: NOOP', 'S: 250 2.0.0 ok']);
    Assert::true($s->noop());
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

dataset('noop: any other result is false and discards the session', [
    '421' => [['C: NOOP', 'S: 421 bye']], '502' => [['C: NOOP', 'S: 502 not implemented']], 'EOF' => [['C: NOOP', '!eof']],
    'idle EOF' => [['!readable', '!eof']], 'unsolicited 421' => [['!readable', 'S: 421 idle']],
], function (array $script): void {
    [$s, $io] = SessionHarness::ready($script);
    Assert::false($s->noop());
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('probe: within idleProbe only the quiescence check runs; nothing is written', function (): void {
    [$s, $io] = SessionHarness::ready(['!advance 10'], ['PIPELINING'], ['timeouts' => new Timeouts(idleProbe: 30.0)]);
    Assert::true($s->probe());
    Assert::count(1, $io->writes());
    $io->assertDone();
});

test('probe: after more than idleProbe seconds RSET must return 250 (§3.8 step 6)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: RSET', 'S: 250 ok'], ['PIPELINING'], ['timeouts' => new Timeouts(idleProbe: 30.0)]);
    $io->clock()->advance(31.0);
    Assert::true($s->idleSeconds() > 30.0);
    Assert::true($s->probe());
    Assert::true($s->idleSeconds() < 1.0, 'the RSET exchange counts as activity');
    $io->assertDone();
});

dataset('probe: EOF, a reset or a 421 means the server closed the session: false, for the one reconnect', [
    'idle EOF' => [['!readable', '!eof'], 0.0], 'idle 421' => [['!readable', 'S: 421 4.4.2 timeout'], 0.0],
    'idle reset' => [['!readable', '!read-error fread(): An existing connection was forcibly closed'], 0.0],
    'RSET 421' => [['C: RSET', 'S: 421 bye'], 60.0], 'RSET EOF' => [['C: RSET', '!eof'], 60.0],
], function (array $script, float $idle): void {
    [$s, $io] = SessionHarness::ready($script);
    $io->clock()->advance($idle);
    Assert::false($s->probe());
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

dataset('probe: any other failure is thrown: it is not the stale-session case', [
    'unsolicited garbage' => [['!readable', 'S: 250 surprise'], 0.0, Reason::Protocol],
    'RSET 500' => [['C: RSET', 'S: 500 what'], 60.0, Reason::Protocol],
    'RSET timeout' => [['C: RSET', '!timeout'], 60.0, Reason::Timeout],
], function (array $script, float $idle, Reason $reason): void {
    [$s, $io] = SessionHarness::ready($script);
    $io->clock()->advance($idle);
    Assert::throws(SmtpException::class, fn () => $s->probe(), $reason);
    Assert::same(State::Broken, $s->state());
});

test('quit: QUIT and 221 within Timeouts->quit, then Closed; idempotent', function (): void {
    [$s, $io, $log] = SessionHarness::ready(['C: QUIT', 'S: 221 2.0.0 bye'], ['PIPELINING'], ['timeouts' => new Timeouts(quit: 2.5)]);
    $s->quit();
    Assert::same(State::Closed, $s->state());
    Assert::true($io->closed());
    $reads = $io->reads();
    Assert::true(\abs($reads[\count($reads) - 1][1] - 2.5) < 0.01);
    Assert::same(['C: QUIT', 'S: 221 2.0.0 bye'], \array_slice($log->getArrayCopy(), -2));
    $s->quit();
    $s->abort();
    Assert::same(State::Closed, $s->state());
    $io->assertDone();
});

dataset('quit: errors are ignored (§3.11)', [
    'EOF' => [['C: QUIT', '!eof']], 'a 500' => [['C: QUIT', 'S: 500 no']], 'a timeout' => [['C: QUIT', '!timeout']],
    'the write fails' => [['!write-fail after=0']],
], function (array $script): void {
    [$s, $io] = SessionHarness::ready($script);
    $s->quit();
    Assert::same(State::Closed, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('quit: from Greeted it sends QUIT; from Disconnected it closes nothing and does no I/O', function (): void {
    [$s, $io] = SessionHarness::session(['S: 220 mx.test', 'C: QUIT', 'S: 221 bye']);
    SessionHarness::open($s);
    $s->quit();
    Assert::same(State::Closed, $s->state());
    $io->assertDone();

    [$s, $io] = SessionHarness::session([]);
    $s->quit();
    Assert::same(State::Closed, $s->state());
    Assert::same([], $io->writes());
});

test('quit: a Broken session is only closed, never sent QUIT; it stays Broken', function (): void {
    [$s, $io] = SessionHarness::ready(['C: NOOP', 'S: 421 bye']);
    Assert::false($s->noop());
    $s->quit();
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('abort: closes at once without QUIT; Broken; idempotent', function (): void {
    [$s, $io] = SessionHarness::ready([]);
    $s->abort();
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    Assert::count(1, $io->writes(), 'no QUIT');
    $s->abort();
    Assert::same(State::Broken, $s->state());
    Assert::throws(\LogicException::class, fn () => $s->reset(), null, 'Broken');
});

test('idleSeconds and transactions: activity is the last completed exchange', function (): void {
    [$s, $io] = SessionHarness::ready(['C: NOOP', 'S: 250 ok']);
    $io->clock()->advance(5.0);
    Assert::true(\abs($s->idleSeconds() - 5.0) < 0.1);
    Assert::true($s->noop());
    $io->clock()->advance(7.0);
    Assert::true(\abs($s->idleSeconds() - 7.0) < 0.1);
    Assert::same(0, $s->transactions());
    $io->assertDone();
});

test('pid: the process that opened the connection; after a fork every call touching the socket is refused', function (): void {
    [$s, $io] = SessionHarness::ready([]);
    Assert::same(\getmypid(), $s->pid());
    $s->forgePid(\getmypid() + 1);
    foreach ([fn () => $s->reset(), fn () => $s->noop(), fn () => $s->probe(), fn () => $s->quit(), fn () => $s->abort(),
        fn () => $s->startTls(false)] as $call) {
        $e = Assert::throws(UsageException::class, $call);
        Assert::contains('fork', $e->getMessage());
    }
    Assert::false($io->closed(), 'the socket is not touched in a forked child');
    Assert::count(1, $io->writes());
    Assert::same(State::Ready, $s->state(), 'the getters still answer');
});

test('serialisation: a placeholder; an unserialized Session refuses every call (§8.4)', function (): void {
    [$s] = SessionHarness::ready([], ['PIPELINING'], ['verifyPeer' => static fn (): bool => true, 'pins' => [\str_repeat('a', 64)]]);
    $serialized = \serialize($s);
    Assert::same('O:15:"Tehsmtp\Session":1:{s:7:"session";s:10:"[redacted]";}', $serialized);
    $copy = \unserialize($serialized);
    foreach ([fn () => $copy->state(), fn () => $copy->quit(), fn () => $copy->abort(), fn () => $copy->reset(),
        fn () => $copy->transcript(), fn () => $copy->takeWarnings(), fn () => $copy->tlsInfo(),
        fn () => SessionHarness::open($copy)] as $call) {
        Assert::throws(UsageException::class, $call);
    }
});

test('__debugInfo: a Session and its Wire dump as summaries, never the socket, hooks, pins or logger (§8.4)', function (): void {
    [$s] = SessionHarness::ready([], ['PIPELINING'], ['verifyPeer' => static fn (): bool => true, 'pins' => [\str_repeat('c', 64)]]);
    $dump = \print_r($s, true);
    Assert::contains('[state] => Ready', $dump);
    Assert::contains('[host] => mx.test', $dump);
    foreach (['ScriptedStream', 'Closure', 'cccccccccccc', 'Wire', 'EHLO client.test'] as $hidden) {
        Assert::notContains($hidden, $dump);
    }
    $wire = (new \ReflectionProperty(Session::class, 'wire'))->getValue($s);
    $dump = \print_r($wire, true);
    Assert::contains('[transcript] => Array', $dump);
    Assert::contains('C: EHLO client.test', $dump, 'the redacted transcript is shown');
    foreach (['ScriptedStream', 'Closure', 'FixedClock'] as $hidden) {
        Assert::notContains($hidden, $dump);
    }
});

test('a logger that throws in the middle of an exchange leaves the session Broken, never half-open', function (): void {
    $calls = 0;
    $clock = new FixedClock(step: 0.001);
    $io = new ScriptedStream(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo([]), ['C: RSET']), $clock);
    $logger = static function (string $line) use (&$calls): void {
        if (\str_starts_with($line, 'C: RSET')) {
            throw new \RuntimeException('logger failed');
        }
        $calls++;
    };
    $s = new Session(new ScriptedConnector([$io], $clock), new Timeouts(), $clock, $logger, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    Assert::throws(\RuntimeException::class, fn () => $s->reset(), null, 'logger failed');
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
});

test('a logger that throws during QUIT still leaves the socket closed', function (): void {
    $clock = new FixedClock(step: 0.001);
    $io = new ScriptedStream(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo([])), $clock);
    $logger = static function (string $line): void {
        if ($line === 'C: QUIT') {
            throw new \RuntimeException('logger failed');
        }
    };
    $s = new Session(new ScriptedConnector([$io], $clock), new Timeouts(), $clock, $logger, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    Assert::throws(\RuntimeException::class, fn () => $s->quit());
    Assert::true($io->closed());
    Assert::same(State::Broken, $s->state());
});

test('takeWarnings: the Wire\'s warnings and the session\'s own, each once', function (): void {
    [$s] = SessionHarness::session(['S| 220 mx.test\n', 'C: EHLO client.test', 'S: 502 no', 'C: HELO client.test', 'S: 250 ok']);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    $warnings = $s->takeWarnings();
    Assert::count(2, $warnings);
    Assert::matches('/\Ahelo-fallback: /', $warnings[0]);
    Assert::matches('/\Abare-lf-from-server: /', $warnings[1]);
    Assert::same([], $s->takeWarnings());
});

test('transcript and note: the Wire\'s ring, with the caller\'s informational lines', function (): void {
    [$s, , $log] = SessionHarness::ready([]);
    $s->note('reconnect (idle EOF)');
    Assert::same('*  reconnect (idle EOF)', $s->transcript()[\count($s->transcript()) - 1]);
    Assert::same('*  reconnect (idle EOF)', $log[\count($log) - 1]);
    [$fresh] = SessionHarness::session([]);
    Assert::same([], $fresh->transcript());
    $fresh->note('nothing to log to yet');
    Assert::same([], $fresh->transcript());
});

test('exceptions thrown by a Session with hooks and a logger serialise (§8.4, V7)', function (): void {
    [$s] = SessionHarness::session(['S: 421 busy'], ['verifyPeer' => static fn (): bool => true]);
    $e = Assert::throws(SmtpException::class, fn () => SessionHarness::open($s), Reason::Rejected);
    $copy = \unserialize(\serialize($e));
    Assert::same($e->getMessage(), $copy->getMessage());
    Assert::same($e->transcript, $copy->transcript);
});
