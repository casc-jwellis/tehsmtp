<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Secret;
use Tehsmtp\Session;
use Tehsmtp\SmtpException;
use Tehsmtp\State;
use Tehsmtp\Timeouts;

/*
 * §3.10: which Timeouts field bounds each read, and "any timeout makes the session Broken:
 * Transient before '.', Unknown after". Every value differs, so a wrong field shows up.
 */

const TIMEOUT_FIELDS = ['connect' => 10.5, 'greeting' => 11.5, 'command' => 12.5, 'data' => 13.5, 'block' => 14.5, 'final' => 15.5,
    'quit' => 16.5];

/** @return array{Session, ScriptedStream} a Ready session with distinct timeouts */
$ready = static function (array $script, array $extensions = ['PIPELINING', 'STARTTLS', 'AUTH PLAIN']): array {
    [$s, $io] = SessionHarness::ready($script, $extensions, ['timeouts' => new Timeouts(...TIMEOUT_FIELDS), 'ssl' => SessionHarness::VERIFIED]);
    return [$s, $io];
};

/** The timeout of the last read, rounded (the FixedClock moves 1 ms per call). */
$lastRead = static fn (ScriptedStream $io): float => \round($io->reads()[\count($io->reads()) - 1][1], 1);

$transaction = static fn (Session $s): array => $s->transaction(SessionHarness::rendered(), 'a@x.test', [], ['b@x.test']);

dataset('timeouts: each reply is awaited for its own Timeouts field (§3.10)', [
    'EHLO: command' => [[], static fn (Session $s) => null, 'command', 1],
    'STARTTLS: command' => [['C: STARTTLS', 'S: 220 go', '!tls ok'], static fn (Session $s) => $s->startTls(false), 'command', 0],
    'AUTH: command' => [['C~ ^AUTH PLAIN \S+$', 'S: 235 ok'], static fn (Session $s) => $s->auth(AuthMethod::Plain, 'a', Secret::of('b'),
        'auto'), 'command', 0],
    'RSET: command' => [['C: RSET', 'S: 250 ok'], static fn (Session $s) => $s->reset(), 'command', 0],
    'NOOP: command' => [['C: NOOP', 'S: 250 ok'], static fn (Session $s) => $s->noop(), 'command', 0],
    'MAIL and RCPT: command' => [['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 550 no', 'C: RSET', 'S: 250 ok'],
        $transaction, 'command', 2],
    'DATA: data' => [['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 451 later', 'C: RSET',
        'S: 250 ok'], $transaction, 'data', 1],
    'final: final' => [['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 354 go', '!body', 'C: .',
        'S: 250 ok'], $transaction, 'final', 0],
    'QUIT: quit' => [['C: QUIT', 'S: 221 bye'], static fn (Session $s) => $s->quit(), 'quit', 0],
], function (array $script, \Closure $act, string $field, int $fromEnd) use ($ready): void {
    [$s, $io] = $ready($script);
    $act($s);
    $reads = $io->reads();
    Assert::same(TIMEOUT_FIELDS[$field], \round($reads[\count($reads) - 1 - $fromEnd][1], 1));
    $io->assertDone();
});

test('timeouts: the greeting is awaited for Timeouts->greeting, the connector gets Timeouts->connect', function () use ($lastRead): void {
    $io = new ScriptedStream(['S: 220 mx.test'], new FixedClock(step: 0.001));
    $connector = new ScriptedConnector([$io], $io->clock());
    $s = new Session($connector, new Timeouts(...TIMEOUT_FIELDS), $io->clock(), null, null, []);
    SessionHarness::open($s);
    Assert::same(TIMEOUT_FIELDS['greeting'], $lastRead($io));
    Assert::same(TIMEOUT_FIELDS['connect'], $connector->calls()[0]['timeout']);
});

dataset('timeouts: any timeout breaks the session; Transient and retrySafe before "." (§3.10)', [
    'greeting' => ['greeting'], 'EHLO' => ['ehlo'], 'STARTTLS' => ['starttls'], 'AUTH' => ['auth'], 'RSET' => ['rset'],
    'MAIL' => ['mail'], 'DATA' => ['data'],
], function (string $stage) use ($ready, $transaction): void {
    $steps = [
        'starttls' => ['C: STARTTLS', '!timeout'], 'auth' => ['C~ ^AUTH PLAIN \S+$', '!timeout'], 'rset' => ['C: RSET', '!timeout'],
        'mail' => ['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', '!timeout'],
        'data' => ['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', '!timeout'],
    ];
    if ($stage === 'greeting' || $stage === 'ehlo') {
        [$s] = SessionHarness::session($stage === 'greeting' ? ['!timeout'] : ['S: 220 mx.test', 'C: EHLO client.test', '!timeout']);
        $e = Assert::throws(SmtpException::class, static function () use ($s): void {
            SessionHarness::open($s);
            $s->hello(SessionHarness::NAME, false);
        }, Reason::Timeout);
    } else {
        [$s] = $ready($steps[$stage]);
        $act = [
            'starttls' => static fn () => $s->startTls(false), 'auth' => static fn () => $s->auth(AuthMethod::Plain, 'a', Secret::of('b'), 'auto'),
            'rset' => static fn () => $s->reset(),
        ][$stage] ?? null;
        if ($act === null) {
            $e = $transaction($s)['error'];
            Assert::same(Reason::Timeout, $e->reason);
        } else {
            $e = Assert::throws(SmtpException::class, $act, Reason::Timeout);
        }
    }
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::true($e->retrySafe);
    Assert::same(State::Broken, $s->state());
});

test('timeouts: a timeout after "." is Unknown, never retrySafe (§3.10, §8.1)', function () use ($ready, $transaction): void {
    [$s] = $ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 354 go', '!body', 'C: .', '!timeout']);
    $tx = $transaction($s);
    Assert::same(Outcome::Unknown, $tx['outcome']);
    Assert::false($tx['error']->retrySafe);
    Assert::same(State::Broken, $s->state());
});

test('timeouts: a trickling server cannot stretch a reply past its absolute deadline (I6, D7)', function () use ($ready): void {
    $trickle = ['C: RSET'];
    for ($i = 0; $i < 20; $i++) {
        $trickle[] = '!advance 1';
        $trickle[] = 'S| 2';
    }
    [$s] = $ready($trickle);
    $e = Assert::throws(SmtpException::class, fn () => $s->reset(), Reason::Timeout);
    Assert::same('RSET', $e->command);
});
