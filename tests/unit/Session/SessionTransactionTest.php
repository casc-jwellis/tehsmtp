<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Wire;

/*
 * Session::transaction (§3.7): PIPELINING groups, the MAIL and RCPT reply rules, the 452/552 limit
 * rules inside a pipelined group, DATA and the final reply, and the deciding reply of every
 * recipient (§8.2). The body itself is SessionBodyTest's.
 */

const TX_PIPELINED = ['PIPELINING', 'ENHANCEDSTATUSCODES'];
const TX_DATA_OK = ['C: DATA', 'S: 354 go ahead', '!body', 'C: .', 'S: 250 2.0.0 queued as 42'];

/**
 * A Ready session playing $script, then one transaction from a@x.test.
 *
 * @return array{array, \Tehsmtp\Session, ScriptedStream, \ArrayObject}
 */
$run = static function (array $script, array $rcpts = ['b@x.test', 'c@x.test'], array $extensions = TX_PIPELINED,
    bool $pipelining = true, bool $allOrNothing = false, array $params = []): array {
    $rendered = SessionHarness::rendered();
    [$s, $io, $log] = SessionHarness::ready($script, $extensions);
    $tx = $s->transaction($rendered, 'a@x.test', $params, $rcpts, $pipelining, $allOrNothing);
    return [$tx, $s, $io, $log];
};

/** Each recipient as [outcome, deciding reply, cascaded, carry]. */
$fates = static fn (array $tx): array => \array_map(static fn (array $r): array => [$r['outcome']->name,
    $r['reply'] === null ? null : ($r['reply']->local ? 'local ' : '') . $r['reply'], $r['cascaded'], $r['carry']], $tx['recipients']);

test('transaction: pipelined MAIL and RCPTs go in ONE write; replies are matched in order', function () use ($run, $fates): void {
    [$tx, $s, $io, $log] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>',
        'S: 250 2.1.0 ok', 'S: 250 2.1.5 b ok', 'S: 250 2.1.5 c ok', ...TX_DATA_OK]);
    Assert::same(Outcome::Success, $tx['outcome']);
    Assert::same(null, $tx['error']);
    Assert::same([['Success', '250 2.0.0 queued as 42', false, false], ['Success', '250 2.0.0 queued as 42', false, false]], $fates($tx));
    Assert::same(2, $tx['accepted']);
    Assert::true($tx['committed']);
    Assert::false($tx['limitHit']);
    Assert::same('250 2.1.0 ok', (string) $tx['mail']);
    Assert::same(354, $tx['data']?->code);
    Assert::same('2.0.0', $tx['final']?->enhanced);
    Assert::true($tx['final']->enhancedAdvertised);
    Assert::same(State::Ready, $s->state());
    Assert::same(1, $s->transactions());
    // Logged one line per command although written in one write (§8.5).
    Assert::same(['C: MAIL FROM:<a@x.test>', 'C: RCPT TO:<b@x.test>', 'C: RCPT TO:<c@x.test>'], \array_slice($log->getArrayCopy(), 5, 3));
    $io->assertDone();
});

test('transaction: without PIPELINING advertised every command is written and answered alone', function () use ($run): void {
    [$tx, , $io] = $run(['C: MAIL FROM:<a@x.test>', 'S: 250 ok', 'C: RCPT TO:<b@x.test>', 'S: 250 ok', 'C: RCPT TO:<c@x.test>',
        'S: 250 ok', ...TX_DATA_OK], extensions: ['ENHANCEDSTATUSCODES']);
    Assert::same(Outcome::Success, $tx['outcome']);
    Assert::false($tx['final']->enhancedAdvertised === false);
    $io->assertDone();
});

test('transaction: pipelining: false keeps one command at a time even when PIPELINING is advertised', function () use ($run): void {
    [$tx, , $io] = $run(['C: MAIL FROM:<a@x.test>', 'S: 250 ok', 'C: RCPT TO:<b@x.test>', 'S: 250 ok', ...TX_DATA_OK],
        ['b@x.test'], pipelining: false);
    Assert::same(Outcome::Success, $tx['outcome']);
    $io->assertDone();
});

test('transaction: groups are packed to at most GROUP_BYTES octets and keep the command order (P14)', function (): void {
    $rendered = SessionHarness::rendered();
    $rcpts = [];
    for ($i = 0; $i < 100; $i++) {
        $rcpts[] = \sprintf('recipient-%02d-%s@x.test', $i, \str_repeat('r', 80));
    }
    // Build the expected writes from the packing rule, then script them with their replies.
    $lines = ['MAIL FROM:<a@x.test>', ...\array_map(static fn (string $r): string => "RCPT TO:<{$r}>", $rcpts)];
    $script = \array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['PIPELINING']));
    $group = [];
    $bytes = 0;
    $groups = [];
    foreach ($lines as $line) {
        if ($group !== [] && $bytes + \strlen($line) + 2 > Wire::GROUP_BYTES) {
            $groups[] = $group;
            [$group, $bytes] = [[], 0];
        }
        $group[] = $line;
        $bytes += \strlen($line) + 2;
    }
    $groups[] = $group;
    Assert::true(\count($groups) >= 3, 'the recipients need several groups');
    foreach ($groups as $g) {
        $script[] = 'C* ' . \implode(' ⏎ ', $g);
        foreach ($g as $unused) {
            $script[] = 'S: 250 ok';
        }
    }
    [$s, $io] = SessionHarness::session(\array_merge($script, TX_DATA_OK));
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    $tx = $s->transaction($rendered, 'a@x.test', [], $rcpts);
    Assert::same(Outcome::Success, $tx['outcome']);
    Assert::same(100, $tx['accepted']);
    Assert::count(100, $tx['recipients']);
    foreach (\array_slice($io->writes(), 1, \count($groups)) as $write) {
        Assert::true(\strlen($write) <= Wire::GROUP_BYTES, 'each group fits GROUP_BYTES');
    }
    $io->assertDone();
});

test('transaction: MAIL and RCPT parameters follow the path; the null sender is MAIL FROM:<>', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<> SIZE=1834 SMTPUTF8 ⏎ RCPT TO:<b@x.test> NOTIFY=FAILURE ORCPT=rfc822;b@x.test'
        . ' ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok', 'S: 250 ok', ...TX_DATA_OK]);
    $tx = $s->transaction($rendered, '', ['SIZE=1834', 'SMTPUTF8'], [['b@x.test', ['NOTIFY=FAILURE', 'ORCPT=rfc822;b@x.test']], 'c@x.test']);
    Assert::same(Outcome::Success, $tx['outcome']);
    $io->assertDone();
});

test('transaction: MAIL 5yz in serial mode sends no RCPT; RSET; every recipient cascades from MAIL (P16)', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C: MAIL FROM:<a@x.test>', 'S: 550 5.7.1 sender rejected', 'C: RSET', 'S: 250 2.0.0 ok'],
        extensions: ['ENHANCEDSTATUSCODES']);
    Assert::same(Outcome::Permanent, $tx['outcome']);
    Assert::same([['Permanent', '550 5.7.1 sender rejected', true, false], ['Permanent', '550 5.7.1 sender rejected', true, false]],
        $fates($tx));
    $e = $tx['error'];
    Assert::same(Reason::Rejected, $e->reason);
    Assert::same(Stage::Mail, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::same('MAIL FROM:<a@x.test>', $e->command);
    Assert::true($e->connectionUsable, 'RSET got 250');
    Assert::false($e->retrySafe);
    Assert::false($tx['committed']);
    Assert::same(State::Ready, $s->state());
    Assert::same(0, $s->transactions());
    $io->assertDone();
});

test('transaction: MAIL 5yz in a pipelined group: the 503s are read and not blamed (P16)', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 553 5.1.8 bad sender',
        'S: 503 5.5.1 need MAIL', 'S: 503 5.5.1 need MAIL', 'C: RSET', 'S: 250 ok']);
    Assert::same([['Permanent', '553 5.1.8 bad sender', true, false], ['Permanent', '553 5.1.8 bad sender', true, false]], $fates($tx));
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('transaction: MAIL 4yz on a fresh connection is an ordinary Transient failure, with RSET', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 451 4.3.0 try later', 'S: 503 no',
        'C: RSET', 'S: 250 ok'], ['b@x.test']);
    Assert::same(Outcome::Transient, $tx['outcome']);
    Assert::false($tx['perConnectionLimit']);
    Assert::same([['Transient', '451 4.3.0 try later', true, false]], $fates($tx));
    Assert::true($tx['error']->retrySafe);
    Assert::same(Scope::Transaction, $tx['error']->scope);
    $io->assertDone();
});

test('transaction: MAIL 4yz after a completed transaction is the per-connection limit: no RSET (§3.8)', function () use ($fates): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', ...TX_DATA_OK,
        'C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 452 4.5.3 too many messages', 'S: 503 no']);
    Assert::same(Outcome::Success, $s->transaction($rendered, 'a@x.test', [], ['b@x.test'])['outcome']);
    $tx = $s->transaction($rendered, 'a@x.test', [], ['c@x.test']);
    Assert::true($tx['perConnectionLimit']);
    Assert::same(Outcome::Transient, $tx['outcome']);
    Assert::same([['Transient', '452 4.5.3 too many messages', true, false]], $fates($tx));
    Assert::same(Scope::Session, $tx['error']->scope);
    Assert::same(Reason::Rejected, $tx['error']->reason);
    Assert::true($tx['error']->retrySafe);
    Assert::contains('per-connection limit', $tx['error']->getMessage());
    Assert::same(State::Ready, $s->state(), 'Ready for the QUIT the Mailer sends');
    Assert::same(1, $s->transactions());
    $io->assertDone();
});

test('transaction: MAIL 5yz after a completed transaction is not the per-connection limit', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', ...TX_DATA_OK,
        'C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 550 no', 'S: 503 no', 'C: RSET', 'S: 250 ok']);
    $s->transaction($rendered, 'a@x.test', [], ['b@x.test']);
    Assert::false($s->transaction($rendered, 'a@x.test', [], ['c@x.test'])['perConnectionLimit']);
    $io->assertDone();
});

test('transaction: MAIL 421 breaks the session: local 421 for every recipient, no RSET', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 421 4.3.2 closing']);
    Assert::same(421, $tx['mail']?->code);
    Assert::false($tx['mail']->local);
    Assert::same([['Transient', 'local 421 4.4.2 the server closed the session', false, false],
        ['Transient', 'local 421 4.4.2 the server closed the session', false, false]], $fates($tx));
    Assert::same(Reason::Rejected, $tx['error']->reason);
    Assert::same(Scope::Session, $tx['error']->scope);
    Assert::false($tx['committed']);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: a 421 inside the RCPT replies: that RCPT keeps it, later commands get a local 421', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test> ⏎ RCPT TO:<d@x.test>',
        'S: 250 ok', 'S: 250 ok', 'S: 421 4.4.2 bye'], ['b@x.test', 'c@x.test', 'd@x.test']);
    Assert::same([['Transient', 'local 421 4.4.2 the server closed the session', true, false], ['Transient', '421 4.4.2 bye', false, false],
        ['Transient', 'local 421 4.4.2 the server closed the session', false, false]], $fates($tx));
    Assert::true($tx['committed']);
    Assert::same('RCPT TO:<c@x.test>', $tx['error']->command);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: EOF while reading the RCPT replies: local 451 4.4.2 for the rest; Broken', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok', '!eof']);
    Assert::same([['Transient', 'local 451 4.4.2 connection lost', true, false], ['Transient', 'local 451 4.4.2 connection lost', false, false]],
        $fates($tx));
    Assert::same(Reason::ConnectionLost, $tx['error']->reason);
    Assert::same(Stage::Rcpt, $tx['error']->stage);
    Assert::same('RCPT TO:<c@x.test>', $tx['error']->command);
    Assert::true($tx['error']->retrySafe);
    Assert::false($tx['error']->connectionUsable);
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('transaction: a MAIL timeout before anything is committed: local 451 for all, MAIL reply local', function () use ($run, $fates): void {
    [$tx, $s] = $run(['C: MAIL FROM:<a@x.test>', '!timeout'], extensions: []);
    Assert::true($tx['mail']->local);
    Assert::same('451 4.4.2 no reply from the server (timeout)', (string) $tx['mail']);
    Assert::same(Reason::Timeout, $tx['error']->reason);
    Assert::false($tx['committed']);
    Assert::same('local 451 4.4.2 no reply from the server (timeout)', $fates($tx)[1][1]);
    Assert::same(State::Broken, $s->state());
});

test('transaction: a failed group write is ConnectionLost and nothing is answered', function () use ($run, $fates): void {
    [$tx, $s] = $run(['!write-fail after=0']);
    Assert::same(Reason::ConnectionLost, $tx['error']->reason);
    Assert::true($tx['mail']->local, 'MAIL was never answered');
    Assert::same('local 451 4.4.2 connection lost', $fates($tx)[0][1]);
    Assert::same(State::Broken, $s->state());
});

test('transaction: no recipient accepted: RSET; Recipients, scope Recipient, the first refused RCPT', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 550 5.1.1 no b',
        'S: 553 5.1.3 no c', 'C: RSET', 'S: 250 ok']);
    Assert::same([['Permanent', '550 5.1.1 no b', false, false], ['Permanent', '553 5.1.3 no c', false, false]], $fates($tx));
    $e = $tx['error'];
    Assert::same(Reason::Recipients, $e->reason);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Scope::Recipient, $e->scope);
    Assert::same(Stage::Rcpt, $e->stage);
    Assert::same('RCPT TO:<b@x.test>', $e->command);
    Assert::same('550 5.1.1 no b', (string) $e->reply);
    Assert::true($e->connectionUsable);
    Assert::same(0, $tx['accepted']);
    Assert::true($tx['committed']);
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('transaction: no recipient accepted with one 4yz is Transient', function () use ($run): void {
    [$tx] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 550 no b', 'S: 450 4.2.1 later',
        'C: RSET', 'S: 250 ok']);
    Assert::same(Outcome::Transient, $tx['error']->outcome);
    Assert::true($tx['error']->retrySafe);
});

test('transaction: a non-250 to the RSET after a failed transaction breaks the session; the failure stays', function () use ($run): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 550 no', 'S: 503 no', 'C: RSET', 'S: 500 what'], ['b@x.test']);
    Assert::same(Reason::Rejected, $tx['error']->reason);
    Assert::false($tx['error']->connectionUsable);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: allOrNothing with a refused recipient: RSET, nothing sent, Recipients Permanent', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok',
        'S: 550 5.1.1 no c', 'C: RSET', 'S: 250 ok'], allOrNothing: true);
    Assert::true($tx['allOrNothing']);
    Assert::same([['Transient', null, true, false], ['Permanent', '550 5.1.1 no c', false, false]], $fates($tx));
    Assert::same(Reason::Recipients, $tx['error']->reason);
    Assert::same(Outcome::Permanent, $tx['error']->outcome);
    Assert::same(Scope::Recipient, $tx['error']->scope);
    Assert::contains('allOrNothing: 1 of 2', $tx['error']->getMessage());
    Assert::same(null, $tx['data']);
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('transaction: allOrNothing with only a limit reply is Transient; nothing is carried', function () use ($run, $fates): void {
    [$tx, , $io] = $run(['C: MAIL FROM:<a@x.test>', 'S: 250 ok', 'C: RCPT TO:<b@x.test>', 'S: 250 ok', 'C: RCPT TO:<c@x.test>',
        'S: 452 4.5.3 too many', 'C: RSET', 'S: 250 ok'], ['b@x.test', 'c@x.test', 'd@x.test'], extensions: [], allOrNothing: true);
    Assert::same(Outcome::Transient, $tx['error']->outcome);
    Assert::true($tx['limitHit']);
    Assert::same(['Transient', '452 4.5.3 too many', false, true], $fates($tx)[1]);
    $io->assertDone();
});

test('transaction: 251 is accepted; its forward path is never followed (P36)', function () use ($run, $fates): void {
    [$tx, , $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 251 2.1.5 user not local; will forward to <x@y>',
        ...TX_DATA_OK], ['b@x.test']);
    Assert::same([['Success', '250 2.0.0 queued as 42', false, false]], $fates($tx));
    $io->assertDone();
});

dataset('transaction: an unexpected 2yz to MAIL or RCPT is a Protocol error and Broken', [
    'MAIL 251' => [['S: 251 odd']], 'RCPT 252' => [['S: 250 ok', 'S: 252 cannot verify']], 'RCPT 220' => [['S: 250 ok', 'S: 220 hello']],
], function (array $replies) use ($run): void {
    [$tx, $s] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', ...$replies], ['b@x.test']);
    Assert::same(Reason::Protocol, $tx['error']->reason);
    Assert::same(State::Broken, $s->state());
});

test('transaction: serial 452: no later RCPT in this transaction; deferred and unsent recipients are carried', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C: MAIL FROM:<a@x.test>', 'S: 250 ok', 'C: RCPT TO:<b@x.test>', 'S: 250 ok', 'C: RCPT TO:<c@x.test>',
        'S: 452 4.5.3 too many recipients', ...TX_DATA_OK], ['b@x.test', 'c@x.test', 'd@x.test'], extensions: ['ENHANCEDSTATUSCODES']);
    Assert::same(Outcome::Success, $tx['outcome']);
    Assert::true($tx['limitHit']);
    Assert::same([['Success', '250 2.0.0 queued as 42', false, false], ['Transient', '452 4.5.3 too many recipients', false, true],
        ['Transient', null, false, true]], $fates($tx));
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('transaction: pipelined 452: a later 250 in the same group is still accepted (research item 165)', function () use ($run, $fates): void {
    [$tx, , $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test> ⏎ RCPT TO:<d@x.test> ⏎ RCPT TO:<e@x.test>',
        'S: 250 ok', 'S: 250 ok', 'S: 452 4.5.3 too many', 'S: 250 ok', 'S: 550 5.1.1 no such user', ...TX_DATA_OK],
        ['b@x.test', 'c@x.test', 'd@x.test', 'e@x.test']);
    Assert::same([['Success', '250 2.0.0 queued as 42', false, false], ['Transient', '452 4.5.3 too many', false, true],
        ['Success', '250 2.0.0 queued as 42', false, false], ['Transient', '550 5.1.1 no such user', false, true]], $fates($tx),
        'the 550 after a limit reply is deferred, never rejected');
    Assert::same(2, $tx['accepted']);
    Assert::true($tx['limitHit']);
    $io->assertDone();
});

dataset('transaction: a limit reply before any acceptance is that recipient\'s Transient reply; the RCPT phase goes on', [
    'pipelined' => [true], 'serial' => [false],
], function (bool $pipelined) use ($run, $fates): void {
    // "Too many recipients" presupposes accepted ones: a 452 or 552 5.5.3 while none is accepted
    // yet is not a limit, so serial mode sends the later RCPTs as pipelined mode reads their
    // replies, and both give the same outcomes (research item 140). Nothing is carried.
    $replies = ['452 4.5.3 too many', '552 5.5.3 too many', '250 ok', '550 5.1.1 no such user'];
    $rcpts = ['b@x.test', 'c@x.test', 'd@x.test', 'e@x.test'];
    $pairs = [['MAIL FROM:<a@x.test>', '250 ok']];
    foreach ($rcpts as $i => $rcpt) {
        $pairs[] = ["RCPT TO:<{$rcpt}>", $replies[$i]];
    }
    [$tx, , $io] = $run([...MailerHarness::tx($pipelined, $pairs), ...TX_DATA_OK], $rcpts, pipelining: $pipelined);
    Assert::same([['Transient', '452 4.5.3 too many', false, false], ['Transient', '552 5.5.3 too many', false, false],
        ['Success', '250 2.0.0 queued as 42', false, false], ['Permanent', '550 5.1.1 no such user', false, false]], $fates($tx));
    Assert::false($tx['limitHit']);
    Assert::same(1, $tx['accepted']);
    $io->assertDone();
});

test('transaction: 452, then 550 for the rest of the group: carried, not rejected', function () use ($run, $fates): void {
    [$tx] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test> ⏎ RCPT TO:<d@x.test>', 'S: 250 ok',
        'S: 250 ok', 'S: 452 4.5.3 limit', 'S: 550 5.5.3 too many', ...TX_DATA_OK], ['b@x.test', 'c@x.test', 'd@x.test']);
    Assert::same(['Transient', 'Transient'], [$fates($tx)[1][0], $fates($tx)[2][0]]);
    Assert::same([true, true], [$fates($tx)[1][3], $fates($tx)[2][3]]);
});

test('transaction: no new group is written after a limit reply', function (): void {
    $rendered = SessionHarness::rendered();
    $rcpts = [];
    for ($i = 0; $i < 80; $i++) {
        $rcpts[] = \sprintf('r%02d-%s@x.test', $i, \str_repeat('q', 60));
    }
    $first = ['MAIL FROM:<a@x.test>'];
    $bytes = \strlen($first[0]) + 2;
    foreach ($rcpts as $r) {
        if ($bytes + \strlen("RCPT TO:<{$r}>") + 2 > Wire::GROUP_BYTES) {
            break;
        }
        $first[] = "RCPT TO:<{$r}>";
        $bytes += \strlen("RCPT TO:<{$r}>") + 2;
    }
    $script = ['C* ' . \implode(' ⏎ ', $first), 'S: 250 ok', 'S: 250 ok', 'S: 452 4.5.3 enough'];
    for ($i = 3; $i < \count($first); $i++) {
        $script[] = 'S: 250 ok';
    }
    [$s, $io] = SessionHarness::ready(\array_merge($script, TX_DATA_OK));
    $tx = $s->transaction($rendered, 'a@x.test', [], $rcpts);
    Assert::same(\count($first) - 2, $tx['accepted']);
    $carried = \array_filter($tx['recipients'], static fn (array $r): bool => $r['carry']);
    Assert::count(1 + \count($rcpts) - (\count($first) - 1), $carried);
    $io->assertDone();
});

dataset('transaction: 552 on RCPT is a limit only with no enhanced code or X.5.3', [
    'bare 552' => ['552 too many recipients', true], '552 5.5.3' => ['552 5.5.3 too many recipients', true],
    '552 5.2.2' => ['552 5.2.2 mailbox full', false], '552 5.3.4' => ['552 5.3.4 message too big for this user', false],
    '552 5.7.1' => ['552 5.7.1 policy', false], '452 4.2.2' => ['452 4.2.2 over quota', true],
], function (string $reply, bool $limit) use ($run, $fates): void {
    [$tx, , $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<a1@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok',
        'S: 250 ok', "S: {$reply}", 'S: 250 ok', ...TX_DATA_OK], ['a1@x.test', 'b@x.test', 'c@x.test']);
    Assert::same($limit, $tx['limitHit']);
    Assert::same([\str_starts_with($reply, '5') && !$limit ? 'Permanent' : 'Transient', $reply, false, $limit], $fates($tx)[1]);
    Assert::same('Success', $fates($tx)[2][0], 'a later 250 is accepted, after a limit reply too');
    $io->assertDone();
});

test('transaction: DATA is written alone after every RCPT reply, and read within Timeouts->data', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', ...TX_DATA_OK], TX_PIPELINED,
        ['timeouts' => new \Tehsmtp\Timeouts(data: 44.0)]);
    $s->transaction($rendered, 'a@x.test', [], ['b@x.test']);
    Assert::same("DATA\r\n", $io->writes()[2]);
    Assert::contains(44.0, \array_map(static fn (array $r): float => \round($r[1], 1), $io->reads()), 'the 354 is awaited for Timeouts->data');
});

dataset('transaction: DATA 4yz/5yz: RSET, and every accepted recipient cascades from DATA', [
    '554' => ['554 5.7.1 rejected', 'Permanent'], '451' => ['451 4.3.0 later', 'Transient'],
], function (string $reply, string $outcome) use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok',
        'S: 550 5.1.1 no c', 'C: DATA', "S: {$reply}", 'C: RSET', 'S: 250 ok']);
    Assert::same([[$outcome, $reply, true, false], ['Permanent', '550 5.1.1 no c', false, false]], $fates($tx));
    Assert::same(Reason::Rejected, $tx['error']->reason);
    Assert::same(Stage::Data, $tx['error']->stage);
    Assert::same(Scope::Transaction, $tx['error']->scope);
    Assert::same('DATA', $tx['error']->command);
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('transaction: DATA 421 breaks the session without RSET', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 421 4.3.2 bye'],
        ['b@x.test']);
    Assert::same([['Transient', '421 4.3.2 bye', true, false]], $fates($tx));
    Assert::same(Scope::Session, $tx['error']->scope);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: DATA answered 250 is a Protocol error: no data without a 354 (I5)', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 250 ok'], ['b@x.test']);
    Assert::same(Reason::Protocol, $tx['error']->reason);
    Assert::same('Transient', $fates($tx)[0][0]);
    Assert::same(State::Broken, $s->state());
    Assert::same([], $io->bodies());
    $io->assertDone();
});

test('transaction: EOF waiting for the 354: local 451 cascades; Transient before "."', function () use ($run, $fates): void {
    [$tx, $s] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', '!eof'], ['b@x.test']);
    Assert::same([['Transient', 'local 451 4.4.2 connection lost', true, false]], $fates($tx));
    Assert::same(Stage::Data, $tx['error']->stage);
    Assert::same(Outcome::Transient, $tx['outcome']);
    Assert::same(State::Broken, $s->state());
});

dataset('transaction: the final reply decides for every accepted recipient', [
    '250' => ['250 2.0.0 ok', 'Success', State::Ready, null],
    '550' => ['550 5.7.1 spam', 'Permanent', State::Ready, Scope::Transaction],
    '552' => ['552 5.3.4 too big', 'Permanent', State::Ready, Scope::Transaction],
    '451' => ['451 4.3.0 later', 'Transient', State::Ready, Scope::Transaction],
    '421' => ['421 4.3.2 bye', 'Transient', State::Broken, Scope::Session],
], function (string $reply, string $outcome, State $state, ?Scope $scope) use ($run, $fates): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok', 'S: 550 no c',
        'C: DATA', 'S: 354 go', '!body', 'C: .', "S: {$reply}"]);
    Assert::same([[$outcome, $reply, false, false], ['Permanent', '550 no c', false, false]], $fates($tx));
    Assert::same($state, $s->state());
    Assert::same($scope, $tx['error']?->scope);
    if ($scope !== null) {
        Assert::same(Stage::Final, $tx['error']->stage);
        Assert::same('.', $tx['error']->command);
        Assert::same(Reason::Rejected, $tx['error']->reason);
    }
    Assert::same(1, $s->transactions());
    $io->assertDone();
});

dataset('transaction: a timeout, EOF or protocol error after "." is Unknown for every accepted recipient (§8.1)', [
    'timeout' => ['!timeout', Reason::Timeout], 'EOF' => ['!eof', Reason::ConnectionLost],
    'garbage' => ['S: hello?', Reason::Protocol], 'a 354' => ['S: 354 again', Reason::Protocol],
], function (string $step, Reason $reason) use ($run, $fates): void {
    [$tx, $s] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', 'S: 250 ok', 'S: 550 no c',
        'C: DATA', 'S: 354 go', '!body', 'C: .', $step]);
    Assert::same(Outcome::Unknown, $tx['outcome']);
    Assert::same([['Unknown', null, false, false], ['Permanent', '550 no c', false, false]], $fates($tx));
    Assert::same($reason, $tx['error']->reason);
    Assert::same(Stage::Final, $tx['error']->stage);
    Assert::false($tx['error']->retrySafe, 'never retry an Unknown');
    Assert::same(State::Broken, $s->state());
});

test('transaction: the final reply is awaited for Timeouts->final', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', ...TX_DATA_OK], TX_PIPELINED,
        ['timeouts' => new \Tehsmtp\Timeouts(final: 777.0)]);
    $s->transaction($rendered, 'a@x.test', [], ['b@x.test']);
    $last = $io->reads()[\count($io->reads()) - 1];
    Assert::true(\abs($last[1] - 777.0) < 0.01);
});

test('transaction: an unsolicited 421 before MAIL: nothing committed; ConnectionLost with the 421', function () use ($run, $fates): void {
    [$tx, $s, $io] = $run(['!readable', 'S: 421 4.4.2 idle timeout']);
    Assert::false($tx['committed']);
    Assert::same(Reason::ConnectionLost, $tx['error']->reason);
    Assert::same(421, $tx['error']->reply?->code);
    Assert::same('local 421 4.4.2 the server closed the session', $fates($tx)[0][1]);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: an extra reply after the RCPT replies is caught before DATA: Protocol (§3.7 "wrong reply count")', function () use ($run): void {
    [$tx, $s, $io] = $run(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S| 250 ok\r\n250 one reply too many\r\n'],
        ['b@x.test']);
    Assert::same(Reason::Protocol, $tx['error']->reason);
    Assert::same(Stage::Idle, $tx['error']->stage);
    Assert::same(null, $tx['data'], 'DATA was never written');
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('transaction: an EOF found by the quiescence check before MAIL is ConnectionLost, nothing written', function () use ($run): void {
    [$tx, , $io] = $run(['!readable', '!eof']);
    Assert::same(Reason::ConnectionLost, $tx['error']->reason);
    Assert::same(Stage::Idle, $tx['error']->stage);
    Assert::count(1, $io->writes(), 'only the EHLO');
});

test('transaction: each MAIL and RCPT reply has its own deadline of Timeouts->command', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready(['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test> ⏎ RCPT TO:<c@x.test>', 'S: 250 ok', '!advance 20',
        'S: 250 ok', '!advance 20', 'S: 250 ok', ...TX_DATA_OK], TX_PIPELINED, ['timeouts' => new \Tehsmtp\Timeouts(command: 30.0)]);
    $tx = $s->transaction($rendered, 'a@x.test', [], ['b@x.test', 'c@x.test']);
    Assert::same(Outcome::Success, $tx['outcome'], '40 s in total, but no reply took 30 s');
});

test('transaction: the gates: Ready, capabilities of this epoch, TLS and AUTH when required (§3.1)', function (): void {
    $rendered = SessionHarness::rendered();
    [$s] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['PIPELINING'])));
    SessionHarness::open($s, ['requireTls' => true]);
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test']), null, 'Ready');
    $s->hello(SessionHarness::NAME, false);
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test']), null, 'TLS');

    [$s] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['AUTH PLAIN'])));
    SessionHarness::open($s, ['requireAuth' => true]);
    $s->hello(SessionHarness::NAME, false);
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test']), null, 'AUTH');
    Assert::same(State::Ready, $s->state());
});

test('transaction: argument misuse is a library bug and writes nothing', function (): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = SessionHarness::ready([]);
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], []));
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', ['SIZE=1 BODY=8BITMIME'], ['b@x.test']));
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], [['b@x.test', ['NOTIFY=NEVER', '']]]));
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], [[1, []]]));
    Assert::count(1, $io->writes(), 'only the EHLO');
    Assert::same(State::Ready, $s->state());
    // CR/LF inside a path reaches Wire's check (I3), which closes nothing either.
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, "a@x.test>\r\nRCPT TO:<evil@x", [], ['b@x.test']));
});
