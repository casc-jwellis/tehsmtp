<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Session;
use Tehsmtp\Timeouts;

/*
 * Pipelining never changes the outcome (§3.7, research item 140): every scenario runs pipelined
 * and serial against the behavioural FakeSmtpServer, and each recipient's outcome and the
 * transaction's Reason must match. Where a limit reply lands inside a group, serial mode never
 * sends the later RCPTs (they are carried) while pipelined mode keeps the later 250s: those
 * recipients must be Success or carried in pipelined mode exactly when serial mode carried them.
 * The server also checks that neither mode breaks the protocol (assertClean).
 */

const EQUIVALENCE_RCPTS = ['r1@x.test', 'bad@x.test', 'r3@x.test', 'later@x.test', 'fwd@x.test', 'r6@x.test'];

/**
 * @return array{array, FakeSmtpServer} the transaction and the server
 */
$send = static function (array $profile, bool $pipelining): array {
    $rendered = SessionHarness::rendered("equivalence\r\n");
    $server = new FakeSmtpServer($profile);
    $clock = new FixedClock(step: 0.001);
    $s = new Session($server->connector($clock), new Timeouts(), $clock, null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, false);
    $tx = $s->transaction($rendered, 'sender@x.test', [], EQUIVALENCE_RCPTS, $pipelining);
    $server->assertClean();
    return [$tx, $server];
};

$rules = ['rcpt' => ['bad@x.test' => '550 5.1.1 no such user', 'later@x.test' => '450 4.2.1 mailbox busy',
    'fwd@x.test' => '251 2.1.5 will forward']];

$scenarios = [
    'everyone accepted' => [[]],
    'per-recipient rules (550, 450, 251)' => [$rules],
    'MAIL refused' => [['hooks' => ['mail' => static fn (): string => '550 5.7.1 sender blocked']]],
    'MAIL deferred' => [['hooks' => ['mail' => static fn (): string => '451 4.3.0 try later']]],
    'no recipient accepted' => [['hooks' => ['rcpt' => static fn (): string => '550 5.1.1 nobody here']]],
    'DATA refused' => [$rules + ['dataReply' => '554 5.7.1 not today']],
    'the final reply refuses' => [$rules + ['hooks' => ['final' => static fn (): string => '552 5.3.4 too big']]],
    'the final reply defers' => [['hooks' => ['final' => static fn (): string => '451 4.3.0 queue full']]],
];

dataset('equivalence: pipelined and serial give every recipient the same outcome and Reason', $scenarios,
    function (array $profile) use ($send): void {
        [$piped, $pipedServer] = $send($profile, true);
        [$serial, $serialServer] = $send($profile, false);
        $outcomes = static fn (array $tx): array => \array_map(static fn (array $r): string => $r['outcome']->name, $tx['recipients']);
        Assert::same($outcomes($serial), $outcomes($piped));
        Assert::same($serial['outcome'], $piped['outcome']);
        Assert::same($serial['error']?->reason, $piped['error']?->reason);
        Assert::same(\count($serialServer->messages()), \count($pipedServer->messages()));
        Assert::same(\array_column($serialServer->messages(), 'to'), \array_column($pipedServer->messages(), 'to'));
    });

/** A limit hook: 452 once $after recipients were accepted, then $rest for the others (or 452 again). */
$limited = static function (int $after, ?string $rest = null): array {
    $state = new \ArrayObject(['limited' => false]);
    return ['hooks' => ['rcpt' => static function (array $ctx) use ($after, $rest, $state): ?string {
        if ($ctx['accepted'] < $after && !$state['limited']) {
            return null;
        }
        $first = !$state['limited'];
        $state['limited'] = true;
        return $first || $rest === null ? '452 4.5.3 too many recipients' : $rest;
    }]];
};

dataset('equivalence: after a limit reply, serial carries what pipelined may still deliver (§3.7)', [
    '452 after two' => [2, null], '452, then 550 for the rest of the group' => [2, '550 5.5.3 too many recipients'],
    '452 after one' => [1, null],
], function (int $after, ?string $rest) use ($send, $limited): void {
    [$piped] = $send($limited($after, $rest), true);
    [$serial] = $send($limited($after, $rest), false);
    Assert::true($piped['limitHit'] && $serial['limitHit']);
    foreach ($serial['recipients'] as $i => $r) {
        $p = $piped['recipients'][$i];
        if ($r['carry']) {
            Assert::true($p['carry'] || $p['outcome'] === Outcome::Success, "recipient {$i}: carried serially, so carried or delivered pipelined");
            Assert::same(Outcome::Transient, $r['outcome']);
        } else {
            Assert::same($r['outcome'], $p['outcome'], "recipient {$i}");
            Assert::false($p['carry']);
        }
        Assert::false($p['outcome'] === Outcome::Permanent && $r['outcome'] !== Outcome::Permanent,
            "recipient {$i}: a reply after the limit is never a rejection (research item 165)");
    }
});

dataset('equivalence: a limit reply before any acceptance is no limit: both modes read every RCPT, nothing is carried', [
    '452 for everyone' => [null], '452, then 250 for the rest' => ['250 2.1.5 ok'], '452, then 550 for the rest' => ['550 5.1.1 no'],
], function (?string $rest) use ($send, $limited): void {
    // Without this rule serial mode would stop at the first 452 while pipelined mode keeps the
    // later 250s of its group, and pipelining would change the outcome (research item 140).
    [$piped, $pipedServer] = $send($limited(0, $rest), true);
    [$serial, $serialServer] = $send($limited(0, $rest), false);
    Assert::false($piped['limitHit'] || $serial['limitHit']);
    $fates = static fn (array $tx): array => \array_map(static fn (array $r): array => [$r['outcome']->name, (string) $r['reply'],
        $r['carry']], $tx['recipients']);
    Assert::same($fates($serial), $fates($piped));
    Assert::same(['Transient', '452 4.5.3 too many recipients', false], $fates($piped)[0]);
    Assert::same(\array_column($serialServer->messages(), 'to'), \array_column($pipedServer->messages(), 'to'));
    Assert::count(\count(EQUIVALENCE_RCPTS) + 1, \array_filter($serialServer->commands(),
        static fn (array $c): bool => \str_starts_with($c['line'], 'MAIL ') || \str_starts_with($c['line'], 'RCPT ')),
        'serial mode sent every RCPT');
});

test('equivalence: the serial run really sent one command per write, the pipelined one grouped', function () use ($send): void {
    [, $piped] = $send([], true);
    [, $serial] = $send([], false);
    Assert::same(\array_column($serial->commands(), 'line'), \array_column($piped->commands(), 'line'));
    Assert::same([1, 7, 1, 1], $piped->writes(), 'EHLO, MAIL with six RCPTs, DATA, the terminator');
    Assert::same([1, 1, 1, 1, 1, 1, 1, 1, 1, 1], $serial->writes());
});
