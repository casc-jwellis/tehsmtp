<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\RecipientResult;
use Tehsmtp\SmtpException;

/*
 * Pipelining never changes the outcome (§3.7, research item 140), through the whole Mailer:
 * chunking, the 452 carry-over, the reuse check, MAILMAX and the reconnects. Every scenario runs
 * against the behavioural FakeSmtpServer once pipelined and once serial; each recipient's
 * outcome, what the server delivered, the exception's class, Reason, Outcome and scope, and the
 * warning codes must match. The transaction index and the deciding reply may differ when a limit
 * reply lands inside a pipelined group (serial mode carries the later recipients instead).
 */

/**
 * The observable result of a batch of sends to one FakeSmtpServer.
 *
 * @param list<list<string>> $batch the recipients of each send
 * @param \Closure|null      $between fn(FakeSmtpServer, FixedClock): void, run before every send but the first
 * @return array{sends: list<array>, single: list<bool>, delivered: list<string>, writes: list<int>}
 */
$observe = static function (array $profile, array $options, array $batch, ?\Closure $between = null): array {
    $server = new FakeSmtpServer($profile);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer] = MailerHarness::mailer($connector, $clock, $options + ['logger' => null]);
    $sends = [];
    $single = [];
    foreach ($batch as $n => $to) {
        if ($n > 0 && $between !== null) {
            $between($server, $clock);
        }
        $e = null;
        try {
            $result = $mailer->send(MailerHarness::message(...$to));
        } catch (SmtpException $e) {
            $result = $e->result;
        } catch (DeliveryUnknownException $e) {
            $result = $e->result;
        }
        $outcomes = [];
        foreach ($result?->recipients ?? [] as $r) {
            $outcomes[$r->address->email] = $r->outcome->name;
        }
        $sends[] = [
            'outcomes' => $outcomes,
            'exception' => match (true) {
                $e instanceof SmtpException => [SmtpException::class, $e->reason->name, $e->outcome->name, $e->scope->name, $e->retrySafe],
                $e !== null => [$e::class],
                default => null,
            },
            'warnings' => \array_map(static fn (string $w): string => \explode(':', $w, 2)[0], $result?->warnings ?? []),
        ];
        // One transaction (no chunks, nothing carried over): then even the exception's details agree.
        $single[] = \max([0, ...\array_map(static fn (RecipientResult $r): int => $r->transaction, $result?->recipients ?? [])]) === 0;
    }
    $mailer->close();
    $server->assertClean();
    // Every delivered copy, by recipient: which transaction carried it may differ between modes.
    $delivered = \array_merge([], ...\array_column($server->messages(), 'to'));
    \sort($delivered);
    return ['sends' => $sends, 'single' => $single, 'delivered' => $delivered, 'writes' => $server->writes()];
};

/** Runs both modes and asserts they agree; returns the pipelined observation. */
$equivalent = static function (array $profile, array $options, array $batch, ?\Closure $between = null) use ($observe): array {
    $piped = $observe($profile, $options + ['pipelining' => true], $batch, $between);
    $serial = $observe($profile, $options + ['pipelining' => false], $batch, $between);
    Assert::same($serial['sends'], $piped['sends'], 'every recipient\'s outcome, the exception and the warnings');
    Assert::same($serial['delivered'], $piped['delivered'], 'what the server delivered');
    Assert::same([], \array_filter($serial['writes'], static fn (int $n): bool => $n !== 1), 'serial mode: one command per write');
    return $piped;
};

$five = ['r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'];
$three = ['r1@example.test', 'r2@example.test', 'r3@example.test'];

$scenarios = [
    'everyone accepted' => [[], [], [$five]],
    'per-recipient rules: 550, 450, 251, 552 5.2.2, 553' => [['rcpt' => ['r1@example.test' => '550 5.1.1 no such user',
        'r2@example.test' => '450 4.2.1 busy', 'r3@example.test' => '251 2.1.5 will forward', 'r4@example.test' => '552 5.2.2 full',
        'r5@example.test' => '553 5.1.3 bad address']], [], [$five]],
    '452 after two, carried over' => [['rcptLimit' => 2], [], [$five]],
    '452, then 550 for the rest of the group' => [['rcptLimit' => 2, 'afterLimit' => '550 5.5.3 too many'], [], [$five]],
    '552 5.5.3 as the limit reply' => [['rcptLimit' => 1, 'rcptLimitReply' => '552 5.5.3 too many recipients'], [], [$five]],
    'a 452 to the first RCPT' => [['rcpt' => ['r1@example.test' => '452 4.2.2 over quota']], [], [$five]],
    'a 452 in the middle, the later 250s' => [['rcpt' => ['r3@example.test' => '452 4.5.3 enough']], [], [$five]],
    'a limit before any acceptance, for everyone' => [['rcptLimit' => 0], [], [$three]],
    'LIMITS RCPTMAX=2' => [['limits' => ['RCPTMAX' => 2]], [], [$five]],
    'maxRecipients 2' => [[], ['maxRecipients' => 2], [$five]],
    'RCPTMAX=2 with a 452 after one' => [['limits' => ['RCPTMAX' => 2], 'rcptLimit' => 1], [], [$five]],
    'MAILMAX=2 over three sends' => [['limits' => ['MAILMAX' => 2]], [], [$three, $three, $three]],
    'MAILMAX=1, RCPTMAX=1 within one send' => [['limits' => ['MAILMAX' => 1, 'RCPTMAX' => 1]], [], [$three]],
    'the per-connection limit (452 to MAIL after one message)' => [['mailLimit' => 1], [], [$three, $three, $three]],
    'the per-connection limit within one send' => [['mailLimit' => 1], ['maxRecipients' => 1], [$three]],
    '421 after one message' => [['closeAfter' => 1], [], [$three, $three]],
    'MAIL refused' => [['hooks' => ['mail' => static fn (): string => '550 5.7.1 sender blocked']], [], [$three]],
    'MAIL deferred' => [['hooks' => ['mail' => static fn (): string => '451 4.3.0 later']], ['maxRecipients' => 2], [$three]],
    'no recipient accepted' => [['hooks' => ['rcpt' => static fn (): string => '550 5.1.1 nobody']], [], [$three]],
    'DATA refused' => [['dataReply' => '554 5.7.1 not today'], ['maxRecipients' => 2], [$three]],
    'the final reply defers' => [['hooks' => ['final' => static fn (): string => '451 4.3.0 queue full']], [], [$three]],
    'the final reply refuses, 452 after one' => [['rcptLimit' => 1, 'hooks' => ['final' => static fn (): string => '554 5.7.1 spam']], [], [$three]],
    'allOrNothing with a 550' => [['rcpt' => ['r2@example.test' => '550 5.1.1 no']], ['allOrNothing' => true], [$three]],
    'allOrNothing with a limit' => [['rcptLimit' => 2], ['allOrNothing' => true], [$three]],
    'over the SIZE limit' => [['sizeLimit' => 100], [], [$three]],
];

dataset('equivalence (Mailer): pipelined and serial agree on every outcome, exception and delivery', $scenarios,
    function (array $profile, array $options, array $batch) use ($equivalent): void {
        $piped = $equivalent($profile, $options, $batch);
        if (!\str_contains(Runner::currentTest(), 'SIZE')) {
            Assert::true(\max($piped['writes']) > 1, 'pipelined mode really grouped commands');
        }
    });

test('equivalence (Mailer): an idle EOF or 421 between sends uses the one reconnect in both modes', function () use ($equivalent, $three): void {
    foreach (['' => 'EOF', "421 4.4.2 idle timeout\r\n" => '421'] as $lastWords => $name) {
        $between = static function (FakeSmtpServer $server, FixedClock $clock) use ($lastWords): void {
            $server->hangUp($lastWords);
            $clock->advance(5.0);
        };
        $piped = $equivalent([], [], [$three, $three], $between);
        Assert::count(6, $piped['delivered'], "{$name}: both messages to all three");
    }
});

test('equivalence (Mailer): a UTF-8 recipient without SMTPUTF8 and 8BITMIME fails the same way, nothing written', function () use ($equivalent): void {
    $profile = ['extensions' => ['PIPELINING', 'SMTPUTF8', 'ENHANCEDSTATUSCODES']];
    $piped = $equivalent($profile, [], [['jösé@example.test', 'r2@example.test']]);
    Assert::same([SmtpException::class, 'Capability', 'Permanent', 'Transaction', false], $piped['sends'][0]['exception']);
    Assert::same([], $piped['delivered']);
});

test('equivalence (Mailer) (property): random replies, limits and chunking never make the two modes differ (research item 140)', function () use ($observe): void {
    $replies = ['250 2.1.5 ok', '251 2.1.5 will forward', '450 4.2.1 busy', '452 4.2.2 over quota', '452 4.5.3 too many',
        '550 5.1.1 unknown user', '551 5.1.6 moved', '552 5.2.2 mailbox full', '552 5.5.3 too many', '552 too many', '553 5.1.3 bad'];
    Prop::forAll(static function (Prop $p) use ($replies): array {
        $n = $p->int(1, 9);
        $rules = [];
        for ($i = 1; $i <= $n; $i++) {
            if ($p->chance(40)) {
                $rules["r{$i}@example.test"] = $p->pick($replies);
            }
        }
        $profile = ['rcpt' => $rules];
        if ($p->chance(35)) {
            $profile['rcptLimit'] = $p->int(0, 3);
            if ($profile['rcptLimit'] > 0 && $p->chance(50)) {
                // The rest of a pipelined group after a real limit reply (research item 165). Its
                // answer depends on how the client grouped its writes, so it is never a 2yz, and
                // never follows a "limit" at the first recipient, which is no limit at all.
                $profile['afterLimit'] = $p->pick(['550 5.5.3 too many', '450 4.5.3 later']);
            }
        }
        if ($p->chance(25)) {
            $profile['limits'] = ['RCPTMAX' => $p->int(1, 4)];
        }
        $final = $p->chance(15) ? $p->pick(['451 4.3.0 later', '554 5.7.1 spam']) : null;
        $data = $p->chance(10) ? $p->pick(['451 4.3.0 later', '554 5.7.1 no']) : null;
        if ($final !== null) {
            $profile['hooks'] = ['final' => static fn (): string => $final];
        }
        if ($data !== null) {
            $profile['dataReply'] = $data;
        }
        return ['n' => $n, 'profile' => $profile, 'maxRecipients' => $p->int(1, 6), 'allOrNothing' => $p->chance(10)];
    }, static function (array $case) use ($observe): bool {
        $to = [];
        for ($i = 1; $i <= $case['n']; $i++) {
            $to[] = "r{$i}@example.test";
        }
        $options = ['maxRecipients' => $case['allOrNothing'] ? 10 : $case['maxRecipients'], 'allOrNothing' => $case['allOrNothing']];
        $piped = $observe($case['profile'], $options + ['pipelining' => true], [$to]);
        $serial = $observe($case['profile'], $options + ['pipelining' => false], [$to]);
        foreach ($serial['sends'] as $k => $send) {
            $other = $piped['sends'][$k];
            Assert::same($send['outcomes'], $other['outcomes'], 'every recipient\'s outcome');
            Assert::same($send['warnings'], $other['warnings']);
            Assert::same($send['exception'][0] ?? null, $other['exception'][0] ?? null, 'returned, SmtpException or Unknown');
            if ($serial['single'][$k] && $piped['single'][$k]) {
                // Over several transactions the exception is the last one's, and the modes may
                // split the recipients differently after a limit reply (§3.7): only the per-recipient
                // results are promised there.
                Assert::same($send['exception'], $other['exception'], 'Reason, Outcome, scope and retrySafe');
            }
        }
        Assert::same($serial['delivered'], $piped['delivered']);
        return true;
    }, 250);
});

test('equivalence (Mailer): the recipients of a limit reply are carried, never rejected, in either mode (research item 165)', function (): void {
    foreach ([true, false] as $pipelined) {
        $server = new FakeSmtpServer(['rcptLimit' => 2, 'afterLimit' => '550 5.5.3 too many']);
        [$connector, $clock] = MailerHarness::served($server);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test'));
        Assert::true($result->ok());
        Assert::same([0, 0, 1, 1], \array_map(static fn (RecipientResult $r): int => $r->transaction, $result->recipients));
        Assert::count(2, $result->replies, 'two transactions');
        $server->assertClean();
    }
});
