<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Result;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/*
 * Transactions through the Mailer (§3.7, §3.8, §8.1, §8.2): the reply that decides each recipient,
 * the return-or-throw contract, the 452/552 limit rules and the carry-over, chunking by
 * maxRecipients and RCPTMAX, MAILMAX, the reuse check (quiescence probe, RSET after idle, QUIT
 * after maxIdle), the single transparent reconnect and the per-connection limit. Scripted flows
 * pin the exact bytes; FakeSmtpServer flows pin the behaviour. Each runs pipelined and serial.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];
const DELIVERY_THREE = ['bob@example.test', 'bad@example.test', 'busy@example.test'];

/** Recipient outcomes by address, for compact assertions. */
$outcomes = static function (Result $result): array {
    $out = [];
    foreach ($result->recipients as $r) {
        $out[$r->address->email] = $r->outcome->name;
    }
    return $out;
};

/** A Mailer over a FakeSmtpServer; returns [mailer, server, log, clock]. */
$serve = static function (array $profile = [], array $options = []): array {
    $server = new FakeSmtpServer($profile);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, $options);
    return [$mailer, $server, $log, $clock];
};

dataset('delivery: MAIL 550 decides for every recipient (cascaded, the 503s ignored); serial sends no RCPT (P16)', $modes,
    function (bool $pipelined): void {
        $envelope = $pipelined
            ? MailerHarness::tx(true, [['MAIL FROM:<ann@example.test>', '550 5.7.1 sender blocked'], ['RCPT TO:<bob@example.test>',
                '503 5.5.1 need MAIL'], ['RCPT TO:<carol@example.test>', '503 5.5.1 need MAIL']])
            : MailerHarness::tx(false, [['MAIL FROM:<ann@example.test>', '550 5.7.1 sender blocked']]);
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...$envelope, 'C: RSET', 'S: 250 ok', ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message('bob@example.test', 'carol@example.test')),
            Reason::Rejected);
        Assert::same([Outcome::Permanent, Stage::Mail, Scope::Transaction, 'MAIL FROM:<ann@example.test>'],
            [$e->outcome, $e->stage, $e->scope, $e->command]);
        Assert::true($e->connectionUsable, 'RSET returned 250');
        foreach ($e->result->recipients as $r) {
            Assert::same([Outcome::Permanent, '550 5.7.1 sender blocked', true, 0], [$r->outcome, (string) $r->reply, $r->cascaded, $r->transaction]);
        }
        $mailer->close();
        $connector->assertDone();
    });

dataset('delivery: RCPT replies decide per recipient; a partial success is a Result, never a boolean (§8.1, §8.2)', $modes,
    function (bool $pipelined) use ($outcomes): void {
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, [
            ['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<bob@example.test>', '250 ok'],
            ['RCPT TO:<bad@example.test>', '550 5.1.1 no such user'], ['RCPT TO:<busy@example.test>', '450 4.2.1 mailbox busy']]),
            ...MailerHarness::data('250 2.0.0 queued as Q1'), ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message(...DELIVERY_THREE));
        Assert::same(['bob@example.test' => 'Success', 'bad@example.test' => 'Permanent', 'busy@example.test' => 'Transient'], $outcomes($result));
        Assert::false($result->ok());
        Assert::same(['250 2.0.0 queued as Q1', '550 5.1.1 no such user', '450 4.2.1 mailbox busy'],
            \array_map(static fn ($r): string => (string) $r->reply, $result->recipients));
        Assert::same(['bob@example.test'], \array_map(static fn ($r): string => $r->address->email, $result->accepted()));
        Assert::same('550 5.1.1 no such user', (string) $result->for('bad@example.test')->reply);
        Assert::same(null, $result->for('nobody@example.test'));
        $mailer->close();
        $connector->assertDone();
    });

dataset('delivery: no recipient accepted: RSET, Recipients, scope Recipient, the first refused RCPT as command (§8.3)', [
    'all permanent, pipelined' => [true, ['550 5.1.1 no', '551 5.1.6 moved'], Outcome::Permanent],
    'all permanent, serial' => [false, ['550 5.1.1 no', '551 5.1.6 moved'], Outcome::Permanent],
    'one transient' => [true, ['550 5.1.1 no', '450 4.2.1 busy'], Outcome::Transient],
], function (bool $pipelined, array $replies, Outcome $outcome): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, [
        ['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<bad@example.test>', $replies[0]], ['RCPT TO:<busy@example.test>', $replies[1]]]),
        'C: RSET', 'S: 250 ok', ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message('bad@example.test', 'busy@example.test')),
        Reason::Recipients);
    Assert::same([$outcome, Scope::Recipient, 'RCPT TO:<bad@example.test>', $outcome === Outcome::Transient],
        [$e->outcome, $e->scope, $e->command, $e->retrySafe]);
    Assert::same(2, \count($e->result->recipients));
    $mailer->close();
    $connector->assertDone();
});

dataset('delivery: 552 on RCPT: 5.2.2 is Permanent for that recipient; 5.5.3 and a bare 552 are limit replies, carried (§3.7, P23)', [
    '552 5.2.2, pipelined' => [true, '552 5.2.2 mailbox full', false],
    '552 5.2.2, serial' => [false, '552 5.2.2 mailbox full', false],
    '552 5.5.3, pipelined' => [true, '552 5.5.3 too many recipients', true],
    '552 5.5.3, serial' => [false, '552 5.5.3 too many recipients', true],
    'bare 552, pipelined' => [true, '552 too many recipients', true],
    'bare 552, serial' => [false, '552 too many recipients', true],
], function (bool $pipelined, string $reply, bool $limit) use ($outcomes): void {
    $first = [['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<r1@example.test>', '250 ok'], ['RCPT TO:<r2@example.test>', $reply]];
    if ($pipelined || !$limit) {
        $first[] = ['RCPT TO:<r3@example.test>', '250 ok'];   // pipelined: already in the group; no limit: sent anyway
    }
    $script = [...MailerHarness::setup(), ...MailerHarness::tx($pipelined, $first), ...MailerHarness::data()];
    if ($limit) {
        // The carried recipients go in a second transaction on the same connection (§3.8).
        $again = [['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<r2@example.test>', '250 ok']];
        if (!$pipelined) {
            $again[] = ['RCPT TO:<r3@example.test>', '250 ok'];
        }
        \array_push($script, ...MailerHarness::tx($pipelined, $again), ...MailerHarness::data());
    }
    [$connector, $clock] = MailerHarness::scripted([...$script, ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'));
    Assert::same(['r1@example.test' => 'Success', 'r2@example.test' => $limit ? 'Success' : 'Permanent', 'r3@example.test' => 'Success'],
        $outcomes($result));
    Assert::same($limit ? 1 : 0, $result->for('r2@example.test')->transaction);
    $mailer->close();
    $connector->assertDone();
});

dataset('delivery: DATA or final reply negative: by code; DATA cascades, the final reply does not (§8.2)', [
    'DATA 554' => [['C: DATA', 'S: 554 5.7.1 not today', 'C: RSET', 'S: 250 ok'], Stage::Data, Outcome::Permanent, true, 'DATA'],
    'DATA 451' => [['C: DATA', 'S: 451 4.3.0 later', 'C: RSET', 'S: 250 ok'], Stage::Data, Outcome::Transient, true, 'DATA'],
    'final 552' => [MailerHarness::data('552 5.3.4 too big'), Stage::Final, Outcome::Permanent, false, '.'],
    'final 451' => [MailerHarness::data('451 4.3.0 queue full'), Stage::Final, Outcome::Transient, false, '.'],
], function (array $tail, Stage $stage, Outcome $outcome, bool $cascaded, string $command): void {
    foreach ([true, false] as $pipelined) {
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
            ...$tail, ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Rejected);
        Assert::same([$stage, $outcome, Scope::Transaction, $command, true], [$e->stage, $e->outcome, $e->scope, $e->command, $e->connectionUsable]);
        $r = $e->result->recipients[0];
        Assert::same([$outcome, $cascaded, (string) $e->reply], [$r->outcome, $r->cascaded, (string) $r->reply]);
        Assert::same($stage === Stage::Final ? [(string) $e->reply] : [], \array_map('strval', $e->result->replies));
        $mailer->close();
        $connector->assertDone();
    }
});

dataset('delivery: a 421 after MAIL got 250 breaks the session; nothing is retried (D20)', $modes, function (bool $pipelined): void {
    $pairs = [['MAIL FROM:<ann@example.test>', '250 ok'], ['RCPT TO:<bob@example.test>', '421 4.3.2 shutting down']];
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, $pairs)]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Rejected);
    Assert::same([Outcome::Transient, Scope::Session, false], [$e->outcome, $e->scope, $e->connectionUsable]);
    Assert::same('421 4.3.2 shutting down', (string) $e->result->recipients[0]->reply);
    $connector->assertDone();
});

dataset('delivery: EOF before MAIL got 250 uses the single reconnect; the message goes once (§3.8, D20)', $modes,
    function (bool $pipelined): void {
        $lost = $pipelined ? ['C* MAIL FROM:<ann@example.test> ⏎ RCPT TO:<bob@example.test>', '!eof']
            : ['C: MAIL FROM:<ann@example.test>', '!eof'];
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...$lost],
            [...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()), ...MailerHarness::data(),
                ...MailerHarness::quit()]);
        [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message());
        Assert::true($result->ok());
        Assert::contains('*  reconnect (connection lost)', MailerHarness::logText($log));
        Assert::count(1, \array_merge(...\array_map(static fn (ScriptedStream $s): array => $s->bodies(), $connector->streams())));
        $mailer->close();
        $connector->assertDone();
    });

test('delivery: EOF again after the reconnect: ConnectionLost, Transient, retrySafe; no third connection', function (): void {
    $lost = [...MailerHarness::setup(), 'C* MAIL FROM:<ann@example.test> ⏎ RCPT TO:<bob@example.test>', '!eof'];
    [$connector, $clock] = MailerHarness::scripted($lost, $lost);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::ConnectionLost);
    Assert::same([Outcome::Transient, true], [$e->outcome, $e->retrySafe]);
    Assert::same([Outcome::Transient, '451 4.4.2 connection lost', true], [$e->result->recipients[0]->outcome,
        (string) $e->result->recipients[0]->reply, $e->result->recipients[0]->reply->local]);
    Assert::count(2, $connector->calls());
    $connector->assertDone();
});

dataset('delivery: a connection lost after MAIL got 250 is never retried: Transient with the Result (D20)', $modes, function (bool $pipelined): void {
    $script = $pipelined
        ? ['C* MAIL FROM:<ann@example.test> ⏎ RCPT TO:<bob@example.test>', 'S: 250 ok', '!eof']
        : ['C: MAIL FROM:<ann@example.test>', 'S: 250 ok', 'C: RCPT TO:<bob@example.test>', '!eof'];
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...$script]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::ConnectionLost);
    Assert::same(Outcome::Transient, $e->result->recipients[0]->outcome);
    Assert::count(1, $connector->calls());
    $connector->assertDone();
});

dataset('delivery: a timeout after "." is DeliveryUnknownException with the earlier chunks delivered (§8.1, X5)', $modes,
    function (bool $pipelined) use ($outcomes): void {
        $chunk = static fn (string $rcpt): array => MailerHarness::tx($pipelined, [['MAIL FROM:<ann@example.test>', '250 ok'],
            ["RCPT TO:<{$rcpt}>", '250 ok']]);
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...$chunk('r1@example.test'), ...MailerHarness::data(),
            ...$chunk('r2@example.test'), 'C: DATA', 'S: 354 go', '!body', 'C: .', '!timeout']);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined, 'maxRecipients' => 1]);
        try {
            $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'));
            Assert::fail('no exception');
        } catch (DeliveryUnknownException $e) {
            Assert::same(['r1@example.test' => 'Success', 'r2@example.test' => 'Unknown', 'r3@example.test' => 'Transient'], $outcomes($e->result));
            Assert::same([Stage::Final, Scope::Transaction, '.'], [$e->stage, $e->scope, $e->command]);
            Assert::same([0, 1, -1], \array_map(static fn ($r): int => $r->transaction, $e->result->recipients));
            Assert::instanceOf(SmtpException::class, $e->getPrevious());
            Assert::same(Reason::Timeout, $e->getPrevious()->reason);
        }
        $connector->assertDone();
    });

dataset('delivery: RCPTMAX=2 with five recipients: transactions of 2, 2 and 1 on one connection (§3.8, RFC 9422)', $modes,
    function (bool $pipelined) use ($serve): void {
        [$mailer, $server] = $serve(['limits' => ['RCPTMAX' => 2]], ['pipelining' => $pipelined]);
        $five = ['r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'];
        $result = $mailer->send(MailerHarness::message(...$five));
        Assert::true($result->ok());
        Assert::same([2, 2, 1], \array_map(static fn (array $m): int => \count($m['to']), $server->messages()));
        Assert::same([0, 0, 1, 1, 2], \array_map(static fn ($r): int => $r->transaction, $result->recipients));
        Assert::count(3, $result->replies);
        Assert::same(1, $server->connections());
        $server->assertClean();
    });

test('delivery: maxRecipients chunks the same way without LIMITS', function () use ($serve): void {
    [$mailer, $server] = $serve([], ['maxRecipients' => 2]);
    $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'));
    Assert::same([2, 1], \array_map(static fn (array $m): int => \count($m['to']), $server->messages()));
    $server->assertClean();
});

dataset('delivery: MAILMAX=2: QUIT and a new connection before the third transaction (§3.8)', $modes, function (bool $pipelined) use ($serve): void {
    [$mailer, $server, $log] = $serve(['limits' => ['MAILMAX' => 2]], ['pipelining' => $pipelined]);
    foreach ([1, 2, 3] as $n) {
        $mailer->send(MailerHarness::message());
    }
    Assert::same([1, 1, 2], \array_column($server->messages(), 'connection'));
    Assert::contains('*  reconnect (MAILMAX 2 reached)', MailerHarness::logText($log));
    Assert::same('QUIT', \array_column($server->commands(), 'line')[\count(\array_filter($server->commands(),
        static fn (array $c): bool => $c['connection'] === 1)) - 1]);

    // Within one send too: RCPTMAX=1 and MAILMAX=2 with three recipients.
    [$mailer, $server] = $serve(['limits' => ['RCPTMAX' => 1, 'MAILMAX' => 2]], ['pipelining' => $pipelined]);
    Assert::true($mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'))->ok());
    Assert::same([1, 1, 2], \array_column($server->messages(), 'connection'));
    $server->assertClean();
});

dataset('delivery: 452 then 550 for the rest of the group: carried and delivered (§3.7, research item 165)', $modes,
    function (bool $pipelined) use ($serve, $outcomes): void {
        [$mailer, $server] = $serve(['rcptLimit' => 2, 'afterLimit' => '550 5.5.3 too many recipients'], ['pipelining' => $pipelined]);
        $five = ['r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'];
        $result = $mailer->send(MailerHarness::message(...$five));
        Assert::same(\array_fill_keys($five, 'Success'), $outcomes($result));
        Assert::same([['r1@example.test', 'r2@example.test'], ['r3@example.test', 'r4@example.test'], ['r5@example.test']],
            \array_column($server->messages(), 'to'));
        $server->assertClean();
    });

dataset('delivery: limit replies before any acceptance are no limit: each recipient Transient by its own reply, one transaction (X10)', $modes,
    function (bool $pipelined) use ($serve, $outcomes): void {
        [$mailer, $server] = $serve(['rcptLimit' => 0], ['pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test')),
            Reason::Recipients);
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::same(['r1@example.test' => 'Transient', 'r2@example.test' => 'Transient'], $outcomes($e->result));
        foreach ($e->result->recipients as $r) {
            Assert::same(['452 4.5.3 Too many recipients', 0], [(string) $r->reply, $r->transaction]);
        }
        Assert::count(1, \array_filter($server->commands(), static fn (array $c): bool => \str_starts_with($c['line'], 'MAIL ')),
            'one transaction only: nothing was carried over, so nothing can loop');
        Assert::count(2, \array_filter($server->commands(), static fn (array $c): bool => \str_starts_with($c['line'], 'RCPT ')),
            'serial mode too sends the RCPT after the first 452');
        $server->assertClean();
    });

dataset('delivery: a 452 to the first RCPT does not hold back the others; both modes deliver them (research item 140)', $modes,
    function (bool $pipelined) use ($serve, $outcomes): void {
        [$mailer, $server] = $serve(['rcpt' => ['r1@example.test' => '452 4.2.2 mailbox busy']], ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'));
        Assert::same(['r1@example.test' => 'Transient', 'r2@example.test' => 'Success', 'r3@example.test' => 'Success'], $outcomes($result));
        Assert::same('452 4.2.2 mailbox busy', (string) $result->for('r1@example.test')->reply);
        Assert::same([['r2@example.test', 'r3@example.test']], \array_column($server->messages(), 'to'));
        $server->assertClean();
    });

dataset('delivery: allOrNothing: any refused or deferred recipient means RSET and Recipients, nothing sent (§8.1, D18)', [
    'a 550' => [['rcpt' => ['bad@example.test' => '550 5.1.1 no']], Outcome::Permanent],
    'a 452 limit' => [['rcptLimit' => 1], Outcome::Transient],
], function (array $profile, Outcome $outcome) use ($serve): void {
    foreach ([true, false] as $pipelined) {
        [$mailer, $server] = $serve($profile, ['allOrNothing' => true, 'pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message('ok@example.test', 'bad@example.test')),
            Reason::Recipients);
        Assert::same([$outcome, Scope::Recipient, true], [$e->outcome, $e->scope, $e->connectionUsable]);
        Assert::same([], $server->messages());
        Assert::contains('RSET', \array_column($server->commands(), 'line'));
        Assert::count(1, \array_filter($server->commands(), static fn (array $c): bool => \str_starts_with($c['line'], 'MAIL ')),
            'allOrNothing never carries over');
        $server->assertClean();
    }
});

dataset('delivery: 452 to a batch\'s second MAIL: QUIT, reconnect, success (the per-connection limit, §3.8, research item 204)', $modes,
    function (bool $pipelined) use ($serve): void {
        [$mailer, $server, $log] = $serve(['mailLimit' => 1], ['pipelining' => $pipelined]);
        $mailer->send(MailerHarness::message());
        $result = $mailer->send(MailerHarness::message());
        Assert::true($result->ok());
        Assert::same([1, 2], \array_column($server->messages(), 'connection'));
        Assert::contains('*  reconnect (per-connection limit)', MailerHarness::logText($log));
        $first = \array_values(\array_filter($server->commands(), static fn (array $c): bool => $c['connection'] === 1));
        Assert::same('QUIT', \end($first)['line']);
        Assert::notContains('RSET', \array_column($first, 'line'), 'no RSET after the per-connection limit');
        Assert::same([], \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'per-connection-limit')));
        $server->assertClean();
    });

dataset('delivery: 452 again on the fresh connection: Transient with warning per-connection-limit (§3.8)', $modes,
    function (bool $pipelined) use ($serve): void {
        $hook = static fn (array $ctx): ?string => $ctx['connection'] >= 2 || $ctx['messages'] >= 1 ? '452 4.5.3 no more today' : null;
        [$mailer, $server] = $serve(['hooks' => ['mail' => $hook]], ['pipelining' => $pipelined]);
        $mailer->send(MailerHarness::message());
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Rejected);
        Assert::same([Outcome::Transient, Stage::Mail], [$e->outcome, $e->stage]);
        $warning = \array_values(\array_filter($e->result->warnings, static fn (string $w): bool => \str_starts_with($w, 'per-connection-limit: ')));
        Assert::count(1, $warning);
        Assert::same($e->result->warnings, $e->details['warnings']);
        Assert::same(2, $server->connections(), 'the single reconnect only');
        $server->assertClean();
    });

dataset('delivery: the per-connection limit again within one send after its reconnect: the rest is Transient, warned (§3.8)', $modes,
    function (bool $pipelined) use ($serve, $outcomes): void {
        // One message per connection, one recipient per transaction: r1 goes on the first
        // connection, r2 after the single reconnect, and r3 meets the limit with no reconnect left.
        [$mailer, $server, $log] = $serve(['mailLimit' => 1], ['pipelining' => $pipelined, 'maxRecipients' => 1]);
        $result = $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test'));
        Assert::same(['r1@example.test' => 'Success', 'r2@example.test' => 'Success', 'r3@example.test' => 'Transient'], $outcomes($result));
        Assert::same('452 4.5.3 Too many messages on this connection', (string) $result->for('r3@example.test')->reply);
        Assert::count(1, \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'per-connection-limit: ')));
        Assert::same(2, $server->connections());
        Assert::count(1, \array_filter($log->getArrayCopy(), static fn (string $l): bool => $l === '*  reconnect (per-connection limit)'));
        $server->assertClean();
    });

dataset('delivery: the reuse check: idle EOF or an unsolicited 421 uses one reconnect; nothing is sent twice (§3.8)', [
    'EOF, pipelined' => ['', true], 'EOF, serial' => ['', false], '421, pipelined' => ["421 4.4.2 idle timeout\r\n", true],
], function (string $lastWords, bool $pipelined) use ($serve): void {
    [$mailer, $server, $log, $clock] = $serve([], ['pipelining' => $pipelined]);
    $mailer->send(MailerHarness::message());
    $server->hangUp($lastWords);
    $clock->advance(5.0);
    Assert::true($mailer->send(MailerHarness::message())->ok());
    Assert::count(2, $server->messages());
    Assert::same(2, $server->connections());
    Assert::contains('*  reconnect (idle EOF)', MailerHarness::logText($log));
    $server->assertClean();
});

test('delivery: the reuse check: RSET after idleProbe seconds; QUIT and a new connection after maxIdle (§3.8)', function () use ($serve): void {
    [$mailer, $server, , $clock] = $serve();
    $mailer->send(MailerHarness::message());
    $clock->advance(31.0);
    $mailer->send(MailerHarness::message());
    $lines = \array_column($server->commands(), 'line');
    Assert::same('RSET', $lines[\array_search('RSET', $lines, true)]);
    Assert::true(\array_search('RSET', $lines, true) < \count($lines) - 1);
    Assert::same(1, $server->connections());
    $clock->advance(241.0);
    $mailer->send(MailerHarness::message());
    Assert::same(2, $server->connections());
    Assert::count(1, \array_keys(\array_column($server->commands(), 'line'), 'RSET'), 'no RSET before a planned reconnect');
    $server->assertClean();
});

test('delivery: RSET refused during the reuse check is Protocol: the send fails without a transparent reconnect', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        ...MailerHarness::data(), 'C: RSET', 'S: 502 5.5.1 no RSET here']);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $mailer->send(MailerHarness::message());
    $clock->advance(31.0);   // past idleProbe: the reuse check sends RSET
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Protocol);
    Assert::same([Stage::Rset, 'RSET', null], [$e->stage, $e->command, $e->result]);
    Assert::count(1, $connector->calls());
    $connector->assertDone();
});
