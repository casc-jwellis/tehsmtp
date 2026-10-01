<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Outcome;
use Tehsmtp\RecipientResult;
use Tehsmtp\Result;
use Tehsmtp\SmtpException;

/*
 * I8 (§8.1, §8.2): per-recipient results always exist; there is no boolean API. Whatever the
 * server answers, every envelope recipient has exactly one RecipientResult, in envelope order,
 * on the returned Result or on the exception; Success means the server took the message for that
 * recipient; accepted(), rejected(), deferred() and unknown() partition the list.
 */

/** The Result of a send, returned or attached to its exception, and the exception. */
$outcomeOf = static function (\Closure $send): array {
    try {
        return [$send(), null];
    } catch (SmtpException $e) {
        return [$e->result, $e];
    } catch (DeliveryUnknownException $e) {
        return [$e->result, $e];
    }
};

test('partial failure: the Result API: ok(), accepted(), rejected(), deferred(), unknown(), for()', function (): void {
    $address = static fn (string $e): \Tehsmtp\Address => new \Tehsmtp\Address($e);
    $reply = new \Tehsmtp\Reply(550, ['5.1.1 no'], '5.1.1');
    $result = new Result('<id@x.test>', 100, [
        new RecipientResult($address('a@x.test'), Outcome::Success, null, 0, false),
        new RecipientResult($address('b@x.test'), Outcome::Permanent, $reply, 0, false),
        new RecipientResult($address('c@x.test'), Outcome::Transient, null, -1, false),
        new RecipientResult($address('d@x.test'), Outcome::Unknown, null, 1, false),
    ], [], ['x-code: y'], []);
    Assert::false($result->ok());
    $emails = static fn (array $list): array => \array_map(static fn (RecipientResult $r): string => $r->address->email, $list);
    Assert::same(['a@x.test'], $emails($result->accepted()));
    Assert::same(['b@x.test'], $emails($result->rejected()));
    Assert::same(['c@x.test'], $emails($result->deferred()));
    Assert::same(['d@x.test'], $emails($result->unknown()));
    Assert::same($reply, $result->for('b@X.TEST')?->reply, 'the domain is compared lower-cased');
    Assert::same(null, $result->for('B@x.test'), 'the local part is compared exactly (RFC 5321 §2.4)');
    Assert::same(null, $result->for('A@X.TEST'));
    Assert::same($result->recipients[0], $result->for($address('a@x.test')));
    Assert::throws(\Tehsmtp\MessageException::class, fn () => $result->for('a@x.test, b@x.test'));
    Assert::true((new Result('<i@x>', 1, [new RecipientResult($address('a@x.test'), Outcome::Success, null, 0, false)], [], [], []))->ok());
    Assert::instanceOf(Result::class, \unserialize(\serialize($result)), 'a Result travels with its exception');
});

test('partial failure: every exception once RCPT was reached carries a Result with every recipient, in envelope order', function () use ($outcomeOf): void {
    $cases = [
        'MAIL refused' => ['hooks' => ['mail' => static fn (): string => '550 5.7.1 no']],
        'every RCPT refused' => ['hooks' => ['rcpt' => static fn (): string => '550 5.1.1 no']],
        'DATA refused' => ['dataReply' => '554 5.7.1 no'],
        'the final reply refuses' => ['hooks' => ['final' => static fn (): string => '554 5.7.1 spam']],
        'a 421 at RCPT' => ['hooks' => ['rcpt' => static fn (array $c): ?string => $c['accepted'] >= 1 ? '421 4.3.2 bye' : null]],
    ];
    $to = ['r1@example.test', 'r2@example.test', 'r3@example.test'];
    foreach ($cases as $name => $profile) {
        $server = new FakeSmtpServer($profile);
        [$connector, $clock] = MailerHarness::served($server);
        [$mailer] = MailerHarness::mailer($connector, $clock);
        [$result, $e] = $outcomeOf(static fn () => $mailer->send(MailerHarness::message(...$to)));
        Assert::instanceOf(SmtpException::class, $e, $name);
        Assert::same($to, \array_map(static fn (RecipientResult $r): string => $r->address->email, $result->recipients), $name);
        Assert::same([], $result->accepted(), $name);
        $server->assertClean();
    }
});

test('partial failure (property): whatever the replies, limits and chunking, every recipient has one consistent result (I8)', function () use ($outcomeOf): void {
    $replies = ['250 2.1.5 ok', '250 2.1.5 ok', '251 2.1.5 will forward', '450 4.2.1 busy', '550 5.1.1 unknown user', '552 5.2.2 mailbox full',
        '553 5.1.3 bad address', '452 4.5.3 too many', '552 5.5.3 too many'];
    Prop::forAll(static function (Prop $p) use ($replies): array {
        $n = $p->int(1, 9);
        $rules = [];
        for ($i = 1; $i <= $n; $i++) {
            if ($p->chance(50)) {
                $rules["r{$i}@example.test"] = $p->pick($replies);
            }
        }
        return [
            'n' => $n,
            'rules' => $rules,
            'rcptLimit' => $p->chance(30) ? $p->int(1, 3) : null,
            'maxRecipients' => $p->int(1, 5),
            'pipelining' => $p->chance(50),
            'mail' => $p->chance(10) ? $p->pick(['451 4.3.0 later', '550 5.7.1 blocked']) : null,
            'final' => $p->chance(15) ? $p->pick(['451 4.3.0 queue full', '554 5.7.1 rejected']) : null,
        ];
    }, static function (array $case) use ($outcomeOf): bool {
        $mail = $case['mail'];
        $final = $case['final'];
        $profile = ['rcpt' => $case['rules'], 'hooks' => [
            'mail' => static fn (): ?string => $mail, 'final' => static fn (): ?string => $final]];
        if ($case['rcptLimit'] !== null) {
            $profile['rcptLimit'] = $case['rcptLimit'];
        }
        $server = new FakeSmtpServer($profile);
        [$connector, $clock] = MailerHarness::served($server);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['maxRecipients' => $case['maxRecipients'], 'pipelining' => $case['pipelining']]);
        $to = [];
        for ($i = 1; $i <= $case['n']; $i++) {
            $to[] = "r{$i}@example.test";
        }
        [$result, $e] = $outcomeOf(static fn () => $mailer->send(MailerHarness::message(...$to)));
        $server->assertClean();
        Assert::instanceOf(Result::class, $result);
        Assert::same($to, \array_map(static fn (RecipientResult $r): string => $r->address->email, $result->recipients));
        Assert::same($case['n'], \count($result->accepted()) + \count($result->rejected()) + \count($result->deferred())
            + \count($result->unknown()));
        Assert::same([], $result->unknown(), 'nothing is Unknown without a failure after "."');
        $delivered = \array_merge(...\array_map(static fn (array $m): array => $m['to'], $server->messages()) ?: [[]]);
        foreach ($result->recipients as $r) {
            Assert::same(\in_array($r->address->email, $delivered, true), $r->outcome === Outcome::Success, $r->address->email);
            if ($r->outcome === Outcome::Permanent) {
                Assert::true($r->reply !== null && $r->reply->code >= 500, "{$r->address->email}: Permanent needs a 5yz reply");
            }
            if ($r->outcome === Outcome::Transient && $r->reply !== null && $r->reply->code >= 500) {
                // A 5yz is Transient only as a limit reply (552 5.5.3). One that followed a limit
                // reply in a pipelined group was deferred and sent again in the next transaction,
                // where its own reply decided (§3.7, §8.2, research item 165).
                Assert::same('552 5.5.3 too many', (string) $r->reply, "{$r->address->email}: a Transient 5yz is a limit reply");
            }
            if ($r->transaction === -1) {
                Assert::same([Outcome::Transient, null], [$r->outcome, $r->reply], 'never attempted: Transient, no reply');
                continue;
            }
            $rule = $case['rules'][$r->address->email] ?? '250';
            if (!$r->cascaded && $rule[0] !== '2' && $case['rcptLimit'] === null && !\str_contains($rule, '5.5.3')
                && !\str_starts_with($rule, '452')) {
                Assert::same($rule, (string) $r->reply, 'an attempted RCPT that was refused is decided by its own reply');
            }
        }
        Assert::same($result->accepted() !== [], $e === null, 'a Result is returned exactly when some recipient succeeded');
        return true;
    }, 200);
});
