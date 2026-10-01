<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\TehsmtpException;

/*
 * I7 (§8.1, S2, X5): every outcome is Success, Transient, Permanent or Unknown; Unknown ("possibly
 * delivered": a timeout, EOF or protocol error after "." was sent) is DeliveryUnknownException, a
 * SIBLING of SmtpException, so `catch (SmtpException)` can never retry it; the library itself
 * never retries it either.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

/** What comes after ".": each makes the outcome Unknown. */
$afterDot = [
    'a timeout' => [['!timeout'], Reason::Timeout],
    'EOF' => [['!eof'], Reason::ConnectionLost],
    'a connection error' => [['!read-error fread(): An existing connection was forcibly closed by the remote host'], Reason::ConnectionLost],
    'a malformed final reply' => [['S: 2x0 queued'], Reason::Protocol],
    'a final reply with mixed codes' => [['S: 250-ok', 'S: 550 no'], Reason::Protocol],
];

$cases = [];
foreach ($afterDot as $name => $case) {
    foreach ($modes as $mode => [$pipelined]) {
        $cases["{$name}, {$mode}"] = [...$case, $pipelined];
    }
}

dataset('unknown: after "." is DeliveryUnknownException, never an SmtpException; recipients Unknown; nothing retried', $cases,
    function (array $tail, Reason $cause, bool $pipelined): void {
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined,
            MailerHarness::accepted('bob@example.test', 'carol@example.test')), 'C: DATA', 'S: 354 go', '!body', 'C: .', ...$tail]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $caught = null;
        try {
            $mailer->send(MailerHarness::message('bob@example.test', 'carol@example.test'));
        } catch (SmtpException $e) {
            Assert::fail('catch (SmtpException) caught a possibly delivered message: ' . $e->getMessage());
        } catch (DeliveryUnknownException $e) {
            $caught = $e;
        }
        Assert::instanceOf(DeliveryUnknownException::class, $caught);
        Assert::false($caught instanceof SmtpException);
        Assert::instanceOf(TehsmtpException::class, $caught);
        Assert::same([Stage::Final, Scope::Transaction, '.'], [$caught->stage, $caught->scope, $caught->command]);
        Assert::same($cause, $caught->getPrevious()->reason);
        Assert::contains('may have been delivered', $caught->getMessage());
        foreach ($caught->result->recipients as $r) {
            Assert::same([Outcome::Unknown, null, false, 0], [$r->outcome, $r->reply, $r->cascaded, $r->transaction]);
        }
        Assert::count(2, $caught->result->unknown());
        Assert::same([], $caught->result->replies);
        Assert::true(\count($caught->transcript) > 0);
        Assert::contains('C: .', \implode("\n", $caught->transcript));
        Assert::instanceOf(DeliveryUnknownException::class, \unserialize(\serialize($caught)));
        Assert::count(1, $connector->calls(), 'never reconnected or re-sent');
        $connector->assertDone();
    });

test('unknown: `catch (TehsmtpException)` sees both; a generic retry loop over SmtpException cannot re-send an Unknown', function (): void {
    $attempts = 0;
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', 'C: .', '!eof']);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $final = null;
    try {
        for ($i = 0; $i < 3; $i++) {
            try {
                $attempts++;
                $mailer->send(MailerHarness::message());
                break;
            } catch (SmtpException $e) {
                continue;   // the naive retry loop X5 warns about
            }
        }
    } catch (TehsmtpException $e) {
        $final = $e;
    }
    Assert::same(1, $attempts);
    Assert::instanceOf(DeliveryUnknownException::class, $final);
    $connector->assertDone();
});

dataset('unknown: it wins over a partial success: earlier chunks delivered are in the Result, the rest never attempted (§8.1)', $modes,
    function (bool $pipelined): void {
        $chunk = static fn (string $rcpt): array => MailerHarness::tx($pipelined, [['MAIL FROM:<ann@example.test>', '250 ok'],
            ["RCPT TO:<{$rcpt}>", '250 ok']]);
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...$chunk('r1@example.test'), ...MailerHarness::data(),
            ...$chunk('r2@example.test'), 'C: DATA', 'S: 354 go', '!body', 'C: .', '!eof']);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined, 'maxRecipients' => 1]);
        $e = Assert::throws(DeliveryUnknownException::class, fn () => $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test',
            'r3@example.test')));
        Assert::same(['Success', 'Unknown', 'Transient'], \array_map(static fn ($r): string => $r->outcome->name, $e->result->recipients));
        Assert::same([0, 1, -1], \array_map(static fn ($r): int => $r->transaction, $e->result->recipients));
        Assert::count(1, $e->result->replies, 'the final reply of the delivered chunk');
        $connector->assertDone();
    });

test('unknown: the Broken connection is replaced at the next send; the library does not re-send the message by itself', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', 'C: .', '!timeout'],
        [...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted('carol@example.test')), ...MailerHarness::data(),
            ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    Assert::throws(DeliveryUnknownException::class, fn () => $mailer->send(MailerHarness::message()));
    Assert::true($mailer->send(MailerHarness::message('carol@example.test'))->ok());
    Assert::count(1, $connector->streams()[1]->bodies(), 'the second connection carried only the second message');
    $mailer->close();
    $connector->assertDone();
});
