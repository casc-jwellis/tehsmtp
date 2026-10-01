<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Timeouts;

/*
 * I5 (§3.9, P12): a failure in the middle of the body never sends the terminator. After a failed
 * body write the server may already have explained (552, 554), so one reply is read within
 * Timeouts->quit; the session is Broken and the outcome is Permanent for a 5yz explanation, else
 * Transient; never Unknown, since "." was never sent.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

/** A send whose data write fails after 100 bytes, then $after; returns [exception, stream]. */
$failing = static function (bool $pipelined, array $after, array $options = []): array {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', '!write-fail after=100', ...$after]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined] + $options);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()));
    $connector->assertDone();
    return [$e, $connector->streams()[0]];
};

/** No write of the terminator, and the data stopped short. */
$noTerminator = static function (ScriptedStream $io): void {
    Assert::false(\in_array(".\r\n", $io->writes(), true), 'the terminator was never written');
    Assert::same(100, \strlen($io->bodies()[0]));
    Assert::true($io->closed());
};

dataset('body failure: the server explains with 552: Rejected, Permanent, the recipients cascaded with that reply', $modes,
    function (bool $pipelined) use ($failing, $noTerminator): void {
        [$e, $io] = $failing($pipelined, ['S: 552 5.3.4 message too big']);
        Assert::same([Reason::Rejected, Outcome::Permanent, Stage::Body, '[body]', false], [$e->reason, $e->outcome, $e->stage, $e->command,
            $e->retrySafe]);
        $r = $e->result->recipients[0];
        Assert::same([Outcome::Permanent, '552 5.3.4 message too big', true], [$r->outcome, (string) $r->reply, $r->cascaded]);
        $noTerminator($io);
    });

dataset('body failure: no explanation within Timeouts->quit: ConnectionLost, Transient, retrySafe', [
    'a timeout, pipelined' => [true, ['!timeout']], 'a timeout, serial' => [false, ['!timeout']], 'EOF' => [true, ['!eof']],
], function (bool $pipelined, array $after) use ($failing, $noTerminator): void {
    [$e, $io] = $failing($pipelined, $after, ['timeouts' => new Timeouts(quit: 7.0)]);
    Assert::same([Reason::ConnectionLost, Outcome::Transient, Stage::Body, true], [$e->reason, $e->outcome, $e->stage, $e->retrySafe]);
    Assert::same([Outcome::Transient, true], [$e->result->recipients[0]->outcome, $e->result->recipients[0]->cascaded]);
    $reads = $io->reads();
    Assert::same(7.0, \round($reads[\count($reads) - 1][1], 1), 'the explanation is awaited for Timeouts->quit');
    $noTerminator($io);
});

dataset('body failure: a write timeout mid-body: Timeout, Transient; no terminator', $modes, function (bool $pipelined): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!write-timeout', '!timeout']);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Timeout);
    Assert::same([Outcome::Transient, Stage::Body], [$e->outcome, $e->stage]);
    Assert::false(\in_array(".\r\n", $connector->streams()[0]->writes(), true));
    $connector->assertDone();
});

test('body failure: Timeouts->bodyTotal bounds the whole body; the overrun is at most one slice (§3.10)', function (): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', '!timeout']);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['timeouts' => new Timeouts(bodyTotal: 0.0015)]);
    $message = MailerHarness::message()->text(\str_repeat("a long line of text\r\n", 5000));   // about 100 KB: several slices
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send($message), Reason::Timeout, 'bodyTotal');
    $io = $connector->streams()[0];
    $writes = $io->writes();
    $data = \implode('', \array_slice($writes, \array_search("DATA\r\n", $writes, true) + 1));
    Assert::false(\in_array(".\r\n", $writes, true));
    // The FixedClock moves 1 ms per reading: the first slice (the header section) goes out, the check
    // before the next one stops the transfer.
    Assert::true(\strlen($data) > 0 && \strlen($data) <= 16384, 'at most one slice past the limit');
    Assert::same(Stage::Body, $e->stage);
    Assert::same(['the end of the message data (a !body step is still open)'], $io->remaining());
});

test('body failure: the next send opens a new connection', function () use ($failing): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', '!write-fail after=10', '!eof'],
        [...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()));
    Assert::true($mailer->send(MailerHarness::message())->ok());
    $mailer->close();
    $connector->assertDone();
});
