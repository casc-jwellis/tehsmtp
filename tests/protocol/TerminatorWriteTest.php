<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Outcome;
use Tehsmtp\Stage;

/*
 * I5 (§3.7, D21, X6): the only end-of-data sequence on the wire is the library's CRLF.CRLF, with
 * the terminator ".\r\n" in a write of its own; when that write fails it is unknown whether the
 * "." left the machine, so the outcome is Unknown (stage Body, command "."). Bodies that try to
 * smuggle an end of data (bare LF dots, CRLF.CRLF inside the text) reach the wire as one message.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

/** The exact dot-stuffed data message() produces, from a dry run with the same seeds. */
$bodyLength = static function (bool $pipelined): int {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        ...MailerHarness::data()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $mailer->send(MailerHarness::message());
    return \strlen($connector->streams()[0]->bodies()[0]);
};

dataset('terminator: its write fails (whole or partly): DeliveryUnknownException, stage Body, command "."; nothing retried', [
    'the whole write, pipelined' => [0, true], 'the whole write, serial' => [0, false], 'after one byte of it' => [1, true],
], function (int $extra, bool $pipelined) use ($bodyLength): void {
    $length = $bodyLength($pipelined);
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        'C: DATA', 'S: 354 go', '!body', '!write-fail after=' . ($length + $extra)]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $e = Assert::throws(DeliveryUnknownException::class, fn () => $mailer->send(MailerHarness::message()));
    Assert::same([Stage::Body, '.'], [$e->stage, $e->command]);
    Assert::same(Outcome::Unknown, $e->result->recipients[0]->outcome);
    $writes = $connector->streams()[0]->writes();
    // Whole: the terminator write fails. Partly: one byte of it is accepted, the rest fails.
    Assert::same($extra === 0 ? [".\r\n"] : [".\r\n", "\r\n"], \array_slice($writes, $extra === 0 ? -1 : -2),
        'the failed write was the terminator alone');
    // The script records the accepted byte of a partial terminator write as data.
    Assert::same($length + $extra, \strlen($connector->streams()[0]->bodies()[0]), 'every data byte went out before it');
    Assert::count(1, $connector->calls());
    $connector->assertDone();
});

dataset('terminator: on success ".\r\n" is a write of its own after data ending in CRLF (§3.7, D21)', $modes, function (bool $pipelined): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $mailer->send(MailerHarness::message());
    $mailer->close();
    $writes = $connector->streams()[0]->writes();
    $dot = \array_search(".\r\n", $writes, true);
    Assert::true($dot !== false && \str_ends_with($writes[$dot - 1], "\r\n"));
    $connector->assertDone();
});

/** Texts that try to end the data early or smuggle a second message (P10, SMTP smuggling). */
$smuggling = [
    'LF dot LF' => "Hi\n.\nMAIL FROM:<evil@x>\n",
    'LF dot CRLF' => "Hi\n.\r\nRCPT TO:<evil@x>\r\n",
    'CRLF dot LF' => "Hi\r\n.\nDATA\n",
    'CR dot CR' => "Hi\r.\rQUIT\r",
    'CRLF dot CRLF' => "Hi\r\n.\r\nMAIL FROM:<evil@x>\r\n",
    'a leading dot' => ".leading\r\n..two\r\n.",
    'only a dot' => '.',
    'empty' => '',
];

dataset('terminator: smuggling bodies reach the server as ONE message with ONE end of data (I5, P10)', \array_map(static fn (string $t): array => [$t],
    $smuggling), function (string $text): void {
    foreach ([true, false] as $pipelined) {
        $server = new FakeSmtpServer();
        [$connector, $clock] = MailerHarness::served($server);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message()->text($text));
        Assert::true($result->ok());
        Assert::count(1, $server->messages());
        Assert::same(['EHLO', 'MAIL', 'RCPT', 'DATA'], \array_map(static fn (array $c): string => \explode(' ', $c['line'])[0],
            $server->commands()), 'nothing in the text became a command');
        $data = $server->messages()[0]['data'];
        Assert::same($result->size, \strlen($data), 'the server received exactly the rendered bytes (I4)');
        Assert::same(0, \preg_match('/\r(?!\n)|(?<!\r)\n/', $data), 'only CRLF line ends');
        $mailer->close();
        $server->assertClean();
    }
});
