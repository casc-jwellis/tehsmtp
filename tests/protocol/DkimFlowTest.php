<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Dkim;
use Tehsmtp\Message;
use Tehsmtp\Result;
use Tehsmtp\SmtpException;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * DKIM through the Mailer (§6.1, §7): Mailer::prepare() renders the Message into a real Rendered,
 * every configured signer signs its UNSIGNED header section, the fields are prepended with the
 * first signer on top, and nothing changes the bytes afterwards. The independent DkimVerifier
 * checks what the server received after de-stuffing (I4: signed = counted for SIZE = sent before
 * dot-stuffing). The RFC 8058 check and the clock check run before any connection, and a
 * spoolDir send leaves no file behind, whatever the outcome (§6.8).
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

$needsOpenssl = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

/** An RSA signer for the harness's From domain, example.test. */
$rsa = static fn (string $selector = 'rsa', string $key = 'rsa2048.pem', mixed ...$options): Dkim
    => Dkim::rsa('example.test', $selector, DkimKit::fixture($key), ...$options);

/** A Mailer over a FakeSmtpServer with these signers; returns [mailer, server]. */
$serve = static function (array $dkim, array $profile = [], array $options = []): array {
    $server = new FakeSmtpServer($profile);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['dkim' => $dkim] + $options);
    return [$mailer, $server];
};

/** The DKIM-Signature fields of a message, top to bottom, unfolded. @return list<string> */
$signatures = static function (string $message): array {
    $header = \substr($message, 0, (int) \strpos($message, "\r\n\r\n") + 2);
    $out = [];
    foreach (DkimVerifier::headerFields($header) as $field) {
        if (\stripos($field, 'dkim-signature:') === 0) {
            $out[] = $field;
        }
    }
    return $out;
};

dataset('dkim: a signed send verifies as the server received it; SIZE is the signed size (I4)', [
    'relaxed/relaxed, pipelined' => ['relaxed/relaxed', true], 'relaxed/relaxed, serial' => ['relaxed/relaxed', false],
    'simple/simple' => ['simple/simple', true], 'relaxed/simple' => ['relaxed/simple', true], 'simple/relaxed' => ['simple/relaxed', false],
], function (string $canonicalization, bool $pipelined) use ($needsOpenssl, $rsa, $serve, $signatures): void {
    $needsOpenssl();
    $signer = $rsa('rsa', 'rsa2048.pem', canonicalization: $canonicalization);
    [$mailer, $server] = $serve([$signer], [], ['pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message());
    Assert::true($result->ok());
    $data = $server->messages()[0]['data'];
    Assert::true(\str_starts_with($data, 'DKIM-Signature: v=1; a=rsa-sha256; c=' . $canonicalization . '; d=example.test; s=rsa;'),
        'the field is on top of the rendered header');
    Assert::same(['ok' => true, 'domain' => 'example.test', 'selector' => 'rsa', 'algorithm' => 'rsa-sha256', 'error' => null],
        DkimVerifier::verify($data, DkimKit::keys($signer))[0]);
    Assert::same(\strlen($data), $result->size, 'Result->size is the signed message');
    Assert::contains('SIZE=' . \strlen($data), $server->messages()[0]['mailParams'], 'SIZE declares exactly the bytes sent');
    Assert::same((string) DkimKit::TIME, DkimKit::tag($signatures($data)[0], 't'), 't= comes from the Mailer\'s Clock');
    Assert::contains("\r\n.a line with a leading dot\r\n", $data, 'the de-stuffed data is the rendered body');
    Assert::same([], $result->warnings, 'd= aligns with the From domain');
    $server->assertClean();
});

test('dkim: the wire carries the signed bytes, dot-stuffed only after signing and counting (§3.9, §6.1)', function () use ($needsOpenssl, $rsa): void {
    $needsOpenssl();
    $signer = $rsa();
    // The exact SIZE is known only after rendering: the script matches it, the test reads it back.
    $script = [...MailerHarness::setup(['PIPELINING', 'SIZE 0']), 'C~ ^MAIL FROM:<ann@example\.test> SIZE=\d+$', 'S: 250 ok',
        'C: RCPT TO:<bob@example.test>', 'S: 250 ok', ...MailerHarness::data(), ...MailerHarness::quit()];
    $io = new ScriptedStream($script, new FixedClock(step: 0.001));
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['dkim' => $signer, 'pipelining' => false]);
    $result = $mailer->send(MailerHarness::message());
    $mailer->close();
    $connector->assertDone();
    $wire = \implode('', $io->bodies());
    Assert::contains("\r\n..a line with a leading dot\r\n", $wire, 'dot-stuffed on the wire');
    $sent = \str_replace("\r\n..", "\r\n.", $wire);
    Assert::same(\strlen($sent), $result->size);
    Assert::contains("SIZE={$result->size}", $io->writes()[1]);
    Assert::true(DkimVerifier::allValid($sent, DkimKit::keys($signer)), 'the de-stuffed wire bytes verify');
});

dataset('dkim: several signers each sign the unsigned header; the first configured is on top; all verify (§7.1)', [
    'two RSA keys' => [false], 'Ed25519 and RSA' => [true],
], function (bool $ed25519) use ($needsOpenssl, $rsa, $serve, $signatures): void {
    $needsOpenssl();
    $first = $ed25519 ? (\extension_loaded('sodium')
        ? Dkim::ed25519('example.test', 'ed', DkimKit::fixture('ed25519.b64'))
        : skip('ext-sodium is not loaded (run with -d extension=sodium)'))
        : $rsa('rsa1024', 'rsa1024.pem', canonicalization: 'simple/simple');
    $second = $rsa('rsa2048');
    [$mailer, $server] = $serve([$first, $second]);
    $result = $mailer->send(MailerHarness::message());
    $data = $server->messages()[0]['data'];
    $fields = $signatures($data);
    Assert::count(2, $fields);
    Assert::same([$first->selector, 'rsa2048'], [DkimKit::tag($fields[0], 's'), DkimKit::tag($fields[1], 's')]);
    foreach ($fields as $field) {
        Assert::false(\str_contains(\strtolower((string) DkimKit::tag($field, 'h')), 'dkim-signature'), 'h= never lists DKIM-Signature');
    }
    $verdicts = DkimVerifier::verify($data, DkimKit::keys($first, $second));
    Assert::same([true, true], \array_column($verdicts, 'ok'), Assert::export($verdicts));
    Assert::same($ed25519 ? [] : ['dkim-weak-key: RSA 1024 bits < 2048 recommended'], \array_values(\array_filter($result->warnings,
        static fn (string $w): bool => \str_starts_with($w, 'dkim-'))), 'the signers\' factory warnings reach the Result');
    $server->assertClean();
});

test('dkim: every chunk sends the same signed bytes: RCPTMAX=2 and five recipients, one signature (research item 166)', function () use ($needsOpenssl, $rsa, $serve): void {
    $needsOpenssl();
    $signer = $rsa();
    [$mailer, $server] = $serve([$signer], ['limits' => ['RCPTMAX' => 2]]);
    $mailer->send(MailerHarness::message('r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'));
    $data = \array_column($server->messages(), 'data');
    Assert::count(3, $data);
    Assert::same([$data[0], $data[0]], [$data[1], $data[2]], 'rendered and signed once, before connecting');
    Assert::true(DkimVerifier::allValid($data[0], DkimKit::keys($signer)));
    $server->assertClean();
});

/** A one-click List-Unsubscribe message (RFC 8058). */
$oneClick = static fn (): Message => MailerHarness::message()->listUnsubscribe(['https://example.test/u/42', 'mailto:u@example.test'], oneClick: true);

test('dkim: a one-click unsubscribe message is signed with both List-Unsubscribe fields in h= (RFC 8058 §4)', function () use ($needsOpenssl, $rsa, $serve, $oneClick, $signatures): void {
    $needsOpenssl();
    $signer = $rsa();
    [$mailer, $server] = $serve([$signer]);
    $mailer->send($oneClick());
    $data = $server->messages()[0]['data'];
    $h = \explode(':', (string) DkimKit::tag($signatures($data)[0], 'h'));
    Assert::true(\in_array('list-unsubscribe', $h, true) && \in_array('list-unsubscribe-post', $h, true));
    Assert::true(DkimVerifier::allValid($data, DkimKit::keys($signer)));
    $server->assertClean();
});

dataset('dkim: a signer that does not sign List-Unsubscribe-Post is a ConfigException before any connection, whichever signer it is', [
    'the only signer' => [false], 'the second of two' => [true],
], function (bool $twoSigners) use ($needsOpenssl, $rsa, $oneClick): void {
    $needsOpenssl();
    $weak = $rsa('weak', 'rsa2048.pem', headers: ['from', 'to', 'subject', 'date', 'list-unsubscribe']);
    $good = $rsa('good');
    $connector = new ScriptedConnector([]);
    [$mailer] = MailerHarness::mailer($connector, new FixedClock(step: 0.001), ['dkim' => $twoSigners ? [$good, $weak] : [$weak]]);
    $message = $oneClick();
    Assert::throws(ConfigException::class, fn () => $mailer->send($message), null,
        'signer d=example.test; s=weak does not sign List-Unsubscribe/List-Unsubscribe-Post');
    Assert::same([], $connector->calls(), 'nothing was connected');
    $connector->assertDone();
});

test('dkim: a Clock outside the range of t= is a ConfigException before any connection (§7.5)', function () use ($needsOpenssl, $rsa): void {
    $needsOpenssl();
    $connector = new ScriptedConnector([]);
    [$mailer] = MailerHarness::mailer($connector, new FixedClock('1960-05-06 07:08:09 +00:00', step: 0.001), ['dkim' => $rsa()]);
    Assert::throws(ConfigException::class, fn () => $mailer->send(MailerHarness::message()), null, 't= and x= must be 0 to');
    Assert::same([], $connector->calls());
});

/** The file names left in a directory. @return list<string> */
$listing = static fn (string $dir): array => \array_values(\array_diff((array) \scandir($dir), ['.', '..']));

test('dkim: with spoolDir, a signed send leaves no file behind, whatever the outcome (§6.8, D32)', function () use ($needsOpenssl, $rsa, $oneClick, $listing): void {
    $needsOpenssl();
    $dir = Runner::tempDir('dkim-spool');
    try {
        $outcomes = [];
        $cases = [
            'delivered' => [[], null],
            'every RCPT refused' => [['rcpt' => ['bob@example.test' => '550 5.1.1 no such user']], SmtpException::class],
            'DATA refused' => [['dataReply' => '554 5.7.1 not today'], SmtpException::class],
            'the final reply refuses' => [['hooks' => ['final' => static fn (): string => '554 5.7.1 spam']], SmtpException::class],
        ];
        foreach ($cases as $name => [$profile, $expected]) {
            $server = new FakeSmtpServer($profile);
            [$connector, $clock] = MailerHarness::served($server);
            [$mailer] = MailerHarness::mailer($connector, $clock, ['dkim' => [$rsa(), $rsa('second')], 'spoolDir' => $dir, 'spoolMemory' => 0]);
            try {
                $mailer->send(MailerHarness::message());
                $outcomes[$name] = null;
            } catch (SmtpException $e) {
                $outcomes[$name] = $e::class;
            }
            Assert::same($expected, $outcomes[$name], $name);
            Assert::same([], $listing($dir), "{$name}: the spool file was deleted");
            $mailer->close();
        }

        // Unknown after ".": a DeliveryUnknownException, and still no file.
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()),
            'C: DATA', 'S: 354 go ahead', '!body', 'C: .', '!timeout']);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['dkim' => $rsa(), 'spoolDir' => $dir]);
        Assert::throws(DeliveryUnknownException::class, fn () => $mailer->send(MailerHarness::message()));
        Assert::same([], $listing($dir), 'Unknown: the spool file was deleted');

        // The RFC 8058 refusal comes after rendering: the unsigned spool is closed as well.
        [$mailer] = MailerHarness::mailer(new ScriptedConnector([]), new FixedClock(step: 0.001),
            ['dkim' => $rsa('weak', 'rsa2048.pem', headers: ['from']), 'spoolDir' => $dir]);
        Assert::throws(ConfigException::class, fn () => $mailer->send($oneClick()));
        Assert::same([], $listing($dir), 'a signing refusal: the spool file was deleted');
    } finally {
        Runner::removeTree($dir);
    }
});

test('dkim: the Result and the received message carry the rendered Message-ID; Date and Message-ID are signed', function () use ($needsOpenssl, $rsa, $serve, $signatures): void {
    $needsOpenssl();
    [$mailer, $server] = $serve([$rsa()]);
    $message = MailerHarness::message();
    $result = $mailer->send($message);
    $data = $server->messages()[0]['data'];
    Assert::matches('/\A<[0-9a-f]+\.[0-9a-f]{32}@example\.test>\z/', $result->messageId);
    Assert::contains("\r\nMessage-ID: {$result->messageId}\r\n", $data);
    $h = \explode(':', (string) DkimKit::tag($signatures($data)[0], 'h'));
    foreach (['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type'] as $name) {
        Assert::contains($name, $h);
    }
    Assert::instanceOf(Result::class, \unserialize(\serialize($result)));
    $server->assertClean();
});
