<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\MessageException;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/*
 * The per-message preflight (§3.5): SMTPUTF8 needs 8BITMIME too, SIZE, BODY, the DSN parameters
 * (sent, dropped with dsn-dropped, or refused with strictDsn), ENVID and ORCPT encoding, the
 * allOrNothing capacity against RCPTMAX, and the envelope checks that run before any I/O. A
 * preflight failure writes no MAIL and leaves the connection usable. Against the FakeSmtpServer,
 * which checks every parameter against what it advertised; each flow runs pipelined and serial.
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

/** A Mailer over a FakeSmtpServer with $profile; returns [mailer, server, log]. */
$serve = static function (array $profile = [], array $options = []): array {
    $server = new FakeSmtpServer($profile);
    [$connector, $clock] = MailerHarness::served($server);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, $options);
    return [$mailer, $server, $log];
};

/** The MAIL and RCPT lines the server received. */
$envelopeLines = static fn (FakeSmtpServer $server): array => \array_values(\array_filter(\array_column($server->commands(), 'line'),
    static fn (string $l): bool => \str_starts_with($l, 'MAIL ') || \str_starts_with($l, 'RCPT ')));

dataset('preflight: SMTPUTF8 offered without 8BITMIME: Capability, Permanent, no MAIL written; the connection stays usable (RFC 6531)', $modes,
    function (bool $pipelined) use ($serve, $envelopeLines): void {
        [$mailer, $server] = $serve(['extensions' => ['PIPELINING', 'SMTPUTF8', 'ENHANCEDSTATUSCODES']], ['pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message('jörg@example.test')), Reason::Capability,
            '5.6.7 SMTPUTF8 required');
        Assert::same([Outcome::Permanent, Scope::Transaction, null, '5.6.7'], [$e->outcome, $e->scope, $e->command, $e->reply?->enhanced]);
        Assert::true($e->connectionUsable);
        Assert::same(null, $e->result);
        Assert::same([], $envelopeLines($server));
        $mailer->send(MailerHarness::message());   // the same connection carries the next message
        Assert::same(1, $server->connections());
        $server->assertClean();
    });

dataset('preflight: a UTF-8 local part sends SMTPUTF8, and BODY=8BITMIME only when a header carries it (§3.5)', [
    'in the To header' => [null, 'MAIL FROM:<ann@example.test> SIZE=%d BODY=8BITMIME SMTPUTF8', 'RCPT TO:<jörg@example.test>'],
    'in the envelope only' => [['jörg@example.test'], 'MAIL FROM:<ann@example.test> SIZE=%d SMTPUTF8', 'RCPT TO:<jörg@example.test>'],
], function (?array $to, string $mail, string $rcpt) use ($serve, $envelopeLines): void {
    [$mailer, $server] = $serve();
    $result = $mailer->send(MailerHarness::message($to === null ? 'jörg@example.test' : 'bob@example.test'), to: $to);
    Assert::same([\sprintf($mail, $result->size), $rcpt], $envelopeLines($server));
    $server->assertClean();
});

test('preflight: SIZE is declared as Rendered::size(); SIZE 0 and a missing value mean no limit; no SIZE, no parameter (RFC 1870)', function () use ($serve, $envelopeLines): void {
    foreach (['SIZE 0' => true, 'SIZE' => true, 'SIZE abc' => true, null => false] as $size => $declared) {
        [$mailer, $server] = $serve(['extensions' => \array_values(\array_filter(['PIPELINING', $size === '' ? null : $size]))]);
        $result = $mailer->send(MailerHarness::message());
        Assert::same(['MAIL FROM:<ann@example.test>' . ($declared ? " SIZE={$result->size}" : '')],
            \array_slice($envelopeLines($server), 0, 1), "EHLO keyword {$size}");
        Assert::same(\strlen($server->messages()[0]['data']), $result->size, 'SIZE counts exactly the bytes sent before dot-stuffing (I4)');
        $server->assertClean();
    }
});

dataset('preflight: over the SIZE limit: TooLarge, Permanent, local 552 5.3.4, nothing sent, connection usable', $modes,
    function (bool $pipelined) use ($serve, $envelopeLines): void {
        [$mailer, $server] = $serve(['sizeLimit' => 100], ['pipelining' => $pipelined]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::TooLarge, 'over the server\'s SIZE limit of 100');
        Assert::same([Outcome::Permanent, 552, '5.3.4', true, true], [$e->outcome, $e->reply->code, $e->reply->enhanced, $e->reply->local,
            $e->connectionUsable]);
        Assert::same([], $envelopeLines($server));
        $server->assertClean();
    });

dataset('preflight: DSN parameters are sent when DSN is offered: RET, ENVID (xtext) on MAIL; NOTIFY, ORCPT on RCPT (RFC 3461)', $modes,
    function (bool $pipelined) use ($serve, $envelopeLines): void {
        [$mailer, $server] = $serve([], ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message('bob@example.test', 'jörg+1@example.test'), notify: ['success', 'FAILURE'],
            ret: 'hdrs', envid: 'batch=7 +1');
        Assert::same([
            "MAIL FROM:<ann@example.test> SIZE={$result->size} BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID=batch+3D7+20+2B1",
            'RCPT TO:<bob@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;bob@example.test',
            'RCPT TO:<jörg+1@example.test> NOTIFY=SUCCESS,FAILURE ORCPT=utf-8;j\x{F6}rg\x{2B}1@example.test',
        ], $envelopeLines($server));
        $server->assertClean();
    });

test('preflight: DSN asked for but not offered: dropped with dsn-dropped; with strictDsn: Capability, no MAIL (D28)', function () use ($serve, $envelopeLines): void {
    [$mailer, $server] = $serve(['extensions' => ['PIPELINING']]);
    $result = $mailer->send(MailerHarness::message(), notify: ['NEVER'], ret: 'FULL', envid: 'x');
    Assert::same(['MAIL FROM:<ann@example.test>', 'RCPT TO:<bob@example.test>'], $envelopeLines($server));
    Assert::count(1, \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'dsn-dropped: ')));

    [$mailer, $server] = $serve(['extensions' => ['PIPELINING']], ['strictDsn' => true]);
    Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message(), notify: ['DELAY']), Reason::Capability, 'strictDsn');
    Assert::same([], $envelopeLines($server));
    $server->assertClean();
});

test('preflight: SIZE, BODY, SMTPUTF8, RET, a 100-character ENVID and a 256-octet path fit the MAIL budget (§3.5)', function () use ($serve, $envelopeLines): void {
    $path = \str_repeat('l', 64) . '@' . \str_repeat('a', 63) . '.' . \str_repeat('b', 63) . '.' . \str_repeat('c', 56) . '.test';
    Assert::same(254, \strlen($path), 'with its angle brackets the path is 256 octets');
    [$mailer, $server] = $serve();
    $envid = \str_repeat('e', 100);
    $message = MailerHarness::message()->from('jörg@example.test');
    $result = $mailer->send($message, from: $path, ret: 'FULL', envid: $envid);
    $mail = $envelopeLines($server)[0];
    Assert::same("MAIL FROM:<{$path}> SIZE={$result->size} BODY=8BITMIME SMTPUTF8 RET=FULL ENVID={$envid}", $mail);
    Assert::true(\strlen($mail) + 2 <= 433, 'the longest MAIL line is 433 octets with CRLF');
    $server->assertClean();
});

dataset('preflight: invalid DSN input is a MessageException before any I/O', [
    'ENVID of 101 wire characters' => [[], null, \str_repeat('e', 101), 'envid'],
    'ENVID growing past 100 when xtext-encoded' => [[], null, \str_repeat('+', 34), 'envid'],
    'ENVID with a control character' => [[], null, "a\x01b", 'envid'],
    'ENVID with non-ASCII' => [[], null, 'jörg', 'envid'],
    'empty ENVID' => [[], null, '', 'envid'],
    'NEVER with SUCCESS' => [['NEVER', 'SUCCESS'], null, null, 'notify'],
    'an unknown NOTIFY value' => [['ALWAYS'], null, null, 'notify'],
    'a NOTIFY value twice' => [['DELAY', 'delay'], null, null, 'notify'],
    'RET other than FULL or HDRS' => [[], 'BODY', null, 'ret'],
], function (array $notify, ?string $ret, ?string $envid, string $field): void {
    [$connector, $clock] = MailerHarness::scripted([]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $e = Assert::throws(MessageException::class, fn () => $mailer->send(MailerHarness::message(), notify: $notify, ret: $ret, envid: $envid));
    Assert::same($field, $e->field);
    Assert::same([], $connector->calls(), 'nothing was connected');
});

dataset('preflight: allOrNothing needs one transaction: over RCPTMAX is Capability after EHLO, over maxRecipients a ConfigException before (§3.5, D18)', $modes,
    function (bool $pipelined) use ($serve, $envelopeLines): void {
        [$mailer, $server] = $serve(['limits' => ['RCPTMAX' => 2]], ['allOrNothing' => true, 'pipelining' => $pipelined]);
        $three = ['r1@example.test', 'r2@example.test', 'r3@example.test'];
        Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message(...$three)), Reason::Capability, 'RCPTMAX');
        Assert::same([], $envelopeLines($server));

        [$connector, $clock] = MailerHarness::scripted([]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['allOrNothing' => true, 'maxRecipients' => 2]);
        Assert::throws(ConfigException::class, fn () => $mailer->send(MailerHarness::message(...$three)), null, 'maxRecipients 2');
        Assert::same([], $connector->calls());
        $server->assertClean();
    });

dataset('preflight: envelope checks before rendering and before any I/O (§3.8, §6.4)', [
    'no recipient at all' => [static fn () => MailerHarness::message()->to(), [], 'envelope.to'],
    'an empty to: override' => [static fn () => MailerHarness::message(), ['to' => []], 'envelope.to'],
    'a list in one to: entry' => [static fn () => MailerHarness::message(), ['to' => ['a@example.test, b@example.test']], 'envelope.to[0]'],
    'a non-string to: entry' => [static fn () => MailerHarness::message(), ['to' => ['a@example.test', 42]], 'envelope.to[1]'],
    'a bad from: override' => [static fn () => MailerHarness::message(), ['from' => 'not an address'], 'envelope.from'],
    'no From' => [static fn () => (new \Tehsmtp\Message(new SeededRandom('x')))->to('bob@example.test')->text('x'), [], 'from'],
], function (\Closure $build, array $arguments, string $field): void {
    [$connector, $clock] = MailerHarness::scripted([]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $message = $build();
    $e = Assert::throws(MessageException::class, fn () => $mailer->send($message, ...$arguments));
    Assert::same($field, $e->field);
    Assert::same([], $connector->calls(), 'nothing was connected');
});

test('preflight: the envelope: Sender is the default reverse path; from: "<>" is the null sender; duplicates are sent once', function () use ($serve, $envelopeLines): void {
    [$mailer, $server] = $serve(['extensions' => ['PIPELINING']]);
    $message = MailerHarness::message('Bob@Example.TEST')->cc('Bob@example.Test')->bcc('Bob@example.test', 'carol@example.test')
        ->sender('bounces@example.test');
    $result = $mailer->send($message);
    Assert::same(['MAIL FROM:<bounces@example.test>', 'RCPT TO:<Bob@example.test>', 'RCPT TO:<carol@example.test>'], $envelopeLines($server));
    Assert::count(2, $result->recipients, 'exact local part, lower-cased domain (research item 159)');
    $mailer->send(MailerHarness::message(), from: '<>');
    Assert::same('MAIL FROM:<>', $envelopeLines($server)[3]);
    $server->assertClean();
});

test('preflight: the MAIL AUTH= parameter is never sent (§3.5)', function () use ($serve): void {
    [$mailer, $server] = $serve(['requireAuth' => true], ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD,
        'plaintextAuth' => \Tehsmtp\PlaintextAuth::LoopbackOnly]);
    $mailer->send(MailerHarness::message());
    foreach ($server->commands() as $command) {
        Assert::notContains('AUTH=', $command['line']);
    }
    $server->assertClean();
});
