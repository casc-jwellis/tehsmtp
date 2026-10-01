<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Message;
use Tehsmtp\Outcome;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Timeouts;

/*
 * The real Mailer, Session, Wire, StreamConnector and StreamByteStream over real TCP sockets against
 * FakeSmtpServer's engine in a child process (§9.2 integration/FakeServer, §9.3 ServerProcess): the
 * whole stack without a scripted stream. Plaintext here; TlsTest, Ipv6Test and the others cover the
 * rest. The server records what it received, so each test checks both sides: the Result and the
 * bytes on the wire (SIZE against the bytes received: I4; dot-stuffing; one terminator: I5).
 *
 * Each test starts its own server (about 50 ms) and stops it in finally. The fake server's own
 * protocol-violation list must stay empty.
 */

test('FakeServer: a message goes through end to end: the bytes the server stored match the Result and SIZE (I4)', function (): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server);
        $result = $mailer->send(IntegrationKit::message());
        $mailer->close();

        Assert::true($result->ok());
        Assert::same(1, \count($server->messages()));
        $stored = $server->messages()[0];
        Assert::same('ann@example.test', $stored['from']);
        Assert::same(['bob@example.test'], $stored['to']);
        Assert::same(["SIZE={$result->size}"], $stored['mailParams']);
        Assert::same($result->size, \strlen($stored['data']), 'SIZE is exactly the octets received after de-stuffing');
        $entity = MimeDecoder::parse($stored['data']);
        Assert::same($result->messageId, '<' . \trim((string) MimeDecoder::header($entity, 'Message-ID'), '<>') . '>');
        Assert::same('text/plain', $entity['type']);
        Assert::same("Hi!\r\nBye.\r\n", $entity['content']);
        Assert::matches('/\A250 2\.0\.0 Ok: queued as FAKE1\z/', (string) $result->replies[0]);
        Assert::same(['EHLO', 'MAIL', 'RCPT', 'DATA', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: lines that start with a dot, bare dots and an empty body survive dot-stuffing (I5)', function (): void {
    $bodies = [
        "a\n.\nb\n",
        ".leading\n..two\n.\n",
        "\n\n.\n\n",
        "no final newline and a dot\n.",
        "x\r\n.\r\ny\r.\rz",   // CRLF, bare CR: normalised to CRLF by Text::crlf
        '',
    ];
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server);
        foreach ($bodies as $body) {
            $message = IntegrationKit::message(text: $body);
            $mailer->send($message);
        }
        $mailer->close();
        Assert::same(\count($bodies), \count($server->messages()));
        foreach ($bodies as $i => $body) {
            $entity = MimeDecoder::parse($server->messages()[$i]['data']);
            $expected = \preg_replace('/\r\n|\r|\n/', "\r\n", $body);
            // A top-level text leaf gets a final CRLF (§6.1).
            Assert::same($expected === '' || \str_ends_with($expected, "\r\n") ? $expected : $expected . "\r\n", $entity['content'],
                'body #' . $i);
        }
        Assert::same(1, $server->records()['connections'], 'one connection served all six messages');
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: recipients are decided one by one; a rejection does not stop the others (I8)', function (): void {
    $server = ServerProcess::start(['profile' => ['rcpt' => ['bad@example.test' => '550 5.1.1 No such user here',
        'later@example.test' => '450 4.2.0 Try again later']]]);
    try {
        $mailer = IntegrationKit::mailer($server);
        $message = IntegrationKit::message('ok@example.test')->addTo('bad@example.test', 'later@example.test')
            ->addCc('cc@example.test')->addBcc('hidden@example.test');
        $result = $mailer->send($message);
        $mailer->close();

        Assert::same(['ok@example.test', 'cc@example.test', 'hidden@example.test'],
            \array_map(static fn ($r): string => $r->address->email, $result->accepted()));
        Assert::same('bad@example.test', $result->rejected()[0]->address->email);
        Assert::same(550, $result->rejected()[0]->reply->code);
        Assert::same('later@example.test', $result->deferred()[0]->address->email);
        Assert::same(Outcome::Transient, $result->for('later@example.test')->outcome);
        Assert::same(['ok@example.test', 'cc@example.test', 'hidden@example.test'], $server->messages()[0]['to']);
        Assert::false(\str_contains($server->messages()[0]['data'], 'hidden@example.test'), 'Bcc is envelope only');
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: pipelined and serial runs give the same outcomes; only the writes differ (§3.7)', function (): void {
    $profile = ['rcpt' => ['b2@example.test' => '550 5.1.1 no', 'b4@example.test' => '452 4.2.2 mailbox full']];
    $outcomes = [];
    $writes = [];
    foreach ([true, false] as $pipelining) {
        $server = ServerProcess::start(['profile' => $profile]);
        try {
            $mailer = IntegrationKit::mailer($server, ['pipelining' => $pipelining]);
            $result = $mailer->send(IntegrationKit::message('b1@example.test')->addTo('b2@example.test', 'b3@example.test', 'b4@example.test'));
            $mailer->close();
            $outcomes[(int) $pipelining] = \array_map(static fn ($r): string => $r->address->email . ' ' . $r->outcome->name . ' '
                . $r->reply?->code, $result->recipients);
            $writes[(int) $pipelining] = $server->records()['writes'];
            Assert::same(['b1@example.test', 'b3@example.test'], $server->messages()[0]['to']);
            $server->assertClean();
        } finally {
            $server->stop();
        }
    }
    Assert::same($outcomes[1], $outcomes[0]);
    Assert::true(\max($writes[1]) > 1, 'pipelined: MAIL and the RCPTs in one write');
    Assert::same(1, \max($writes[0]), 'serial: one command per write');
});

test('FakeServer: a message over the SIZE limit is TooLarge before MAIL is written', function (): void {
    $server = ServerProcess::start(['profile' => ['sizeLimit' => 600]]);
    try {
        $mailer = IntegrationKit::mailer($server);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message(text: \str_repeat("long line of text\n", 100))),
            Reason::TooLarge);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::same(Stage::Mail, $e->stage);
        Assert::true($e->connectionUsable);
        Assert::same([], \array_filter(IntegrationKit::verbs($server->commandLines()), static fn (string $v): bool => $v === 'MAIL'));
        $mailer->close();
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: a large attachment is streamed: the server gets every byte, SIZE matches (I4, I12)', function (): void {
    $dir = Runner::tempDir('fakeserver-attach');
    $server = ServerProcess::start(['profile' => ['extensions' => ['PIPELINING', '8BITMIME', 'ENHANCEDSTATUSCODES']]]);
    try {
        $file = IntegrationKit::patternFile($dir, 'data.bin', 3 * 1024 * 1024 + 123);
        $mailer = IntegrationKit::mailer($server);
        $result = $mailer->send(IntegrationKit::message()->attach($file, type: 'application/octet-stream'));
        $mailer->close();
        $stored = $server->messages()[0];
        Assert::same($result->size, \strlen($stored['data']));
        $entity = MimeDecoder::parse($stored['data']);
        $leaf = MimeDecoder::leaves($entity)[1];
        Assert::same(3 * 1024 * 1024 + 123, \strlen($leaf['content']));
        Assert::same(\hash_file('sha256', $file), \hash('sha256', $leaf['content']));
        $server->assertClean();
    } finally {
        $server->stop();
        Runner::removeTree($dir);
    }
});

test('FakeServer: one connection serves several messages; an idle probe sends RSET first (§3.8)', function (): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(idleProbe: 0.05)]);
        $mailer->send(IntegrationKit::message());
        \usleep(120000);
        $mailer->send(IntegrationKit::message('carol@example.test'));
        $mailer->close();
        Assert::same(2, \count($server->messages()));
        Assert::same(1, $server->records()['connections']);
        Assert::same(['EHLO', 'MAIL', 'RCPT', 'DATA', 'RSET', 'MAIL', 'RCPT', 'DATA', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: the server hangs up while idle: one transparent reconnect, nothing sent twice (D20)', function (): void {
    $server = ServerProcess::start(['faults' => [['on' => 'final', 'do' => 'close-after', 'connection' => 1]]]);
    try {
        $log = new \ArrayObject();
        $mailer = IntegrationKit::mailer($server, ['logger' => static function (string $line) use ($log): void {
            $log[] = $line;
        }]);
        $mailer->send(IntegrationKit::message());
        \usleep(50000);   // the server's FIN is on its way
        $mailer->send(IntegrationKit::message('carol@example.test'));
        $mailer->close();
        Assert::same(2, $server->records()['connections']);
        Assert::same([['bob@example.test'], ['carol@example.test']], \array_column($server->messages(), 'to'));
        Assert::contains('*  reconnect (idle EOF)', $log->getArrayCopy());
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: 421 after one message on the connection: the next send reconnects before MAIL got 250 (D20)', function (): void {
    $server = ServerProcess::start(['profile' => ['closeAfter' => 1]]);
    try {
        $mailer = IntegrationKit::mailer($server);
        $mailer->send(IntegrationKit::message());
        $result = $mailer->send(IntegrationKit::message('carol@example.test'));
        $mailer->close();
        Assert::true($result->ok());
        Assert::same(2, $server->records()['connections']);
        Assert::same([['bob@example.test'], ['carol@example.test']], \array_column($server->messages(), 'to'));
    } finally {
        $server->stop();
    }
});

test('FakeServer: 452 after two recipients: the rest is carried to the next transaction on the same connection (§3.8)', function (): void {
    $server = ServerProcess::start(['profile' => ['rcptLimit' => 2]]);
    try {
        $mailer = IntegrationKit::mailer($server);
        $result = $mailer->send(IntegrationKit::message('r1@example.test')->addTo('r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'));
        $mailer->close();
        Assert::true($result->ok(), \implode(', ', \array_map(static fn ($r): string => $r->address->email . ' ' . $r->outcome->name, $result->recipients)));
        $delivered = \array_merge(...\array_column($server->messages(), 'to'));
        \sort($delivered);
        Assert::same(['r1@example.test', 'r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'], $delivered,
            'every recipient exactly once');
        Assert::same(3, \count($server->messages()), 'transactions of 2, 2 and 1');
        Assert::same(1, $server->records()['connections']);
        Assert::same([0, 0, 1, 1, 2], \array_map(static fn ($r): int => $r->transaction, $result->recipients));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: LIMITS RCPTMAX and MAILMAX: chunks of the advertised size, a new connection after MAILMAX (RFC 9422)', function (): void {
    $server = ServerProcess::start(['profile' => ['limits' => ['RCPTMAX' => 2, 'MAILMAX' => 2]]]);
    try {
        $mailer = IntegrationKit::mailer($server);
        $result = $mailer->send(IntegrationKit::message('r1@example.test')->addTo('r2@example.test', 'r3@example.test', 'r4@example.test', 'r5@example.test'));
        Assert::true($result->ok());
        Assert::same([2, 2, 1], \array_map(static fn (array $m): int => \count($m['to']), $server->messages()));
        Assert::same(2, $server->records()['connections'], 'the third transaction needed a new connection (MAILMAX 2)');
        $mailer->close();
        $server->assertClean();   // a client exceeding RCPTMAX or MAILMAX is a violation
    } finally {
        $server->stop();
    }
});

test('FakeServer: authentication over plaintext to a loopback peer, in all three mechanisms (§5.1, I1)', function (): void {
    $server = ServerProcess::start();
    try {
        $user = FakeSmtpServer::USER;
        foreach ([['PLAIN', ['password' => FakeSmtpServer::PASSWORD]], ['LOGIN', ['password' => FakeSmtpServer::PASSWORD]],
            ['XOAUTH2', ['oauthToken' => FakeSmtpServer::TOKEN]]] as [$mechanism, $credential]) {
            $mailer = IntegrationKit::mailer($server, $credential + ['username' => $user, 'plaintextAuth' => PlaintextAuth::LoopbackOnly,
                'authMethod' => \Tehsmtp\AuthMethod::from($mechanism)]);
            $result = $mailer->send(IntegrationKit::message());
            Assert::true($result->ok(), $mechanism);
            Assert::same($mechanism, $mailer->info()['authMechanism']);
            $mailer->close();
        }
        Assert::same([['PLAIN', true], ['LOGIN', true], ['XOAUTH2', true]],
            \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: a wrong password is Auth, Permanent, and the session is not reused; XOAUTH2 refreshes once after 401', function (): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server, ['username' => FakeSmtpServer::USER, 'password' => 'wrong', 'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Auth);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::same(535, $e->reply->code);
        Assert::false(\str_contains(\serialize($e), 'wrong'), 'the password is in no serialised trace');

        $calls = [];
        $provider = static function (bool $refresh) use (&$calls): string {
            $calls[] = $refresh;
            return $refresh ? FakeSmtpServer::TOKEN : FakeSmtpServer::EXPIRED_TOKEN;
        };
        $mailer = IntegrationKit::mailer($server, ['username' => FakeSmtpServer::USER, 'oauthToken' => $provider,
            'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        Assert::same([false, true], $calls);
        $mailer->close();
        Assert::same([['PLAIN', false], ['XOAUTH2', false], ['XOAUTH2', true]],
            \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: a timeout or disconnect after "." is Unknown: DeliveryUnknownException, never an SmtpException (I7)', function (): void {
    foreach ([['stall', new Timeouts(final: 0.4)], ['disconnect', new Timeouts()]] as [$fault, $timeouts]) {
        $server = ServerProcess::start(['faults' => [['on' => 'final', 'do' => $fault]]]);
        try {
            $mailer = IntegrationKit::mailer($server, ['timeouts' => $timeouts]);
            $thrown = null;
            try {
                $mailer->send(IntegrationKit::message());
            } catch (\Throwable $e) {
                $thrown = $e;
            }
            Assert::instanceOf(DeliveryUnknownException::class, $thrown);
            Assert::false($thrown instanceof SmtpException);
            Assert::same(Stage::Final, $thrown->stage);
            Assert::same(Outcome::Unknown, $thrown->result->recipients[0]->outcome);
            Assert::same(1, \count($server->messages()), "{$fault}: the server did store the message once (so a re-send would duplicate it)");
            $mailer->close();
        } finally {
            $server->stop();
        }
    }
});

test('FakeServer: SMTPUTF8 and DSN parameters reach the server in the order of §3.5; an IDN domain goes out as an A-label', function (): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server);
        $message = (new Message(new SeededRandom('utf8')))->from('ann@example.test')->to("jos\u{E9}@b\u{FC}cher.example")->subject('Gr' . "\u{FC}\u{DF}e")->text('x');
        $mailer->send($message, notify: ['SUCCESS', 'FAILURE'], ret: 'HDRS', envid: 'id 42');
        $mailer->close();
        $stored = $server->messages()[0];
        Assert::same("jos\u{E9}@xn--bcher-kva.example", $stored['to'][0], 'the local part stays UTF-8, the domain is an A-label');
        // The raw UTF-8 local part is in a header: BODY=8BITMIME and SMTPUTF8 both; ENVID is xtext ("+20" = SP).
        Assert::matches('/\ASIZE=\d+ BODY=8BITMIME SMTPUTF8 RET=HDRS ENVID=id\+2042\z/', \implode(' ', $stored['mailParams']));
        $rcpt = \array_values(\array_filter($server->commandLines(), static fn (string $l): bool => \str_starts_with($l, 'RCPT')))[0];
        Assert::contains('NOTIFY=SUCCESS,FAILURE ORCPT=utf-8;', $rcpt);
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('FakeServer: bindTo selects the local source address; a source this host lacks is a Connect failure', function (): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server, ['bindTo' => '127.0.0.1:0']);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        Assert::matches('/\A127\.0\.0\.1:\d+\z/', (string) $mailer->info()['localAddress']);
        $mailer->close();

        $mailer = IntegrationKit::mailer($server, ['bindTo' => '192.0.2.1:0', 'timeouts' => new Timeouts(connect: 1.0)]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Connect);
        Assert::same(Outcome::Transient, $e->outcome);
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('FakeServer: the client never commits a protocol violation in any of the above shapes (assertClean over a mixed session)', function (): void {
    $server = ServerProcess::start(['profile' => ['rcpt' => ['no@example.test' => '550 5.1.1 no']]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD,
            'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        $mailer->connect();
        Assert::true($mailer->ping());
        $mailer->send(IntegrationKit::message('yes@example.test')->addTo('no@example.test'));
        $mailer->send(IntegrationKit::message(), from: '<>');
        Assert::true($mailer->ping());
        $mailer->close();
        $mailer->close();   // idempotent
        Assert::same('', $server->stderr(), 'the server itself ran without PHP warnings');
        $server->assertClean();
        Assert::same('', $server->messages()[1]['from'], 'the null sender is an empty reverse path');
    } finally {
        $server->stop();
    }
});
