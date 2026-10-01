<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;

/*
 * Self-tests of the behavioural FakeSmtpServer (§9.3): the engine's replies and records, the
 * violations it reports, the profiles and hooks, and the in-memory transport. The engine is
 * driven directly with receive(), one call per client write.
 */

/** A server with a connection open and EHLO done; returns the server. */
$greeted = static function (array $profile = []): FakeSmtpServer {
    $server = new FakeSmtpServer($profile);
    $server->connect();
    $server->receive("EHLO client.test\r\n");
    return $server;
};

test('FakeSmtpServer: greeting, EHLO with the default extensions, QUIT', function (): void {
    $server = new FakeSmtpServer();
    Assert::same("220 mx.test ESMTP fake\r\n", $server->connect());
    Assert::same("250-mx.test greets client.test\r\n250-PIPELINING\r\n250-SIZE 10485760\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n"
        . "250-AUTH PLAIN LOGIN XOAUTH2\r\n250-SMTPUTF8\r\n250 DSN\r\n", $server->receive("EHLO client.test\r\n"));
    Assert::false($server->closing());
    Assert::same("221 2.0.0 Bye\r\n", $server->receive("QUIT\r\n"));
    Assert::true($server->closing());
    Assert::same(1, $server->connections());
    Assert::same(['EHLO client.test', 'QUIT'], \array_column($server->commands(), 'line'));
    $server->assertClean();
});

test('FakeSmtpServer: a whole transaction; the message is de-stuffed and recorded', function () use ($greeted): void {
    $server = $greeted(['rcpt' => ['Bad@X.test' => '550 5.1.1 no such user']]);
    Assert::same("250 2.1.0 Sender OK\r\n250 2.1.5 Recipient OK\r\n550 5.1.1 no such user\r\n",
        $server->receive("MAIL FROM:<a@x.test> SIZE=100\r\nRCPT TO:<b@x.test>\r\nRCPT TO:<bad@x.test>\r\n"));
    Assert::same("354 End data with <CR><LF>.<CR><LF>\r\n", $server->receive("DATA\r\n"));
    Assert::same('', $server->receive("Subject: x\r\n\r\n..leading dot\r\n"));
    Assert::same("250 2.0.0 Ok: queued as FAKE1\r\n", $server->receive(".\r\n"));
    Assert::same([['connection' => 1, 'from' => 'a@x.test', 'mailParams' => ['SIZE=100'], 'to' => ['b@x.test'],
        'data' => "Subject: x\r\n\r\n.leading dot\r\n"]], $server->messages());
    Assert::same([1, 3, 1, 1], $server->writes());
    $server->assertClean();
});

dataset('FakeSmtpServer: the violations a client can commit', [
    'two commands without PIPELINING' => [['extensions' => []], ["MAIL FROM:<a@x>\r\nRCPT TO:<b@x>\r\n"], 'without PIPELINING'],
    'DATA inside a group' => [[], ["MAIL FROM:<a@x>\r\nRCPT TO:<b@x>\r\nDATA\r\nRSET\r\n"], 'DATA was not the last'],
    'a bare LF' => [[], ["NOOP\n"], 'bare LF'],
    'the terminator with the data' => [[], ["MAIL FROM:<a@x>\r\n", "RCPT TO:<b@x>\r\n", "DATA\r\n", "body\r\n.\r\n"], 'not in a write of its own'],
    'bytes after the terminator' => [[], ["MAIL FROM:<a@x>\r\n", "RCPT TO:<b@x>\r\n", "DATA\r\n", "body\r\n", ".\r\nQUIT\r\n"], 'followed the terminator'],
    'a bare LF in the data' => [[], ["MAIL FROM:<a@x>\r\n", "RCPT TO:<b@x>\r\n", "DATA\r\n", "a\nb\r\n", ".\r\n"], 'bare CR or LF in the message'],
    'an unadvertised parameter' => [['extensions' => ['PIPELINING']], ["MAIL FROM:<a@x> SMTPUTF8\r\n"], 'SMTPUTF8 was not advertised'],
    'a write after QUIT' => [[], ["QUIT\r\n", "NOOP\r\n"], 'after the server closed'],
    '"*" in the XOAUTH2 error step' => [[], ['AUTH XOAUTH2 ' . \base64_encode("user=x\x01auth=Bearer y\x01\x01") . "\r\n", "*\r\n"], '"*" answered'],
], function (array $profile, array $writes, string $expected) use ($greeted): void {
    $server = $greeted($profile);
    foreach ($writes as $write) {
        $server->receive($write);
    }
    Assert::true(\str_contains(\implode("\n", $server->violations()), $expected), 'reported: ' . \implode('; ', $server->violations()));
    Assert::throws(AssertionFailed::class, fn () => $server->assertClean());
});

dataset('FakeSmtpServer: the reply rules', [
    'MAIL before EHLO' => [[], false, "MAIL FROM:<a@x>\r\n", '503 5.5.1'],
    'RCPT before MAIL' => [[], true, "RCPT TO:<b@x>\r\n", '503 5.5.1'],
    'DATA without recipients' => [[], true, "MAIL FROM:<a@x>\r\n", '250', "DATA\r\n", '554 5.5.1'],
    'AUTH required' => [['requireAuth' => true], true, "MAIL FROM:<a@x>\r\n", '530 5.7.0'],
    'TLS required' => [['requireTls' => true], true, "MAIL FROM:<a@x>\r\n", '530 5.7.0'],
    'SIZE over the limit' => [['sizeLimit' => 100], true, "MAIL FROM:<a@x> SIZE=101\r\n", '552 5.3.4'],
    'an unknown command' => [[], true, "VRFY x\r\n", '500 5.5.2'],
    'STARTTLS not offered' => [[], true, "STARTTLS\r\n", '503 5.5.1'],
    'an overlong line' => [[], true, 'NOOP ' . \str_repeat('x', 510) . "\r\n", '500 5.5.2'],
    'an overlong AUTH line' => [[], true, 'AUTH PLAIN ' . \str_repeat('A', 510) . "\r\n", '500 5.5.6'],
    'an unknown mechanism' => [[], true, "AUTH CRAM-MD5\r\n", '504 5.5.4'],
    'a 554 greeting serves only QUIT' => [['greeting' => '554 no service'], false, "EHLO x\r\n", '503 5.5.1', "QUIT\r\n", '221'],
    'EHLO replaced' => [['ehloReply' => '502 5.5.1 no EHLO'], false, "EHLO x\r\n", '502 5.5.1', "HELO x\r\n", '250 mx.test'],
], function (array $profile, bool $ehlo, string ...$exchange): void {
    $server = new FakeSmtpServer($profile);
    $server->connect();
    if ($ehlo) {
        $server->receive("EHLO client.test\r\n");
    }
    for ($i = 0; $i < \count($exchange); $i += 2) {
        Assert::true(\str_starts_with($server->receive($exchange[$i]), $exchange[$i + 1]), "{$exchange[$i]} → {$exchange[$i + 1]}");
    }
});

test('FakeSmtpServer: STARTTLS, a new epoch, the TLS extensions', function (): void {
    $server = new FakeSmtpServer(['starttls' => true, 'tlsExtensions' => ['AUTH PLAIN', 'STARTTLS']]);
    $server->connect();
    Assert::contains("250 STARTTLS\r\n", $server->receive("EHLO a\r\n"));
    Assert::same("220 2.0.0 Ready to start TLS\r\n", $server->receive("STARTTLS\r\n"));
    Assert::true($server->tlsPending());
    $server->tlsStarted();
    Assert::same("503 5.5.1 EHLO/HELO first\r\n", $server->receive("MAIL FROM:<a@x>\r\n"), 'nothing survives the handshake');
    Assert::same("250-mx.test greets a\r\n250 AUTH PLAIN\r\n", $server->receive("EHLO a\r\n"), 'STARTTLS is not offered under TLS');
    Assert::throws(\LogicException::class, fn () => $server->tlsStarted());
});

test('FakeSmtpServer: the test accounts for PLAIN, LOGIN and XOAUTH2, and the XOAUTH2 JSON failure', function () use ($greeted): void {
    $server = $greeted();
    Assert::same("235 2.7.0 Authentication successful\r\n", $server->receive('AUTH PLAIN '
        . \base64_encode("\0" . FakeSmtpServer::USER . "\0" . FakeSmtpServer::PASSWORD) . "\r\n"));
    Assert::same("503 5.5.1 Already authenticated, or inside a transaction\r\n", $server->receive("AUTH LOGIN\r\n"));

    $server = $greeted();
    Assert::same('334 ' . \base64_encode('Username:') . "\r\n", $server->receive("AUTH LOGIN\r\n"));
    Assert::same('334 ' . \base64_encode('Password:') . "\r\n", $server->receive(\base64_encode(FakeSmtpServer::USER) . "\r\n"));
    Assert::same("535 5.7.8 Authentication credentials invalid\r\n", $server->receive(\base64_encode('wrong') . "\r\n"));

    $server = $greeted();
    $expired = \base64_encode('user=' . FakeSmtpServer::USER . "\x01auth=Bearer " . FakeSmtpServer::EXPIRED_TOKEN . "\x01\x01");
    $reply = $server->receive("AUTH XOAUTH2 {$expired}\r\n");
    Assert::same(FakeSmtpServer::OAUTH_ERROR, \json_decode(\base64_decode(\substr($reply, 4, -2), true), true));
    Assert::same("535 5.7.8 Username and Password not accepted\r\n", $server->receive("\r\n"));
    $valid = \base64_encode('user=' . FakeSmtpServer::USER . "\x01auth=Bearer " . FakeSmtpServer::TOKEN . "\x01\x01");
    Assert::same("334 \r\n", $server->receive("AUTH XOAUTH2\r\n"));
    Assert::same("235 2.7.0 Authentication successful\r\n", $server->receive("{$valid}\r\n"));
    Assert::same([false, true], \array_column($server->auths(), 'ok'));
    Assert::same([true, false], \array_column($server->auths(), 'initial'));
    $server->assertClean();
});

test('FakeSmtpServer: hooks see the connection context and may replace any reply', function (): void {
    $seen = [];
    $server = new FakeSmtpServer(['hooks' => [
        'mail' => static function (array $ctx) use (&$seen): ?string {
            $seen[] = $ctx;
            return $ctx['messages'] >= 1 ? '452 4.5.3 one message per connection' : null;
        },
        'rcpt' => static fn (array $ctx, string $path): ?string => $ctx['accepted'] >= 1 ? '452 4.5.3 one recipient' : null,
        'final' => static fn (array $ctx, array $message): ?string => \str_contains($message['data'], 'spam') ? '554 5.7.1 spam' : null,
    ]]);
    $server->connect();
    $server->receive("EHLO a\r\n");
    $server->receive("MAIL FROM:<a@x>\r\n");
    Assert::same("250 2.1.5 Recipient OK\r\n452 4.5.3 one recipient\r\n", $server->receive("RCPT TO:<b@x>\r\nRCPT TO:<c@x>\r\n"));
    $server->receive("DATA\r\n");
    $server->receive("ham\r\n");
    Assert::same("250 2.0.0 Ok: queued as FAKE1\r\n", $server->receive(".\r\n"));
    Assert::same("452 4.5.3 one message per connection\r\n", $server->receive("MAIL FROM:<a@x>\r\n"));
    Assert::same([1, false, null, 0, 0, 0, 0], \array_values($seen[0]));
    Assert::same(1, $seen[1]['messages']);
    Assert::same(1, $seen[1]['total']);
    $server->connect();
    $server->receive("EHLO a\r\n");
    Assert::same("250 2.1.0 Sender OK\r\n", $server->receive("MAIL FROM:<a@x>\r\n"), 'a new connection');
});

test('FakeSmtpServer: an unknown profile key is refused', function (): void {
    Assert::throws(\LogicException::class, fn () => new FakeSmtpServer(['pipelining' => false]));
});

test('FakeSmtpServer: the in-memory transport', function (): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock();
    $connector = $server->connector($clock);
    $io = $connector->connect('mx.test', 25, 30.0, null);
    Assert::same([['mx.test', 25]], $connector->calls);
    Assert::true($io->pollReadable());
    Assert::same('220 mx', $io->readSome(6, 1.0));
    Assert::same(".test ESMTP fake\r\n", $io->readSome(100, 1.0));
    Assert::false($io->pollReadable());
    $before = $clock->monotonic();
    Assert::same(IoEvent::Timeout, $io->readSome(100, 5.0));
    Assert::true($clock->monotonic() - $before >= 5.0, 'a read with nothing to come waits its timeout out');
    Assert::same(6, $io->writeSome("NOOP\r\n", 1.0));
    Assert::same(6, $io->writeSome("NOOP\r\n", 1.0));
    Assert::contains('still unread', $server->violations()[0]);
    Assert::same(['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []], $io->enableTls([], 0));
    Assert::same(0, $io->unreadBytes());
    Assert::same(['127.0.0.1:50123', '127.0.0.1:25'], [$io->localName(), $io->peerName()]);
    $io->readSome(1000, 1.0);
    $io->writeSome("QUIT\r\n", 1.0);
    Assert::same("221 2.0.0 Bye\r\n", $io->readSome(1000, 1.0));
    Assert::same(IoEvent::Eof, $io->readSome(1000, 1.0));
    Assert::same(IoEvent::Error, $io->writeSome("NOOP\r\n", 1.0));
    $io->close();
    Assert::same(IoEvent::Error, $io->readSome(10, 1.0));
});

test('FakeSmtpServer: rcptLimit gives 452 after N; afterLimit answers the rest of the same write only', function () use ($greeted): void {
    $server = $greeted(['rcptLimit' => 2, 'afterLimit' => '550 5.5.3 Too many recipients']);
    Assert::same("250 2.1.0 Sender OK\r\n250 2.1.5 Recipient OK\r\n250 2.1.5 Recipient OK\r\n452 4.5.3 Too many recipients\r\n"
        . "550 5.5.3 Too many recipients\r\n", $server->receive("MAIL FROM:<a@x>\r\nRCPT TO:<b1@x>\r\nRCPT TO:<b2@x>\r\n"
        . "RCPT TO:<b3@x>\r\nRCPT TO:<b4@x>\r\n"));
    Assert::same("452 4.5.3 Too many recipients\r\n", $server->receive("RCPT TO:<b5@x>\r\n"), 'a later write: the limit reply again');
    $server->receive("RSET\r\n");
    Assert::same("250 2.1.0 Sender OK\r\n250 2.1.5 Recipient OK\r\n", $server->receive("MAIL FROM:<a@x>\r\nRCPT TO:<c@x>\r\n"),
        'a new transaction starts over');
    $server->assertClean();
});

test('FakeSmtpServer: mailLimit (452 to MAIL) and closeAfter (421) count messages per connection', function (): void {
    $deliver = static function (FakeSmtpServer $server): string {
        $out = $server->receive("MAIL FROM:<a@x>\r\n");
        if (!\str_starts_with($out, '250')) {
            return $out;
        }
        $server->receive("RCPT TO:<b@x>\r\n");
        $server->receive("DATA\r\n");
        $server->receive("x\r\n");
        return $server->receive(".\r\n");
    };
    $server = new FakeSmtpServer(['mailLimit' => 1]);
    $server->connect();
    $server->receive("EHLO c.test\r\n");
    Assert::contains('queued', $deliver($server));
    Assert::same("452 4.5.3 Too many messages on this connection\r\n", $deliver($server));
    Assert::false($server->closing());
    $server->connect();
    $server->receive("EHLO c.test\r\n");
    Assert::contains('queued', $deliver($server), 'a new connection starts over');

    $server = new FakeSmtpServer(['closeAfter' => 1]);
    $server->connect();
    $server->receive("EHLO c.test\r\n");
    Assert::contains('queued', $deliver($server));
    Assert::same("421 4.7.0 Too many messages, closing connection\r\n", $deliver($server));
    Assert::true($server->closing());
    $server->assertClean();
});

test('FakeSmtpServer: limits advertises LIMITS and records a client that exceeds RCPTMAX or MAILMAX', function (): void {
    $server = new FakeSmtpServer(['limits' => ['RCPTMAX' => 1, 'MAILMAX' => 1], 'extensions' => ['PIPELINING']]);
    $server->connect();
    Assert::same("250-mx.test greets c.test\r\n250-PIPELINING\r\n250 LIMITS RCPTMAX=1 MAILMAX=1\r\n", $server->receive("EHLO c.test\r\n"));
    Assert::same("250 2.1.0 Sender OK\r\n250 2.1.5 Recipient OK\r\n452 4.5.3 Too many recipients (RCPTMAX)\r\n",
        $server->receive("MAIL FROM:<a@x>\r\nRCPT TO:<b@x>\r\nRCPT TO:<c@x>\r\n"));
    $server->receive("RSET\r\n");
    Assert::same("452 4.5.3 Too many transactions on this connection (MAILMAX)\r\n", $server->receive("MAIL FROM:<a@x>\r\n"));
    Assert::count(2, $server->violations());
    Assert::contains('RCPTMAX=1', $server->violations()[0]);
    Assert::contains('MAILMAX=1', $server->violations()[1]);
});

test('FakeSmtpServer: hangUp() sends its last words, then EOF, on the current connection only', function (): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock();
    $connector = $server->connector($clock);
    $first = $connector->connect('mx.test', 25, 30.0, null);
    $first->readSome(1000, 1.0);
    $first->close();
    $io = $connector->connect('mx.test', 25, 30.0, null);
    $io->readSome(1000, 1.0);
    Assert::false($io->pollReadable());
    $server->hangUp("421 4.4.2 Idle timeout\r\n");
    Assert::true($io->pollReadable());
    Assert::same("421 4.4.2 Idle timeout\r\n", $io->readSome(1000, 1.0));
    Assert::same(IoEvent::Eof, $io->readSome(1000, 1.0));
    Assert::same(IoEvent::Error, $io->writeSome("NOOP\r\n", 1.0));
    Assert::same(IoEvent::Error, $first->readSome(10, 1.0), 'the old, closed connection gets nothing');
    $server->assertClean();
});
