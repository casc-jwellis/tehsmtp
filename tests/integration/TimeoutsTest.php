<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Timeouts;
use Tehsmtp\Tls;

/*
 * Timeouts against real sockets (§3.10, I6): a server that stalls, trickles, stops reading or hangs up
 * at a chosen point, and the client's deadlines on the real clock. Every case is bounded to a fraction
 * of a second or two (Timeouts of 0.4-0.6 s; no pcntl watchdog exists on Windows): each asserts that
 * the time was really waited (a reply that never came is not an instant failure) and that it was
 * not waited much longer (an absolute deadline per reply, where fgets() would re-arm on every byte).
 *
 * The fault vocabulary is in tests/support/fakeserver.php.
 */

/** Runs $fn; returns [the throwable or null, elapsed seconds]. */
$timed = static function (\Closure $fn): array {
    $start = \hrtime(true);
    $thrown = null;
    try {
        $fn();
    } catch (\Throwable $e) {
        $thrown = $e;
    }
    return [$thrown, (\hrtime(true) - $start) / 1e9];
};

/** Asserts that $seconds is about $timeout: waited, and not much longer. */
$about = static function (float $seconds, float $timeout, string $what = ''): void {
    Assert::true($seconds >= $timeout * 0.75, "{$what}: failed after only {$seconds} s, long before the {$timeout} s timeout");
    Assert::true($seconds < $timeout + 1.5, "{$what}: took {$seconds} s for a {$timeout} s timeout");
};

dataset('timeouts: a server that stops answering at each stage: Timeout at that Stage, Transient, nothing committed (§3.10, I6)', [
    'greeting' => [['on' => 'greeting', 'do' => 'stall'], ['greeting' => 0.4], Stage::Greeting, 0.4],
    'EHLO' => [['on' => '^EHLO', 'do' => 'stall'], ['command' => 0.4], Stage::Ehlo, 0.4],
    'MAIL (pipelined with RCPT)' => [['on' => '^MAIL', 'do' => 'stall'], ['command' => 0.4], Stage::Mail, 0.4],
    'DATA (the 354)' => [['on' => '^DATA', 'do' => 'stall'], ['data' => 0.4], Stage::Data, 0.4],
], function (array $fault, array $timeouts, Stage $stage, float $seconds) use ($timed, $about): void {
    $server = ServerProcess::start(['faults' => [$fault]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(...$timeouts)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Timeout, $e->reason);
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::same($stage, $e->stage);
        Assert::true($e->retrySafe, 'nothing was committed');
        $about($elapsed, $seconds, $stage->name);
        Assert::same([], $server->messages());
        $mailer->close();
    } finally {
        $server->stop();
    }
});

dataset('timeouts: a server that trickles one byte at a time hits the ABSOLUTE deadline of the reply (I6)', [
    'greeting' => [['on' => 'greeting', 'do' => 'trickle', 'ms' => 100], ['greeting' => 0.5], Stage::Greeting],
    'EHLO reply' => [['on' => '^EHLO', 'do' => 'trickle', 'ms' => 100], ['command' => 0.5], Stage::Ehlo],
], function (array $fault, array $timeouts, Stage $stage) use ($timed, $about): void {
    // The reply is 25 to 150 bytes at 100 ms each: 2.5 s or more. A per-read timeout (fgets) would never fire.
    $server = ServerProcess::start(['faults' => [$fault]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(...$timeouts)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Timeout, $e->reason);
        Assert::same($stage, $e->stage);
        $about($elapsed, 0.5, 'trickle');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: a slow but steady server within the deadline is fine: the limit is per reply, not per read', function (): void {
    // 25 bytes, each in a write of its own a few milliseconds apart (Windows sleeps in steps of about 15 ms): 0.1 to 0.4 s.
    $server = ServerProcess::start(['faults' => [['on' => 'greeting', 'do' => 'trickle', 'ms' => 4]]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(greeting: 3.0)]);
        Assert::true($mailer->send(IntegrationKit::message())->ok());
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: no final reply: DeliveryUnknownException within Timeouts->final; the Mailer then recovers on a new connection (I7)', function () use ($timed, $about): void {
    $server = ServerProcess::start(['faults' => [['on' => 'final', 'do' => 'stall', 'connection' => 1]]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(final: 0.5, quit: 0.3)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(DeliveryUnknownException::class, $e);
        Assert::same(Stage::Final, $e->stage);
        Assert::same(Outcome::Unknown, $e->result->recipients[0]->outcome);
        $about($elapsed, 0.5, 'final');
        Assert::same(1, \count($server->messages()), 'the server stored the message although the client never saw the reply');

        // Not re-sent automatically; the caller decides. A new send opens a new connection and works.
        Assert::true($mailer->send(IntegrationKit::message('carol@example.test'))->ok());
        Assert::same(2, $server->records()['connections']);
        Assert::same([['bob@example.test'], ['carol@example.test']], \array_column($server->messages(), 'to'));
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: a trickled final reply is also cut off by the deadline and is Unknown (I6, I7)', function () use ($timed, $about): void {
    $server = ServerProcess::start(['faults' => [['on' => 'final', 'do' => 'trickle', 'ms' => 100]]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(final: 0.5, quit: 0.3)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(DeliveryUnknownException::class, $e);
        $about($elapsed, 0.5, 'trickled final');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: a server that stops reading: the body write times out per slice; Transient, the terminator is never sent (I5, I6)', function () use ($timed): void {
    $dir = Runner::tempDir('timeouts-body');
    $server = ServerProcess::start(['profile' => ['extensions' => ['PIPELINING', '8BITMIME']], 'faults' => [['on' => '^DATA', 'do' => 'stop-reading']]]);
    try {
        // Bigger than any socket buffer pair (Windows loopback fills up at about a megabyte; Linux autotunes to several).
        $file = IntegrationKit::patternFile($dir, 'huge.bin', 18 * 1024 * 1024);
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(block: 0.5, quit: 0.3)]);
        $message = IntegrationKit::message()->attach($file, type: 'application/octet-stream');
        [$e, $elapsed] = $timed(static fn () => $mailer->send($message));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Timeout, $e->reason);
        Assert::same(Stage::Body, $e->stage);
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::true($e->retrySafe, 'the terminator was never written: nothing was delivered');
        Assert::true($elapsed < 6.0, "took {$elapsed} s");
        Assert::same([], $server->messages());
        $mailer->close();
    } finally {
        $server->stop();
        Runner::removeTree($dir);
    }
});

test('timeouts: a TLS handshake that never completes is bounded by Timeouts->connect (STARTTLS), no QUIT, Transient (V10, K3)', function () use ($timed, $about): void {
    CertFactory::require();
    // The server sends its 220 and then never starts its side of the handshake.
    $server = IntegrationKit::tlsServer('starttls', ['faults' => [['on' => '^STARTTLS', 'do' => 'stop-reading']]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'timeouts' => new Timeouts(connect: 0.5)] + IntegrationKit::verified());
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Timeout, $e->reason);
        Assert::same(Stage::Tls, $e->stage);
        Assert::same(Outcome::Transient, $e->outcome);
        $about($elapsed, 0.5, 'STARTTLS handshake');
        Assert::same(['EHLO', 'STARTTLS'], IntegrationKit::verbs($server->commandLines()), 'no QUIT into a dead handshake');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: an implicit handshake against a server that says nothing is bounded by Timeouts->connect (V10)', function () use ($timed, $about): void {
    CertFactory::require();
    $server = ServerProcess::start(['faults' => [['on' => 'greeting', 'do' => 'stall']]]);   // a plain server that never answers a ClientHello
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::Implicit, 'timeouts' => new Timeouts(connect: 0.5)] + IntegrationKit::verified());
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Timeout, $e->reason);
        Assert::same(Stage::Tls, $e->stage);
        $about($elapsed, 0.5, 'implicit handshake');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: a refused connection is Connect, Transient, within about Timeouts->connect', function () use ($timed): void {
    $server = ServerProcess::start();
    $port = $server->port();
    $server->stop();   // nothing listens on $port any more
    $mailer = new \Tehsmtp\Mailer('127.0.0.1', port: $port, tls: Tls::None, helo: IntegrationKit::HELO, timeouts: new Timeouts(connect: 0.6));
    [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
    Assert::instanceOf(SmtpException::class, $e);
    Assert::same(Reason::Connect, $e->reason);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Connect, $e->stage);
    Assert::true($e->retrySafe);
    Assert::true($elapsed < 3.0, "took {$elapsed} s");
});

test('timeouts: a greeting line over 16 KiB is a Protocol error at once, not a wait (I6, P17)', function () use ($timed): void {
    $server = ServerProcess::start(['profile' => ['greeting' => '220 ' . \str_repeat('a', 20000)]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(greeting: 5.0)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Protocol, $e->reason);
        Assert::same(Stage::Greeting, $e->stage);
        Assert::true($elapsed < 2.0, "took {$elapsed} s");
        Assert::false(\str_contains($e->getMessage(), \str_repeat('a', 300)), 'server text in a message is cut');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('timeouts: a reply of more than 256 lines is a Protocol error (I6)', function () use ($timed): void {
    $lines = [];
    for ($i = 0; $i < 300; $i++) {
        $lines[] = "220-line {$i}";
    }
    $server = ServerProcess::start(['profile' => ['greeting' => \implode("\r\n", $lines) . "\r\n220 done"]]);
    try {
        $mailer = IntegrationKit::mailer($server, ['timeouts' => new Timeouts(greeting: 5.0)]);
        [$e, $elapsed] = $timed(static fn () => $mailer->send(IntegrationKit::message()));
        Assert::instanceOf(SmtpException::class, $e);
        Assert::same(Reason::Protocol, $e->reason);
        Assert::true($elapsed < 2.0, "took {$elapsed} s");
        $mailer->close();
    } finally {
        $server->stop();
    }
});
