<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\Connector;
use Tehsmtp\IoEvent;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Rendered;
use Tehsmtp\Scope;
use Tehsmtp\Session;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Timeouts;
use Tehsmtp\Wire;

/*
 * The body (§3.9, I5): streamed through the DotStuffer in WRITE_SLICE slices, the terminator in a
 * write of its own, never "." after a failure; write failures read the server's explanation;
 * the per-slice and total body timeouts (§3.10).
 */

const BODY_ENVELOPE = ['C* MAIL FROM:<a@x.test> ⏎ RCPT TO:<b@x.test>', 'S: 250 ok', 'S: 250 ok', 'C: DATA', 'S: 354 go ahead'];
const BODY_HEADERS = "From: <a@x.test>\r\nTo: <b@x.test>\r\nSubject: body\r\n";

/** The whole DATA stream, stuffed the slow way: every line that starts with "." gets one more. */
$stuffed = static fn (string $data): string => (string) \preg_replace('/^\./m', '..', $data);

/** @return array{array, \Tehsmtp\Session, ScriptedStream, \ArrayObject} */
$send = static function (Rendered $rendered, array $script, ?Timeouts $timeouts = null): array {
    [$s, $io, $log] = SessionHarness::ready(\array_merge(BODY_ENVELOPE, $script), ['PIPELINING', 'ENHANCEDSTATUSCODES'],
        $timeouts === null ? [] : ['timeouts' => $timeouts]);
    return [$s->transaction($rendered, 'a@x.test', [], ['b@x.test']), $s, $io, $log];
};

$cases = [
    'a leading dot' => [".hidden\r\n"],
    'a lone dot line' => ["a\r\n.\r\nb\r\n"],
    'CRLF.CRLF inside the body' => ["one\r\n.\r\n\r\n.\r\nQUIT\r\n"],
    'two dots' => ["..\r\n...\r\n"],
    'dots after a blank line' => ["\r\n.\r\n"],
    'no dots' => ["plain text\r\nsecond line\r\n"],
    'an empty body' => [''],
];

dataset('body: the data is the headers, CRLF and the body, dot-stuffed; the terminator is its own write (I5)', $cases,
    function (string $body) use ($send, $stuffed): void {
        [$tx, $s, $io, $log] = $send(SessionHarness::rendered($body, BODY_HEADERS), ['!body', 'C: .', 'S: 250 2.0.0 ok']);
        Assert::same(Outcome::Success, $tx['outcome']);
        $data = $stuffed(BODY_HEADERS . "\r\n" . $body);
        Assert::bytes($data, $io->bodies()[0]);
        $writes = $io->writes();
        Assert::same(".\r\n", $writes[\count($writes) - 1], 'the terminator alone, in the last write');
        Assert::same(1, \substr_count(\implode('', $writes), "\r\n.\r\n"), 'the only CRLF.CRLF on the wire is the terminator');
        Assert::contains('C: [body ' . \strlen($data) . ' octets]', $log->getArrayCopy());
        Assert::same(State::Ready, $s->state());
        $io->assertDone();
    });

dataset('body: the FakeSmtpServer de-stuffs exactly the rendered bytes', $cases, function (string $body): void {
    $rendered = SessionHarness::rendered($body, BODY_HEADERS);
    $server = new FakeSmtpServer();
    $clock = new FixedClock(step: 0.001);
    $s = new \Tehsmtp\Session($server->connector($clock), new Timeouts(), $clock, null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    Assert::same(Outcome::Success, $s->transaction($rendered, 'a@x.test', [], ['b@x.test'])['outcome']);
    Assert::bytes(BODY_HEADERS . "\r\n" . $body, $server->messages()[0]['data']);
    $server->assertClean();
});

dataset('body: 64 KiB-multiple bodies, with dots and CRLFs at the chunk boundaries (V6)', [
    'exactly 65536' => [1, \str_repeat('a', 65534) . "\r\n"],
    '131072, a dot line starting at the boundary' => [2, \str_repeat('a', 65534) . "\r\n." . \str_repeat('b', 65533) . "\r\n"],
    '131072, a CRLF split by the boundary, then a dot' => [2, \str_repeat('a', 65535) . "\r\n." . \str_repeat('c', 65532) . "\r\n"],
    '196608, dot lines at both boundaries' => [3, \str_repeat('a', 65534) . "\r\n." . \str_repeat('b', 65533) . "\r\n."
        . \str_repeat('c', 65533) . "\r\n"],
], function (int $k, string $body) use ($send, $stuffed): void {
    Assert::same(65536 * $k, \strlen($body));
    [$tx, , $io] = $send(SessionHarness::rendered($body, BODY_HEADERS), ['!body', 'C: .', 'S: 250 ok']);
    Assert::same(Outcome::Success, $tx['outcome']);
    Assert::bytes($stuffed(BODY_HEADERS . "\r\n" . $body), $io->bodies()[0]);
    foreach (\array_slice($io->writes(), 3, -1) as $write) {
        Assert::true(\strlen($write) <= Wire::WRITE_SLICE, 'written in WRITE_SLICE slices');
    }
    $io->assertDone();
});

test('body: the chunk-invariance property: random bodies of dots and line breaks, stuffed like the whole string (V6)',
    function () use ($send, $stuffed): void {
        Prop::forAll(
            static function (Prop $p): string {
                $lines = [];
                for ($i = $p->int(0, 12); $i > 0; $i--) {
                    $lines[] = $p->from('.a', 0, 4);
                }
                return $lines === [] ? '' : \implode("\r\n", $lines) . "\r\n";
            },
            static function (string $body) use ($send, $stuffed): bool {
                [$tx, , $io] = $send(SessionHarness::rendered($body, BODY_HEADERS), ['!body', 'C: .', 'S: 250 ok']);
                return $tx['outcome'] === Outcome::Success && $io->bodies()[0] === $stuffed(BODY_HEADERS . "\r\n" . $body);
            },
            60,
        );
    });

test('body: bodies are never logged, only their size (§8.5)', function () use ($send): void {
    [, , , $log] = $send(SessionHarness::rendered("the secret plan\r\n", BODY_HEADERS), ['!body', 'C: .', 'S: 250 ok']);
    Assert::notContains('secret plan', SessionHarness::logText($log));
    Assert::notContains('Subject: body', SessionHarness::logText($log));
});

test('body: every slice write gets Timeouts->block, and so does the terminator; commands get Timeouts->command', function (): void {
    $rendered = SessionHarness::rendered(\str_repeat("0123456789abcdef\r\n", 2000), BODY_HEADERS);
    $io = new ScriptedStream(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['PIPELINING']), BODY_ENVELOPE,
        ['!body', 'C: .', 'S: 250 ok']), new FixedClock(step: 0.001));
    // A decorator that records the timeout of every write.
    $spy = new class ($io) implements ByteStream {
        /** @var list<array{int, float}> */
        public array $writes = [];

        public function __construct(private ScriptedStream $io)
        {
        }

        public function readSome(int $max, float $timeout): string|IoEvent
        {
            return $this->io->readSome($max, $timeout);
        }

        public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
        {
            $this->writes[] = [\strlen($bytes), $timeout];
            return $this->io->writeSome($bytes, $timeout);
        }

        public function enableTls(array $context, int $cryptoMethod): array
        {
            return $this->io->enableTls($context, $cryptoMethod);
        }

        public function unreadBytes(): int
        {
            return $this->io->unreadBytes();
        }

        public function pollReadable(): bool
        {
            return $this->io->pollReadable();
        }

        public function localName(): ?string
        {
            return $this->io->localName();
        }

        public function peerName(): ?string
        {
            return $this->io->peerName();
        }

        public function lastWarnings(): array
        {
            return $this->io->lastWarnings();
        }

        public function lastDeprecations(): array
        {
            return $this->io->lastDeprecations();
        }

        public function close(): void
        {
            $this->io->close();
        }
    };
    $connector = new class ($spy) implements Connector {
        public function __construct(private ByteStream $stream)
        {
        }

        public function connect(string $address, int $port, float $timeout, ?string $bindTo): ByteStream
        {
            return $this->stream;
        }
    };
    $s = new Session($connector, new Timeouts(command: 11.0, block: 9.0), $io->clock(), null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, true);
    Assert::same(Outcome::Success, $s->transaction($rendered, 'a@x.test', [], ['b@x.test'])['outcome']);
    $timeouts = \array_column($spy->writes, 1);
    Assert::same([11.0, 11.0, 11.0], \array_slice($timeouts, 0, 3), 'EHLO, the group and DATA');
    Assert::true(\count($timeouts) > 6, 'the body took several slices');
    Assert::same([9.0], \array_values(\array_unique(\array_slice($timeouts, 3))), 'every slice and the terminator');
    foreach (\array_slice($spy->writes, 3) as [$length]) {
        Assert::true($length <= Wire::WRITE_SLICE);
    }
    $io->assertDone();
});

test('body: bodyTotal is checked between slices: overrun by at most one slice (§3.10)', function () use ($send): void {
    $rendered = SessionHarness::rendered(\str_repeat("x\r\n", 10000), BODY_HEADERS);
    [$tx, $s, $io] = $send($rendered, ['!body', '!advance 11', '!timeout'], new Timeouts(bodyTotal: 10.0));
    Assert::same(Outcome::Transient, $tx['outcome']);
    Assert::same(Reason::Timeout, $tx['error']->reason);
    Assert::same(Stage::Body, $tx['error']->stage);
    Assert::contains('bodyTotal', $tx['error']->getMessage());
    Assert::true($tx['error']->retrySafe, 'nothing was delivered');
    Assert::notContains(".\r\n", $io->writes(), 'never the terminator after a failure (I5)');
    Assert::same(State::Broken, $s->state());
    Assert::same(['Transient', 'local 451 4.4.2 no reply from the server (timeout)'],
        [$tx['recipients'][0]['outcome']->name, 'local ' . $tx['recipients'][0]['reply']]);
});

test('body: a write failure reads the server\'s explanation within Timeouts->quit: a 5yz makes it Permanent', function () use ($send): void {
    $rendered = SessionHarness::rendered(\str_repeat("line\r\n", 100), BODY_HEADERS);
    [$tx, $s, $io] = $send($rendered, ['!body', '!write-fail after=100', 'S: 552 5.3.4 message too big'], new Timeouts(quit: 4.0));
    $e = $tx['error'];
    Assert::same(Reason::Rejected, $e->reason);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::Body, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::same('[body]', $e->command);
    Assert::same('552 5.3.4 message too big', (string) $e->reply);
    Assert::same(Reason::ConnectionLost, $e->getPrevious()?->reason);
    Assert::same([Outcome::Permanent, '552 5.3.4 message too big', true],
        [$tx['recipients'][0]['outcome'], (string) $tx['recipients'][0]['reply'], $tx['recipients'][0]['cascaded']]);
    $reads = $io->reads();
    Assert::true(\abs($reads[\count($reads) - 1][1] - 4.0) < 0.01, 'the explanation is awaited for Timeouts->quit');
    Assert::notContains(".\r\n", $io->writes());
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('body: a write failure with a 4yz explanation is Transient', function () use ($send): void {
    [$tx] = $send(SessionHarness::rendered(\str_repeat("line\r\n", 100), BODY_HEADERS), ['!body', '!write-fail after=80',
        'S: 451 4.3.0 disk full']);
    Assert::same(Outcome::Transient, $tx['error']->outcome);
    Assert::same(Reason::Rejected, $tx['error']->reason);
});

test('body: a write failure without an explanation is the write failure, Transient', function () use ($send): void {
    [$tx, $s, $io] = $send(SessionHarness::rendered(\str_repeat("line\r\n", 100), BODY_HEADERS), ['!body', '!write-fail after=10', '!eof']);
    Assert::same(Reason::ConnectionLost, $tx['error']->reason);
    Assert::same(Outcome::Transient, $tx['outcome']);
    Assert::same('[body]', $tx['error']->command);
    Assert::same(State::Broken, $s->state());
    $io->assertDone();
});

test('body: a write timeout mid-body is Timeout, Transient, no terminator', function () use ($send): void {
    [$tx, , $io] = $send(SessionHarness::rendered(\str_repeat("line\r\n", 100), BODY_HEADERS), ['!body', '!write-timeout', '!timeout']);
    Assert::same(Reason::Timeout, $tx['error']->reason);
    Assert::same(Stage::Body, $tx['error']->stage);
    Assert::notContains(".\r\n", $io->writes());
});

test('body: a failed terminator write is Unknown (D21): it may have left the machine', function () use ($send, $stuffed): void {
    $body = "short\r\n";
    $length = \strlen($stuffed(BODY_HEADERS . "\r\n" . $body));
    [$tx, $s, $io] = $send(SessionHarness::rendered($body, BODY_HEADERS), ['!body', "!write-fail after={$length}"]);
    Assert::same(Outcome::Unknown, $tx['outcome']);
    Assert::same(Outcome::Unknown, $tx['recipients'][0]['outcome']);
    Assert::same(null, $tx['recipients'][0]['reply']);
    Assert::same(Stage::Body, $tx['error']->stage);
    Assert::same('.', $tx['error']->command);
    Assert::false($tx['error']->retrySafe);
    Assert::same(State::Broken, $s->state());
    Assert::same(".\r\n", $io->writes()[\count($io->writes()) - 1], 'the failed write was the terminator');
    $io->assertDone();
});

test('body: a spool that cannot be read is a local failure: no terminator, Local, Transient (§3.9)', function () use ($send): void {
    $rendered = SessionHarness::rendered("body\r\n", BODY_HEADERS);
    $dir = Runner::tempDir('spool-failure');
    try {
        $spool = $rendered->spool();
        $replaced = false;
        foreach ((new \ReflectionObject($spool))->getProperties() as $property) {
            if (\is_resource($property->getValue($spool))) {
                $property->setValue($spool, \fopen("{$dir}/write-only", 'wb'));   // every fread() now fails
                $replaced = true;
            }
        }
        if (!$replaced) {
            skip('the Spool keeps no stream resource this test can replace');
        }
        [$tx, $s, $io] = $send($rendered, ['!body']);
        $e = $tx['error'];
        Assert::same(Reason::Local, $e->reason);
        Assert::same(Outcome::Transient, $e->outcome);
        Assert::same(Stage::Body, $e->stage);
        Assert::same(Scope::Transaction, $e->scope);
        Assert::same('[body]', $e->command);
        Assert::true($e->retrySafe);
        Assert::same(Reason::Local, $e->getPrevious()?->reason);
        Assert::same('451 4.3.0 local error; the message data could not be read', (string) $tx['recipients'][0]['reply']);
        Assert::notContains(".\r\n", $io->writes(), 'never "." after a local failure (P12)');
        Assert::same(State::Broken, $s->state());
        Assert::true($io->closed());
    } finally {
        $rendered->spool()->close();
        Runner::removeTree($dir);
    }
});

test('body: data that does not end with CRLF is a library bug: aborted, never "."', function (): void {
    $rendered = SessionHarness::rendered('no final line break', BODY_HEADERS);
    [$s, $io] = SessionHarness::ready(\array_merge(BODY_ENVELOPE, ['!body']));
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test']));
    Assert::notContains(".\r\n", $io->writes());
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
});
