<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\IoEvent;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\UsageException;
use Tehsmtp\Wire;

/*
 * Wire writes (§2.6, §3.7, §3.9): one buffer per line or group, loops on partial writes, body
 * slicing and the bodyTotal check, credential lines (I13); and the redaction window, transcript
 * ring, logger and warnings (§5.3, §8.5).
 */

/**
 * @param string|list<string> $script single-quoted or a list when it holds S| escapes
 * @return array{Wire, ScriptedStream}
 */
$open = static function (string|array $script, ?\Closure $logger = null): array {
    $io = new ScriptedStream($script);
    return [new Wire($io, $io->clock(), $logger), $io];
};

/** A stream that accepts at most $step bytes per writeSome() and records every call. */
$chunky = static fn (int $step): NullStream => new class ($step) extends NullStream {
    /** @var list<array{string, float}> */
    public array $calls = [];

    public function __construct(private int $step)
    {
    }

    public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
    {
        $this->calls[] = [$bytes, $timeout];
        return \min($this->step, \strlen($bytes));
    }

    /** The bytes accepted: the first $step bytes of each payload. */
    public function written(): string
    {
        return \implode('', \array_map(fn (array $c): string => \substr($c[0], 0, $this->step), $this->calls));
    }
};

test('writeLine writes the line and CRLF as ONE write and logs it', function () use ($open): void {
    $lines = [];
    [$wire, $io] = $open('C: EHLO client.test', static function (string $line) use (&$lines): void {
        $lines[] = $line;
    });
    $wire->writeLine('EHLO client.test', 300.0);
    Assert::same(["EHLO client.test\r\n"], $io->writes());
    Assert::same(['C: EHLO client.test'], $lines);
    Assert::same(['C: EHLO client.test'], $wire->transcript());
    $io->assertDone();
});

test('writeLine logs $logAs instead of the line when given', function () use ($open): void {
    [$wire, $io] = $open('C: MAIL FROM:<a@x> SIZE=10');
    $wire->writeLine('MAIL FROM:<a@x> SIZE=10', 300.0, 'MAIL FROM:<a@x> [params]');
    Assert::same(['C: MAIL FROM:<a@x> [params]'], $wire->transcript());
});

dataset('writeLine refuses CR, LF and NUL before writing anything (I3)', [
    'CR' => "RCPT TO:<a@x>\rDATA",
    'LF' => "RCPT TO:<a@x>\nDATA",
    'CRLF' => "MAIL FROM:<a@x>\r\nRCPT TO:<b@y>",
    'NUL' => "EHLO a\0b",
], function (string $line) use ($open): void {
    [$wire, $io] = $open('');
    Assert::throws(\LogicException::class, fn () => $wire->writeLine($line, 300.0), null, 'CR, LF or NUL');
    Assert::throws(\LogicException::class, fn () => $wire->writeGroup(['MAIL FROM:<a@x>', $line], 300.0));
    Assert::same([], $io->writes());
    Assert::same([], $wire->transcript());
});

test('partial writes are looped until the whole buffer is out, each with the full timeout', function () use ($chunky): void {
    $io = $chunky(3);
    $wire = new Wire($io, new FixedClock(), null);
    $wire->writeLine('RCPT TO:<someone@example.org>', 300.0);
    Assert::same("RCPT TO:<someone@example.org>\r\n", $io->written());
    Assert::count(11, $io->calls);
    Assert::same([300.0], \array_values(\array_unique(\array_column($io->calls, 1))));
});

dataset('a write timeout is Reason::Timeout at the stage of the command (§2.3)', [
    ['EHLO client.test', Stage::Ehlo, Scope::Session],
    ['HELO client.test', Stage::Helo, Scope::Session],
    ['STARTTLS', Stage::StartTls, Scope::Session],
    ['AUTH LOGIN', Stage::Auth, Scope::Session],
    ['MAIL FROM:<a@x>', Stage::Mail, Scope::Transaction],
    ['RCPT TO:<b@y>', Stage::Rcpt, Scope::Transaction],
    ['DATA', Stage::Data, Scope::Transaction],
    ['.', Stage::Body, Scope::Transaction],
    ['RSET', Stage::Rset, Scope::Session],
    ['NOOP', Stage::Idle, Scope::Session],
    ['QUIT', Stage::Quit, Scope::Session],
    ['dXNlcg==', Stage::Auth, Scope::Session],
], function (string $line, Stage $stage, Scope $scope) use ($open): void {
    [$wire, $io] = $open('!write-timeout');
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeLine($line, 30.0), Reason::Timeout);
    Assert::same($stage, $e->stage);
    Assert::same($scope, $e->scope);
    Assert::same($line, $e->command);
    Assert::same("timed out after 30 s writing {$line}", $e->getMessage());
    Assert::same(["C: {$line}"], $e->transcript, 'the attempted line is in the transcript');
    $io->assertDone();
});

test('a write error is ConnectionLost with the stream\'s warnings', function () use ($open): void {
    [$wire] = $open('!write-fail after=0');
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeLine('RSET', 30.0), Reason::ConnectionLost);
    Assert::contains('errno=10053', $e->details['phpWarnings'][0]);
    Assert::contains('connection lost writing RSET', $e->getMessage());
});

test('a partial write followed by an error fails the line', function () use ($open): void {
    [$wire, $io] = $open('!write-fail after=4');
    Assert::throws(SmtpException::class, fn () => $wire->writeLine('QUIT', 10.0), Reason::ConnectionLost);
    Assert::same(["QUIT\r\n", "\r\n"], $io->writes());
});

test('a ByteStream reporting more bytes than it was given is a contract violation', function (): void {
    $io = new class () extends NullStream {
        public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
        {
            return \strlen($bytes) + 1;
        }
    };
    $wire = new Wire($io, new FixedClock(), null);
    Assert::throws(\LogicException::class, fn () => $wire->writeLine('NOOP', 10.0), null, 'returned 7 for 6 bytes');
});

test('writeGroup writes a pipelined group as ONE write and logs each line (§3.7)', function () use ($open): void {
    [$wire, $io] = $open([
        'C* MAIL FROM:<a@x> SIZE=100 ⏎ RCPT TO:<b@y> ⏎ RCPT TO:<c@z>',
        'S| 250 2.1.0 ok\r\n250 2.1.5 ok\r\n',
        '!eof',
    ]);
    $wire->writeGroup(['MAIL FROM:<a@x> SIZE=100', 'RCPT TO:<b@y>', 'RCPT TO:<c@z>'], 300.0);
    Assert::count(1, $io->writes());
    Assert::same(['C: MAIL FROM:<a@x> SIZE=100', 'C: RCPT TO:<b@y>', 'C: RCPT TO:<c@z>'], $wire->transcript());
    $wire->readReply(Stage::Mail, 300.0, true);
    $wire->readReply(Stage::Rcpt, 300.0, true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Rcpt, 300.0, true), Reason::ConnectionLost);
    Assert::same('RCPT TO:<c@z>', $e->command, 'replies are matched to commands by order');
    $io->assertDone();
});

test('writeGroup refuses an empty group and a multi-line group over GROUP_BYTES (P14); one long line is fine', function () use ($open): void {
    [$wire, $io] = $open('C: RCPT TO:<' . \str_repeat('a', 4100) . '@x>');
    Assert::throws(\LogicException::class, fn () => $wire->writeGroup([], 300.0), null, 'empty');
    $lines = \array_fill(0, 4, 'RCPT TO:<' . \str_repeat('a', 990) . '@example.org>');
    Assert::throws(\LogicException::class, fn () => $wire->writeGroup($lines, 300.0), null, 'GROUP_BYTES');
    $wire->writeGroup(['RCPT TO:<' . \str_repeat('a', 4100) . '@x>'], 300.0);
    Assert::same(1, \count($io->writes()));
    $io->assertDone();
});

test('a group of exactly GROUP_BYTES octets is allowed', function () use ($chunky): void {
    $io = $chunky(100000);
    $wire = new Wire($io, new FixedClock(), null);
    $line = 'RCPT TO:<' . \str_repeat('b', 1000 - 2 - 14) . '@x.y>';   // 1000 octets with CRLF
    Assert::same(998, \strlen($line));
    $wire->writeGroup([$line, $line, $line, $line], 300.0);
    Assert::same(Wire::GROUP_BYTES, \strlen($io->written()));
});

test('writeSecretLine writes the value and CRLF; the transcript shows only $logAs (§5.3, I13)', function () use ($open): void {
    $lines = [];
    [$wire, $io] = $open('C: AGFsaWNlAGh1bnRlcjI=', static function (string $line) use (&$lines): void {
        $lines[] = $line;
    });
    $wire->writeSecretLine(Secret::of('AGFsaWNlAGh1bnRlcjI='), 30.0, '[redacted 20 octets]');
    Assert::same(["AGFsaWNlAGh1bnRlcjI=\r\n"], $io->writes());
    Assert::same(['C: [redacted 20 octets]'], $lines);
    Assert::same(['C: [redacted 20 octets]'], $wire->transcript());
    $io->assertDone();
});

test('writeSecretLine loops on partial writes without keeping the value', function () use ($chunky): void {
    $io = $chunky(7);
    $wire = new Wire($io, new FixedClock(), null);
    $token = \str_repeat('dG9rZW4', 300);
    $wire->writeSecretLine(Secret::of($token), 30.0, 'AUTH XOAUTH2 [redacted]');
    Assert::same($token . "\r\n", $io->written());
    Assert::same(['C: AUTH XOAUTH2 [redacted]'], $wire->transcript());
    Assert::same(0, $wire->bufferedBytes());
});

dataset('writeSecretLine refuses a value with CR, LF or NUL without writing or logging it', [
    'CRLF' => "pw\r\nRSET", 'CR' => "pw\rx", 'LF' => "pw\nx", 'NUL' => "pw\0x",
], function (string $value) use ($open): void {
    [$wire, $io] = $open('');
    $e = Assert::throws(\LogicException::class, fn () => $wire->writeSecretLine(Secret::of($value), 30.0, '[redacted]'), null, 'CR, LF or NUL');
    Assert::notContains('pw', $e->getMessage());
    Assert::same([], $io->writes());
    Assert::same([], $wire->transcript());
});

test('a failed credential write raises an exception that holds no revealed bytes and serialises (I13, V7)', function () use ($open): void {
    $password = 'c2VjcmV0LXBhc3N3b3Jk';
    [$wire] = $open(['!write-fail after=5']);
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeSecretLine(Secret::of($password), 30.0, '[redacted 20 octets]'),
        Reason::ConnectionLost);
    Assert::same(Stage::Auth, $e->stage);
    Assert::same('[redacted 20 octets]', $e->command);
    $dump = \serialize($e) . \print_r($e->getTrace(), true) . $e->getMessage() . \print_r($e->details, true);
    Assert::notContains($password, $dump);
    Assert::notContains(\substr($password, 5), $dump, 'nor the unwritten rest');
});

test('an unserialized (poisoned) Secret fails before anything is written', function () use ($open): void {
    [$wire, $io] = $open('');
    $poisoned = \unserialize(\serialize(Secret::of('x')));
    Assert::throws(UsageException::class, fn () => $wire->writeSecretLine($poisoned, 30.0, '[redacted]'));
    Assert::same([], $io->writes());
});

test('writeBody writes WRITE_SLICE slices, each one write with the block timeout (§3.10)', function () use ($chunky): void {
    $io = $chunky(1 << 20);
    $wire = new Wire($io, new FixedClock(), null);
    $body = \str_repeat("0123456789abcd\r\n", 3000);   // 48000 bytes
    $wire->writeBody($body, 180.0, null);
    Assert::same([16384, 16384, 15232], \array_map(static fn (array $c): int => \strlen($c[0]), $io->calls));
    Assert::same([180.0, 180.0, 180.0], \array_column($io->calls, 1));
    Assert::same($body, $io->written());
});

test('writeBody of nothing writes nothing', function () use ($open): void {
    [$wire, $io] = $open('');
    $wire->writeBody('', 180.0, null);
    Assert::same([], $io->writes());
    Assert::same([], $wire->transcript());
});

test('body bytes are never logged: one "[body N octets]" line appears before the next line', function () use ($open): void {
    $lines = [];
    [$wire, $io] = $open(['C: DATA', 'S: 354 go', '!body', 'C: .', 'S: 250 2.0.0 queued'], static function (string $l) use (&$lines): void {
        $lines[] = $l;
    });
    $wire->writeLine('DATA', 30.0);
    $wire->readReply(Stage::Data, 120.0, true, [354]);
    $wire->writeBody("Subject: secret words\r\n\r\n", 180.0, null);
    $wire->writeBody("line two\r\n", 180.0, null);
    $wire->writeLine('.', 180.0);
    $wire->readReply(Stage::Final, 600.0, true);
    Assert::same(['C: DATA', 'S: 354 go', 'C: [body 35 octets]', 'C: .', 'S: 250 2.0.0 queued'], $lines);
    Assert::same(["Subject: secret words\r\n\r\nline two\r\n"], $io->bodies());
    $io->assertDone();
});

test('the bodyTotal deadline is checked between slices, overrunning by at most one slice (§3.10)', function (): void {
    $clock = new FixedClock();
    $io = new class ($clock) extends NullStream {
        public int $calls = 0;

        public function __construct(private FixedClock $clock)
        {
        }

        public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
        {
            $this->calls++;
            $this->clock->advance(40.0);   // each slice takes 40 s
            return \strlen($bytes);
        }
    };
    $wire = new Wire($io, $clock, null);
    $deadline = $clock->monotonic() + 100.0;
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeBody(\str_repeat('x', 16384 * 5), 180.0, $deadline), Reason::Timeout);
    Assert::same(3, $io->calls, 'slices at 0, 40 and 80 s; the check at 120 s stops the fourth');
    Assert::same(Stage::Body, $e->stage);
    Assert::same('[body]', $e->command);
    Assert::contains('bodyTotal', $e->getMessage());
    Assert::same(['C: [body 49152 octets]'], $e->transcript);
});

test('a write failure mid-body is ConnectionLost at stage Body; the transcript counts what was written', function () use ($open): void {
    [$wire, $io] = $open("!body\n!write-fail after=20000");
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeBody(\str_repeat('y', 40000), 180.0, null), Reason::ConnectionLost);
    Assert::same(Stage::Body, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::same('[body]', $e->command);
    Assert::same(['C: [body 16384 octets]'], $e->transcript, 'the one complete slice');
    Assert::same([16384, 16384, 12768], \array_map('strlen', $io->writes()), 'a slice, a partial slice, the failed rest');
    Assert::same([\str_repeat('y', 20000)], $io->bodies(), 'the data up to the failure');
    $io->assertDone();
});

test('a terminator write failure after a complete body: "!write-fail after=<body length>" (§3.7, X6)', function () use ($open): void {
    $body = "Subject: x\r\n\r\nhello\r\n";
    [$wire, $io] = $open(['C: DATA', 'S: 354 go', '!body', '!write-fail after=' . \strlen($body)]);
    $wire->writeLine('DATA', 30.0);
    $wire->readReply(Stage::Data, 120.0, true, [354]);
    $wire->writeBody($body, 180.0, null);
    $e = Assert::throws(SmtpException::class, fn () => $wire->writeLine('.', 180.0), Reason::ConnectionLost);
    Assert::same(Stage::Body, $e->stage, 'the terminator write belongs to the body (§2.3)');
    Assert::same('.', $e->command);
    Assert::same(['C: DATA', 'S: 354 go', 'C: [body 21 octets]', 'C: .'], $e->transcript);
    Assert::same([$body], $io->bodies());
    $io->assertDone();
});

test('the redaction window: client lines and 334 challenges are hidden until the first reply that is not 334 (§5.3)', function () use ($open): void {
    $lines = [];
    [$wire, $io] = $open([
        'C: AUTH LOGIN',
        'S: 334 VXNlcm5hbWU6',
        'C: bWU=',
        'S: 334 UGFzc3dvcmQ6',
        'C: cHc=',
        'S: 235 2.7.0 Authentication successful',
        'C: MAIL FROM:<a@x>',
    ], static function (string $l) use (&$lines): void {
        $lines[] = $l;
    });
    $wire->redacting(true);
    $wire->writeLine('AUTH LOGIN', 30.0, 'AUTH LOGIN');
    $wire->readReply(Stage::Auth, 30.0, true, [334], $raw);
    Assert::same(['VXNlcm5hbWU6'], $raw, 'parsers still get the raw challenge');
    $wire->writeLine('bWU=', 30.0);
    $wire->readReply(Stage::Auth, 30.0, true, [334]);
    $wire->writeSecretLine(Secret::of('cHc='), 30.0, '[redacted 4 octets]');
    $final = $wire->readReply(Stage::Auth, 30.0, true, [334]);
    Assert::same(235, $final->code);
    $wire->writeLine('MAIL FROM:<a@x>', 30.0);
    Assert::same([
        'C: AUTH LOGIN',
        'S: 334 [challenge 12 bytes]',
        'C: [redacted 4 octets]',
        'S: 334 [challenge 12 bytes]',
        'C: [redacted 4 octets]',
        'S: 235 2.7.0 Authentication successful',
        'C: MAIL FROM:<a@x>',
    ], $lines);
    Assert::same($lines, $wire->transcript());
    $io->assertDone();
});

test('a malformed line during the redaction window is not shown', function () use ($open): void {
    [$wire] = $open('S: dXNlcg== oops');
    $wire->redacting(true);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Auth, 30.0, true, [334]), Reason::Protocol);
    Assert::same(['S: [redacted 13 bytes]'], $e->transcript);
    Assert::notContains('dXNlcg', $e->getMessage() . \implode('', $e->transcript));
});

test('redacting(false) closes the window explicitly', function () use ($open): void {
    [$wire] = $open(['C: *', 'S: 334 xyz']);
    $wire->redacting(true);
    $wire->redacting(false);
    $wire->writeLine('*', 30.0);
    $wire->readReply(Stage::Auth, 30.0, true, [334]);
    Assert::same(['C: *', 'S: 334 xyz'], $wire->transcript());
});

test('the transcript ring keeps the last RING lines; every exception carries it (§8.5)', function () use ($open): void {
    $script = [];
    for ($i = 1; $i <= 30; $i++) {
        $script[] = 'C: NOOP';
        $script[] = "S: 250 2.0.0 ok {$i}";
    }
    $script[] = '!eof';
    [$wire, $io] = $open($script);
    for ($i = 1; $i <= 30; $i++) {
        $wire->writeLine('NOOP', 30.0);
        $wire->readReply(Stage::Idle, 30.0, true);
    }
    $ring = $wire->transcript();
    Assert::count(Wire::RING, $ring);
    Assert::same('C: NOOP', $ring[0]);
    Assert::same('S: 250 2.0.0 ok 30', $ring[Wire::RING - 1]);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Idle, 30.0, true), Reason::ConnectionLost);
    Assert::same($ring, $e->transcript);
    $io->assertDone();
});

test('server text in the transcript is sanitised and capped (§8.5)', function () use ($open): void {
    [$wire] = $open(['S| 250 \x1B[2Jhi\x00\xFF ' . \str_repeat('w', 600) . '\r\n']);
    $wire->readReply(Stage::Rset, 30.0, true);
    $line = $wire->transcript()[0];
    Assert::true(\str_starts_with($line, 'S: 250 \x1B[2Jhi\x00\xFF www'));
    Assert::same(3 + 512, \strlen($line));
});

test('note() adds an informational line', function () use ($open): void {
    $lines = [];
    [$wire] = $open('', static function (string $l) use (&$lines): void {
        $lines[] = $l;
    });
    $wire->note("TLS TLSv1.3 TLS_AES_256_GCM_SHA384 verified\x07");
    Assert::same(['*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 verified\x07'], $lines);
});

test('an exception thrown by the logger propagates unchanged', function () use ($open): void {
    [$wire, $io] = $open('C: NOOP', static function (string $line): void {
        throw new \DomainException("logger refused {$line}");
    });
    Assert::throws(\DomainException::class, fn () => $wire->writeLine('NOOP', 30.0), null, 'C: NOOP');
    Assert::same([], $io->writes(), 'the line is logged before it is written');
});

test('a deprecation captured by the stream becomes a php-deprecation warning, a log line and a detail (§8.5)', function () use ($open): void {
    [$wire, $io] = $open(['!deprecation fwrite(): Passing null is deprecated', 'C: NOOP', '!deprecation fread() is odd', '!eof']);
    $wire->writeLine('NOOP', 30.0);
    $e = Assert::throws(SmtpException::class, fn () => $wire->readReply(Stage::Idle, 30.0, true), Reason::ConnectionLost);
    $taken = Runner::takeDeprecations();
    Assert::count(2, $taken, 'the sink saw both (they were raised inside Guard)');
    $warnings = $wire->takeWarnings();
    Assert::same(['php-deprecation: ' . $taken[0], 'php-deprecation: ' . $taken[1]], $warnings);
    Assert::matches('/\Afwrite\(\): Passing null is deprecated \(.+ScriptedStream\.php:\d+\)\z/', $taken[0]);
    Assert::same([$taken[1]], $e->details['phpDeprecations'], 'only the failing call\'s deprecations');
    Assert::same(['C: NOOP', '*  php-deprecation: ' . $taken[0], '*  php-deprecation: ' . $taken[1]], $wire->transcript());
    $io->assertDone();
});

test('the same warning is kept once until taken', function () use ($open): void {
    [$wire] = $open(['S| 250 a\n', 'S| 250 b\n']);
    $wire->readReply(Stage::Rcpt, 30.0, true);
    $wire->readReply(Stage::Rcpt, 30.0, true);
    Assert::count(1, $wire->takeWarnings());
});

test('a Wire serialises to a placeholder; an unserialized Wire refuses every call (§8.4)', function () use ($open): void {
    [$wire] = $open('', static fn (string $line) => null);
    Assert::same('O:12:"Tehsmtp\Wire":1:{s:4:"wire";s:10:"[redacted]";}', \serialize($wire));
    $inert = \unserialize(\serialize($wire));
    $calls = [
        fn () => $inert->readReply(Stage::Rset, 1.0, true),
        fn () => $inert->writeLine('NOOP', 1.0),
        fn () => $inert->writeSecretLine(Secret::of('x'), 1.0, 'x'),
        fn () => $inert->writeGroup(['NOOP'], 1.0),
        fn () => $inert->writeBody('x', 1.0, null),
        fn () => $inert->assertQuiescent(),
        fn () => $inert->assertNothingBeforeTls(),
        fn () => $inert->redacting(true),
        fn () => $inert->note('x'),
        fn () => $inert->takeWarnings(),
        fn () => $inert->transcript(),
        fn () => $inert->bufferedBytes(),
    ];
    foreach ($calls as $call) {
        Assert::throws(UsageException::class, $call, null, 'unserialized');
    }
});
