<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\Guard;
use Tehsmtp\IoEvent;

/**
 * A ByteStream that plays a script (§9.3): the real Wire and Session run on top of it, so buffering,
 * caps, absolute deadlines, redaction and quiescence are exercised without sockets.
 *
 * The script is line-logical (any line ending; blank lines and "#" comments are skipped; leading
 * indentation is ignored), so checkout line endings can never change the bytes:
 *
 *     S: 220 mx.test ESMTP           one server line, CRLF appended, delivered by one readSome()
 *     S| 250-A\r|\n250 B\r\n          raw chunks separated by "|", one readSome() each; escapes
 *                                    \r \n \t \\ \| \xHH
 *     C: EHLO client.test            this exact line (CRLF appended) as ONE writeSome()
 *     C* MAIL FROM:<a@x> ⏎ RCPT TO:<b@y>   ONE writeSome() holding these lines (writeGroup)
 *     C~ ^AUTH PLAIN \S+$            ONE writeSome() of one line matching this PCRE (no delimiters)
 *     !pending 14                    unreadBytes() returns 14 until the next readSome()
 *     !readable                      pollReadable() true; the next readSome() gets the next S: line
 *     !tls ok | fail:<warning text> | timeout   the result of the next enableTls()
 *     !timeout                       readSome() waits its whole timeout (the clock moves) and
 *                                    returns Timeout
 *     !eof                           readSome() returns Eof, and so does every later read
 *     !advance 301                   the clock moves 301 s
 *     !write-fail after=N            the next N bytes are written as the script says (C steps and
 *                                    !body data are still checked); the write that reaches past N
 *                                    is accepted only up to it (a partial write, not checked), and
 *                                    every later writeSome() returns Error. An open !body ends at
 *                                    the failure. So "after=<length of the body>" fails exactly the
 *                                    terminator write, and "after=0" the next write
 *     !write-timeout                 the next writeSome() waits its timeout and returns Timeout
 *     !ticket-after-tls              a TLS 1.3 session ticket: pollReadable() true, then the probe
 *                                    readSome() waits and returns Timeout (V9); a readSome()
 *                                    without a poll absorbs it silently
 *     !deprecation <text>            the next call reports this deprecation, raised for real inside
 *                                    Guard (so the runner's sink sees it: Runner::takeDeprecations())
 *
 * Two additions to the §9.3 list, for flows the list cannot express:
 *
 *     !body                          the writes up to the next C step are message data (any number,
 *                                    any split); recorded, see bodies(). The C step ends the data
 *                                    only when the data so far ends with CRLF (the terminator
 *                                    ".\r\n" always follows CRLF)
 *     !read-error <warning text>     readSome() returns Error with this warning
 *
 * "!pending", "!advance", "!deprecation", "!write-fail" and "!body" take effect as soon as the next
 * call of any kind reaches them. Every other step is consumed by one call of its kind; a call that
 * does not fit the next step (a write while the script expects a server line, a read after the
 * end, ...) is recorded as a violation and throws AssertionFailed. pollReadable() is false unless
 * "!readable" or "!ticket-after-tls" is next (or data or EOF is pending). assertDone() checks that
 * every step was consumed and nothing went wrong.
 */
final class ScriptedStream implements ByteStream
{
    /** What a successful "!tls ok" reports as the stream's crypto metadata, unless setTlsInfo() changed it. */
    public const TLS_INFO = [
        'protocol' => 'TLSv1.3',
        'cipher_name' => 'TLS_AES_256_GCM_SHA384',
        'cipher_bits' => 256,
        'cipher_version' => 'TLSv1.3',
    ];

    /** Kinds that take effect as soon as any call reaches them. */
    private const INSTANT = ['pending', 'advance', 'deprecation', 'writeFail', 'body'];

    /** @var list<array{kind: string, arg: mixed, text: string}> */
    private array $steps = [];
    private int $pos = 0;
    private FixedClock $clock;

    /** The unread rest of a server chunk longer than the reader's $max. */
    private string $partial = '';
    private int $unread = 0;
    private bool $eof = false;
    private bool $ticket = false;
    private bool $closed = false;
    private ?int $writeBudget = null;
    private ?string $body = null;
    private ?string $deprecation = null;

    /** @var list<string> */
    private array $warnings = [];
    /** @var list<string> */
    private array $deprecations = [];
    /** @var list<string> */
    private array $writes = [];
    /** @var list<array{int, float}> */
    private array $reads = [];
    /** @var list<string> */
    private array $bodies = [];
    /** @var list<array{array, int}> */
    private array $tlsCalls = [];
    /** @var list<string> */
    private array $violations = [];

    private ?\OpenSSLCertificate $peer = null;
    /** @var list<\OpenSSLCertificate> */
    private array $chain = [];
    private array $tlsInfo = self::TLS_INFO;

    /**
     * @param string|list<string> $script     the DSL above, as one string or a list of lines
     * @param FixedClock|null     $clock      shared with the Wire under test (default: a new FixedClock)
     * @param string|null         $localName  what localName() returns (raw "ip:port")
     * @param string|null         $peerName   what peerName() returns; not loopback by default (§5.1)
     */
    public function __construct(
        string|array $script,
        ?FixedClock $clock = null,
        private ?string $localName = '192.0.2.1:50123',
        private ?string $peerName = '192.0.2.25:25',
    ) {
        $this->clock = $clock ?? new FixedClock();
        $lines = \is_string($script) ? \preg_split('/\r\n|\n|\r/', $script) : $script;
        foreach ($lines as $line) {
            $this->parse(\ltrim((string) $line, " \t"));
        }
    }

    /** The clock the steps move; give the same one to the Wire under test. */
    public function clock(): FixedClock
    {
        return $this->clock;
    }

    /** The certificates a later "!tls ok" reports. */
    public function setPeer(?\OpenSSLCertificate $peer, array $chain = []): void
    {
        $this->peer = $peer;
        $this->chain = \array_values($chain);
    }

    /** The crypto metadata a later "!tls ok" reports (default TLS_INFO), e.g. a legacy protocol. */
    public function setTlsInfo(array $info): void
    {
        $this->tlsInfo = $info;
    }

    public function readSome(int $max, float $timeout): string|IoEvent
    {
        $this->begin('readSome()');
        $this->reads[] = [$max, $timeout];
        $this->unread = 0;
        if ($max < 1) {
            $this->violation("readSome({$max}) asks for no bytes");
        }
        if ($this->partial !== '') {
            return $this->take($this->partial, $max);
        }
        if ($this->eof) {
            return IoEvent::Eof;
        }
        if ($this->ticket) {
            $this->ticket = false;
            $this->clock->advance(\max(0.0, $timeout));
            return IoEvent::Timeout;
        }
        while (true) {
            $step = $this->steps[$this->pos] ?? null;
            if ($step === null) {
                $this->violation('readSome() after the end of the script');
            }
            if ($step['kind'] === 'readable' || $step['kind'] === 'ticket') {
                $this->pos++;   // no poll came first: the data is simply there, a ticket is absorbed
                continue;
            }
            break;
        }
        switch ($step['kind']) {
            case 'server':
                $this->pos++;
                return $this->take($step['arg'], $max);
            case 'timeout':
                $this->pos++;
                $this->clock->advance(\max(0.0, $timeout));
                return IoEvent::Timeout;
            case 'eof':
                $this->pos++;
                $this->eof = true;
                return IoEvent::Eof;
            case 'readError':
                $this->pos++;
                $this->warnings[] = $step['arg'];
                return IoEvent::Error;
        }
        $this->violation("readSome() while the script expects {$step['text']}");
    }

    public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
    {
        $this->begin('writeSome()');
        if ($bytes === '') {
            $this->violation('writeSome() of an empty string');
        }
        $this->writes[] = $bytes;
        if ($this->writeBudget !== null && \strlen($bytes) > $this->writeBudget) {
            return $this->failWrite($bytes);
        }
        if ($this->writeBudget !== null) {
            $this->writeBudget -= \strlen($bytes);
        }
        $step = $this->steps[$this->pos] ?? null;
        if ($step !== null && $step['kind'] === 'writeTimeout') {
            $this->pos++;
            $this->clock->advance(\max(0.0, $timeout));
            return IoEvent::Timeout;
        }
        if ($this->body !== null) {
            if ($step !== null && $this->matches($step, $bytes) && ($this->body === '' || \str_ends_with($this->body, "\r\n"))) {
                $this->pos++;
                $this->bodies[] = $this->body;
                $this->body = null;
            } else {
                $this->body .= $bytes;
            }
            return \strlen($bytes);
        }
        if ($step === null || !$this->matches($step, $bytes)) {
            $this->violation('unexpected write "' . Assert::escape($bytes, 200) . '"; the script expects '
                . ($step['text'] ?? 'nothing more'));
        }
        $this->pos++;
        return \strlen($bytes);
    }

    public function enableTls(array $context, int $cryptoMethod): array
    {
        $this->begin('enableTls()');
        $this->tlsCalls[] = [$context, $cryptoMethod];
        $step = $this->steps[$this->pos] ?? null;
        if ($step === null || $step['kind'] !== 'tls') {
            $this->violation('enableTls() while the script expects ' . ($step['text'] ?? 'nothing more'));
        }
        $this->pos++;
        $failed = ['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []];
        if ($step['arg'] === 'timeout') {
            $this->warnings[] = 'stream_socket_enable_crypto(): SSL: Handshake timed out';
            return ['timedOut' => true] + $failed;
        }
        if ($step['arg'] !== 'ok') {
            $this->warnings[] = $step['arg'];
            return $failed;
        }
        return ['ok' => true, 'timedOut' => false, 'info' => $this->tlsInfo, 'peer' => $this->peer, 'chain' => $this->chain];
    }

    public function unreadBytes(): int
    {
        $this->begin('unreadBytes()');
        return $this->unread;
    }

    public function pollReadable(): bool
    {
        $this->begin('pollReadable()');
        if ($this->partial !== '' || $this->eof || $this->ticket) {
            return true;
        }
        $kind = $this->steps[$this->pos]['kind'] ?? null;
        if ($kind === 'readable') {
            $this->pos++;
            return true;
        }
        if ($kind === 'ticket') {
            $this->pos++;
            $this->ticket = true;
            return true;
        }
        return false;
    }

    public function localName(): ?string
    {
        $this->begin('localName()');
        return $this->localName;
    }

    public function peerName(): ?string
    {
        $this->begin('peerName()');
        return $this->peerName;
    }

    public function lastWarnings(): array
    {
        return $this->warnings;
    }

    public function lastDeprecations(): array
    {
        return $this->deprecations;
    }

    /** Idempotent; any other call afterwards is a violation. */
    public function close(): void
    {
        $this->warnings = [];
        $this->deprecations = [];
        $this->closed = true;
    }

    /** Whether close() was called. */
    public function closed(): bool
    {
        return $this->closed;
    }

    /** @return list<string> every writeSome() payload, in order (including failed ones) */
    public function writes(): array
    {
        return $this->writes;
    }

    /** @return list<array{int, float}> the [max, timeout] of every readSome() call, in order */
    public function reads(): array
    {
        return $this->reads;
    }

    /** @return list<string> the message data recorded by each "!body" step */
    public function bodies(): array
    {
        return $this->bodies;
    }

    /** @return list<array{array, int}> the [context, cryptoMethod] of each enableTls() */
    public function tlsCalls(): array
    {
        return $this->tlsCalls;
    }

    /** @return list<string> the unconsumed steps (as written in the script) and unread server bytes */
    public function remaining(): array
    {
        $left = \array_map(static fn (array $s): string => $s['text'], \array_slice($this->steps, $this->pos));
        if ($this->partial !== '') {
            \array_unshift($left, 'the rest of a server chunk: "' . Assert::escape($this->partial, 100) . '"');
        }
        if ($this->body !== null) {
            $left[] = 'the end of the message data (a !body step is still open)';
        }
        return $left;
    }

    /** Fails unless every step was consumed and no call broke the script. */
    public function assertDone(): void
    {
        if ($this->violations !== []) {
            Assert::fail("the script was violated:\n  " . \implode("\n  ", $this->violations));
        }
        $left = $this->remaining();
        if ($left !== []) {
            Assert::fail("the script was not fully consumed; left:\n  " . \implode("\n  ", $left));
        }
    }

    /** Resets the per-call reports, applies the instant steps now reached, raises a queued deprecation. */
    private function begin(string $call): void
    {
        $this->warnings = [];
        $this->deprecations = [];
        if ($this->closed) {
            $this->violation("{$call} after close()");
        }
        while (\in_array($this->steps[$this->pos]['kind'] ?? null, self::INSTANT, true)) {
            $step = $this->steps[$this->pos++];
            match ($step['kind']) {
                'pending' => $this->unread = $step['arg'],
                'advance' => $this->clock->advance($step['arg']),
                'deprecation' => $this->deprecation = $step['arg'],
                'writeFail' => $this->writeBudget = $step['arg'],
                'body' => $this->body = '',
            };
        }
        if ($this->deprecation !== null) {
            $text = $this->deprecation;
            $this->deprecation = null;
            Guard::run(static fn () => \trigger_error($text, \E_USER_DEPRECATED), $this->warnings, $this->deprecations);
        }
    }

    /**
     * The write that reaches past the "!write-fail" budget: accepted up to it (a partial write,
     * not matched against the script), then Error for every later write. An open "!body" ends here.
     */
    private function failWrite(string $bytes): int|IoEvent
    {
        $accepted = (int) $this->writeBudget;
        $this->writeBudget = 0;
        if ($this->body !== null) {
            $this->body .= \substr($bytes, 0, $accepted);
            if ($accepted === 0) {
                $this->bodies[] = $this->body;
                $this->body = null;
            }
        }
        if ($accepted > 0) {
            return $accepted;
        }
        $this->warnings[] = 'fwrite(): Send of ' . \strlen($bytes) . ' bytes failed with errno=10053'
            . ' An established connection was aborted by the software in your host machine (scripted)';
        return IoEvent::Error;
    }

    private function take(string $chunk, int $max): string
    {
        $max = \max(1, $max);
        $this->partial = (string) \substr($chunk, $max);
        return \substr($chunk, 0, $max);
    }

    /** @param array{kind: string, arg: mixed, text: string} $step */
    private function matches(array $step, string $bytes): bool
    {
        if ($step['kind'] === 'client') {
            return $bytes === $step['arg'];
        }
        if ($step['kind'] === 'clientRe') {
            return \str_ends_with($bytes, "\r\n") && \strpbrk(\substr($bytes, 0, -2), "\r\n") === false
                && \preg_match($step['arg'], \substr($bytes, 0, -2)) === 1;
        }
        return false;
    }

    private function violation(string $what): never
    {
        $this->violations[] = $what;
        Assert::fail("ScriptedStream: {$what}");
    }

    private function parse(string $line): void
    {
        if ($line === '' || $line[0] === '#') {
            return;
        }
        $prefix = \substr($line, 0, 2);
        $rest = (string) \substr($line, 2);
        $rest = \str_starts_with($rest, ' ') ? \substr($rest, 1) : $rest;
        switch ($prefix) {
            case 'S:':
                $this->add('server', $rest . "\r\n", $line);
                return;
            case 'S|':
                foreach (self::chunks($rest) as $chunk) {
                    $this->add('server', $chunk, $line);
                }
                return;
            case 'C:':
                $this->add('client', $rest . "\r\n", $line);
                return;
            case 'C*':
                $parts = \array_map(static fn (string $p): string => \trim($p, ' '), \explode('⏎', $rest));
                $this->add('client', \implode("\r\n", $parts) . "\r\n", $line);
                return;
            case 'C~':
                $pattern = '~' . \str_replace('~', '\~', $rest) . '~';
                if (@\preg_match($pattern, '') === false) {
                    throw new \LogicException("ScriptedStream: invalid pattern in \"{$line}\"");
                }
                $this->add('clientRe', $pattern, $line);
                return;
        }
        [$directive, $arg] = \array_pad(\explode(' ', $line, 2), 2, '');
        match ($directive) {
            '!pending' => $this->add('pending', self::number($arg, $line), $line),
            '!readable' => $this->add('readable', null, $line),
            '!tls' => $this->add('tls', self::tls($arg, $line), $line),
            '!timeout' => $this->add('timeout', null, $line),
            '!eof' => $this->add('eof', null, $line),
            '!advance' => $this->add('advance', (float) self::number($arg, $line, true), $line),
            '!write-fail' => $this->add('writeFail', self::number(\preg_replace('/\Aafter=/', '', $arg), $line), $line),
            '!write-timeout' => $this->add('writeTimeout', null, $line),
            '!ticket-after-tls' => $this->add('ticket', null, $line),
            '!deprecation' => $this->add('deprecation', $arg, $line),
            '!body' => $this->add('body', null, $line),
            '!read-error' => $this->add('readError', $arg, $line),
            default => throw new \LogicException("ScriptedStream: unknown step \"{$line}\""),
        };
    }

    private function add(string $kind, mixed $arg, string $text): void
    {
        $this->steps[] = ['kind' => $kind, 'arg' => $arg, 'text' => $text];
    }

    /** @return list<string> the non-empty raw chunks of an "S|" step */
    private static function chunks(string $spec): array
    {
        $chunks = [''];
        for ($i = 0, $n = \strlen($spec); $i < $n; $i++) {
            $c = $spec[$i];
            if ($c === '|') {
                $chunks[] = '';
            } elseif ($c === '\\' && $i + 1 < $n) {
                $next = $spec[++$i];
                if ($next === 'x' && \preg_match('/\A[0-9A-Fa-f]{2}/', \substr($spec, $i + 1, 2)) === 1) {
                    $chunks[\count($chunks) - 1] .= \chr((int) \hexdec(\substr($spec, $i + 1, 2)));
                    $i += 2;
                } else {
                    $chunks[\count($chunks) - 1] .= match ($next) {
                        'r' => "\r", 'n' => "\n", 't' => "\t", '\\' => '\\', '|' => '|',
                        default => throw new \LogicException("ScriptedStream: unknown escape \\{$next} in S| step"),
                    };
                }
            } else {
                $chunks[\count($chunks) - 1] .= $c;
            }
        }
        return \array_values(\array_filter($chunks, static fn (string $c): bool => $c !== ''));
    }

    private static function number(string $arg, string $line, bool $float = false): int|float
    {
        $arg = \trim($arg);
        $pattern = $float ? '/\A[0-9]+(?:\.[0-9]+)?\z/' : '/\A[0-9]+\z/';
        if (\preg_match($pattern, $arg) !== 1) {
            throw new \LogicException("ScriptedStream: \"{$line}\" needs a number");
        }
        return $float ? (float) $arg : (int) $arg;
    }

    private static function tls(string $arg, string $line): string
    {
        if ($arg === 'ok' || $arg === 'timeout') {
            return $arg;
        }
        if (\str_starts_with($arg, 'fail:') && \strlen($arg) > 5) {
            return \substr($arg, 5);
        }
        throw new \LogicException("ScriptedStream: \"{$line}\" needs ok, fail:<warning> or timeout");
    }
}
