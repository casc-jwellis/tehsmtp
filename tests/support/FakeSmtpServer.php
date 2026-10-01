<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\Connector;
use Tehsmtp\IoEvent;

/**
 * The in-memory, behavioural SMTP server of §9.3: it answers like a real server (RFC 5321, 2920,
 * 3207, 4954, 1870), keeps the de-stuffed messages, and records every protocol violation a client
 * commits, so Session- and Mailer-level flows (and pipelined-versus-serial equivalence) run
 * without scripts.
 *
 * The engine is transport-agnostic: connect() starts a connection and returns the greeting,
 * receive() takes the bytes of ONE client write and returns what the server sends back,
 * tlsPending()/tlsStarted() bracket the handshake after "220" to STARTTLS, closing() says the
 * server hung up. connector() serves it in memory (a ByteStream per connection, FixedClock time);
 * fakeserver.php can serve the same engine over TCP.
 *
 * Profile (constructor), every key optional:
 *   name           greeting and EHLO domain ('mx.test')
 *   greeting       the greeting reply line ('220 <name> ESMTP fake')
 *   extensions     EHLO keyword lines before TLS (default below; the AUTH line lists `auth`)
 *   tlsExtensions  EHLO keyword lines under TLS (default: extensions, without STARTTLS)
 *   starttls       advertise STARTTLS before TLS (false)
 *   auth           mechanisms accepted: any of PLAIN, LOGIN, XOAUTH2 (all three)
 *   tokens         valid XOAUTH2 tokens ([TOKEN]); any other gets the JSON error step
 *   oauthError     the JSON sent in that step (OAUTH_ERROR)
 *   requireAuth    MAIL before AUTH gets 530 5.7.0 (false)
 *   requireTls     MAIL and AUTH before STARTTLS get 530 5.7.0 (false)
 *   sizeLimit      octets; a bigger SIZE= or message gets 552 5.3.4 (null)
 *   ehloReply      a reply line for EHLO instead of 250 (e.g. '502 5.5.1 no', to force HELO)
 *   starttlsReply  a reply line for STARTTLS instead of 220
 *   injectAfterStartTls  bytes sent right after the 220 to STARTTLS (a CVE-2011-0411 attacker)
 *   rcpt           recipient (lower-cased) => reply line, e.g. ['bad@x.test' => '550 5.1.1 no such user']
 *   dataReply      a reply line for DATA instead of 354
 *   hooks          name => fn(array $ctx, ...): ?string, returning a reply line to send instead:
 *                    mail(ctx, string $path, list<string> $params), rcpt(ctx, string $path, list<string> $params),
 *                    data(ctx), final(ctx, array $message); null keeps the normal reply
 *   peer, local    the socket names of in-memory connections ('127.0.0.1:25', '127.0.0.1:50123')
 *   tcp            the engine runs behind a real socket (fakeserver.php): the OS may merge or split the client's
 *                  writes, so the "terminator in a write of its own" check is off (false)
 *
 * The limit profiles of §9.3 (a hook, when it answers, wins over them):
 *   rcptLimit      "452 after N": once N recipients were accepted in a transaction, every further RCPT
 *                  gets rcptLimitReply ('452 4.5.3 Too many recipients')
 *   afterLimit     "452 then 550 for the rest of the group": the reply line for the RCPTs that follow a
 *                  limit reply in the SAME client write (a later write gets the limit reply again)
 *   mailLimit      "452 to MAIL after N messages per connection": once N messages were accepted on a
 *                  connection, MAIL gets '452 4.5.3 Too many messages on this connection'
 *   closeAfter     "421 after N messages": once N messages were accepted on a connection, the next
 *                  MAIL gets '421 4.7.0 Too many messages, closing connection' and the server hangs up
 *   limits         ['RCPTMAX' => n, 'MAILMAX' => m] (either): advertised as "LIMITS RCPTMAX=n MAILMAX=m"
 *                  (RFC 9422) and enforced: a RCPT over RCPTMAX gets 452 4.5.3 and a MAIL over MAILMAX
 *                  452 4.5.3, each also recorded as a violation (a client must not exceed them)
 * SIZE limits (sizeLimit) and SMTPUTF8 without 8BITMIME (extensions) are profiles too. hangUp()
 * closes the current connection from the server's side, as an idle timeout does.
 *
 * $ctx holds: connection (1-based), tls, authed (the user or null), mails (MAIL 250s on this
 * connection), messages (messages accepted on this connection), accepted (RCPTs accepted in the
 * current transaction), total (messages accepted overall).
 *
 * Violations recorded (violations()): a write while server output was still unread (talking
 * before the greeting, or before a reply), several commands in one write without PIPELINING,
 * DATA/AUTH/STARTTLS/EHLO/QUIT not last in a group, a line not ended by CRLF, a bare CR or LF in
 * the message data, the terminator not in its own write, anything after the terminator in the
 * same write, "*" in the XOAUTH2 error step, AUTH or data bytes the server cannot parse.
 */
final class FakeSmtpServer
{
    public const USER = 'tester@example.test';
    public const PASSWORD = 'correct horse ✓ battery';
    public const TOKEN = 'ya29.test-access-token_0123456789';
    public const EXPIRED_TOKEN = 'ya29.expired-token';
    public const OAUTH_ERROR = ['status' => '401', 'schemes' => 'bearer', 'scope' => 'https://mail.google.com/'];

    /** RFC 4954 §4 and RFC 5321 §4.5.3.1.4: a command line is at most 512 octets with CRLF. */
    private const LINE_MAX = 512;

    /** Commands that must be the last of a pipelined group (RFC 2920 §3.1, RFC 3207 §4, RFC 4954 §4, D6). */
    private const LAST_IN_GROUP = ['EHLO', 'HELO', 'DATA', 'STARTTLS', 'AUTH', 'QUIT', 'NOOP'];

    private array $profile;

    /** @var list<array{connection: int, from: string, mailParams: list<string>, to: list<string>, data: string}> */
    private array $messages = [];

    /** @var list<string> */
    private array $violations = [];

    /** @var list<array{connection: int, line: string}> */
    private array $commands = [];

    /** @var list<array{connection: int, mechanism: string, user: ?string, ok: bool, initial: bool}> */
    private array $auths = [];

    /** @var list<int> command lines per client write; the terminator write counts as one */
    private array $writes = [];

    private int $connection = 0;

    // The state of the current connection.
    private string $input = '';
    private ?string $data = null;
    private ?array $auth = null;
    private bool $greeted = false;
    private bool $tls = false;
    private bool $tlsPending = false;
    private ?string $authed = null;
    private bool $closing = false;

    /** The greeting was 554 or 521: only QUIT is served (RFC 5321 §3.1). */
    private bool $refused = false;

    /** A RCPT limit reply was sent in the current client write (the afterLimit profile). */
    private bool $groupLimited = false;

    /** Bytes the server sends on its own (hangUp()), not yet read by the client. */
    private string $pushed = '';
    private int $mails = 0;
    private int $accepted = 0;
    private int $connectionMessages = 0;
    private ?array $transaction = null;

    /** @var list<string> the extensions of the last EHLO (upper-cased keywords) */
    private array $advertised = [];

    public function __construct(array $profile = [])
    {
        $known = ['name', 'greeting', 'extensions', 'tlsExtensions', 'starttls', 'auth', 'tokens', 'oauthError', 'requireAuth',
            'requireTls', 'sizeLimit', 'ehloReply', 'starttlsReply', 'injectAfterStartTls', 'rcpt', 'dataReply', 'hooks',
            'peer', 'local', 'rcptLimit', 'rcptLimitReply', 'afterLimit', 'mailLimit', 'closeAfter', 'limits', 'tcp'];
        $unknown = \array_diff(\array_keys($profile), $known);
        if ($unknown !== []) {
            throw new \LogicException('FakeSmtpServer: unknown profile keys ' . \implode(', ', $unknown));
        }
        $limits = $profile['limits'] ?? [];
        if (\array_diff(\array_keys($limits), ['RCPTMAX', 'MAILMAX']) !== []) {
            throw new \LogicException('FakeSmtpServer: limits takes RCPTMAX and MAILMAX');
        }
        $limitsLine = $limits === [] ? null
            : 'LIMITS ' . \implode(' ', \array_map(static fn (string $k, int $v): string => "{$k}={$v}", \array_keys($limits), $limits));
        $auth = $profile['auth'] ?? ['PLAIN', 'LOGIN', 'XOAUTH2'];
        $this->profile = $profile + [
            'name' => 'mx.test',
            'extensions' => \array_values(\array_filter(['PIPELINING', 'SIZE ' . ($profile['sizeLimit'] ?? 10485760), '8BITMIME',
                'ENHANCEDSTATUSCODES', $auth === [] ? null : 'AUTH ' . \implode(' ', $auth), 'SMTPUTF8', 'DSN'])),
            'starttls' => false,
            'auth' => $auth,
            'tokens' => [self::TOKEN],
            'oauthError' => self::OAUTH_ERROR,
            'requireAuth' => false,
            'requireTls' => false,
            'sizeLimit' => null,
            'rcpt' => [],
            'hooks' => [],
            'peer' => '127.0.0.1:25',
            'local' => '127.0.0.1:50123',
        ];
        foreach (['extensions', 'tlsExtensions'] as $list) {
            if ($limitsLine !== null && isset($this->profile[$list])) {
                $this->profile[$list][] = $limitsLine;   // advertised whatever the extension list
            }
        }
        $this->profile['greeting'] ??= "220 {$this->profile['name']} ESMTP fake";
        $this->profile['rcpt'] = \array_change_key_case($this->profile['rcpt'], \CASE_LOWER);
    }

    // ---- the engine ----------------------------------------------------------------------------

    /** Starts a new connection; returns the greeting bytes. */
    public function connect(): string
    {
        $this->connection++;
        $this->input = '';
        $this->data = null;
        $this->auth = null;
        $this->greeted = false;
        $this->tls = false;
        $this->tlsPending = false;
        $this->authed = null;
        $this->closing = false;
        $this->mails = 0;
        $this->connectionMessages = 0;
        $this->transaction = null;
        $this->advertised = [];
        $this->pushed = '';
        $greeting = $this->profile['greeting'];
        $this->refused = \str_starts_with($greeting, '554') || \str_starts_with($greeting, '521');
        $this->closing = \str_starts_with($greeting, '421');
        return $greeting . "\r\n";
    }

    /** Takes the bytes of ONE client write; returns the server's answer ('' while a line is incomplete). */
    public function receive(string $bytes): string
    {
        if ($this->closing) {
            $this->violation('the client wrote after the server closed the connection');
            return '';
        }
        if ($this->data !== null) {
            return $this->receiveData($bytes);
        }
        $this->groupLimited = false;   // a new client write: the afterLimit profile starts over
        $this->input .= $bytes;
        $lines = [];
        while (($lf = \strpos($this->input, "\n")) !== false) {
            $line = \substr($this->input, 0, $lf);
            $this->input = (string) \substr($this->input, $lf + 1);
            if (!\str_ends_with($line, "\r")) {
                $this->violation('a command line ended with a bare LF: ' . Assert::escape($line, 80));
            } else {
                $line = \substr($line, 0, -1);
            }
            $lines[] = $line;
        }
        if ($lines !== []) {
            $this->writes[] = \count($lines);
        }
        if (\str_contains($this->input, "\r") && !\str_ends_with($this->input, "\r")) {
            $this->violation('a bare CR in a command line');
        }
        $pipelining = \in_array('PIPELINING', $this->advertised, true);
        if (\count($lines) > 1) {
            if (!$pipelining && $this->auth === null) {
                $this->violation(\count($lines) . ' commands in one write without PIPELINING');
            }
            foreach (\array_slice($lines, 0, -1) as $line) {
                $verb = \strtoupper(\explode(' ', $line, 2)[0]);
                if (\in_array($verb, self::LAST_IN_GROUP, true)) {
                    $this->violation("{$verb} was not the last command of its write (RFC 2920 §3.1, D6)");
                }
            }
        }
        $out = '';
        foreach ($lines as $i => $line) {
            if ($this->data !== null) {
                // Pipelined data after DATA: never allowed (the client must wait for 354, RFC 5321 §3.3).
                $this->violation('data was sent in the same write as DATA, before the 354');
                $rest = \implode("\r\n", \array_slice($lines, $i)) . "\r\n" . $this->input;
                $this->input = '';
                return $out . $this->receiveData($rest);
            }
            $out .= $this->line($line);
            if ($this->closing) {
                break;
            }
        }
        return $out;
    }

    /** True from the 220 to STARTTLS until tlsStarted(): the transport must run the handshake now. */
    public function tlsPending(): bool
    {
        return $this->tlsPending;
    }

    /** The transport finished the handshake: a new epoch, nothing learned before it survives (RFC 3207 §4.2). */
    public function tlsStarted(): void
    {
        if (!$this->tlsPending) {
            throw new \LogicException('FakeSmtpServer: no STARTTLS is pending');
        }
        $this->tlsPending = false;
        $this->tls = true;
        $this->greeted = false;
        $this->advertised = [];
        $this->transaction = null;
    }

    /** The server has hung up (after 221 or 421): the transport closes after sending what is left. */
    public function closing(): bool
    {
        return $this->closing;
    }

    /**
     * The server closes the current connection on its own, as after an idle timeout: $lastWords
     * (e.g. "421 4.4.2 Idle timeout\r\n") is sent first, then the client reads EOF.
     */
    public function hangUp(string $lastWords = ''): void
    {
        $this->pushed .= $lastWords;
        $this->closing = true;
    }

    /**
     * @internal for the in-memory transport: the bytes hangUp() queued for connection $connection
     * (only the current connection has any)
     */
    public function takePushed(int $connection): string
    {
        if ($connection !== $this->connection) {
            return '';
        }
        $pushed = $this->pushed;
        $this->pushed = '';
        return $pushed;
    }

    // ---- records -------------------------------------------------------------------------------

    /** @return list<array{connection: int, from: string, mailParams: list<string>, to: list<string>, data: string}> */
    public function messages(): array
    {
        return $this->messages;
    }

    /** @return list<string> the protocol violations the client committed, in order */
    public function violations(): array
    {
        return $this->violations;
    }

    /** @return list<array{connection: int, line: string}> every command line received (AUTH responses included) */
    public function commands(): array
    {
        return $this->commands;
    }

    /** @return list<array{connection: int, mechanism: string, user: ?string, ok: bool, initial: bool}> */
    public function auths(): array
    {
        return $this->auths;
    }

    /**
     * How the client grouped its commands: the number of complete command lines in each write,
     * message data aside (the write that carries the terminator counts as 1).
     *
     * @return list<int>
     */
    public function writes(): array
    {
        return $this->writes;
    }

    /** Connections opened so far. */
    public function connections(): int
    {
        return $this->connection;
    }

    /** Fails the test when the client committed any protocol violation. */
    public function assertClean(): void
    {
        if ($this->violations !== []) {
            Assert::fail("the client broke the protocol:\n  " . \implode("\n  ", $this->violations));
        }
    }

    // ---- the in-memory transport ---------------------------------------------------------------

    /** A Connector whose every connect() opens a new in-memory connection to this server. */
    public function connector(?FixedClock $clock = null): Connector
    {
        $clock ??= new FixedClock(step: 0.001);
        $server = $this;
        return new class ($server, $clock) implements Connector {
            /** @var list<array{string, int}> */
            public array $calls = [];

            public function __construct(private FakeSmtpServer $server, private FixedClock $clock)
            {
            }

            public function connect(string $address, int $port, float $timeout, ?string $bindTo): ByteStream
            {
                $this->calls[] = [$address, $port];
                return $this->server->stream($this->clock);
            }
        };
    }

    /** One in-memory connection: a ByteStream over this engine (the real Wire and Session run on it). */
    public function stream(FixedClock $clock): ByteStream
    {
        $greeting = $this->connect();
        return new class ($this, $clock, $greeting, $this->profile['peer'], $this->profile['local'], $this->connection) implements ByteStream {
            private bool $closed = false;

            public function __construct(
                private FakeSmtpServer $server,
                private FixedClock $clock,
                private string $out,
                private ?string $peer,
                private ?string $local,
                private int $connection,
            ) {
            }

            public function readSome(int $max, float $timeout): string|IoEvent
            {
                if ($this->closed) {
                    return IoEvent::Error;
                }
                $this->out .= $this->server->takePushed($this->connection);
                if ($this->out !== '') {
                    $chunk = \substr($this->out, 0, $max);
                    $this->out = (string) \substr($this->out, $max);
                    return $chunk;
                }
                if ($this->server->closing()) {
                    return IoEvent::Eof;
                }
                $this->clock->advance(\max(0.0, $timeout));   // nothing will come: the reader waits it out
                return IoEvent::Timeout;
            }

            public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
            {
                if ($this->closed || $this->server->closing()) {
                    return IoEvent::Error;
                }
                $this->out .= $this->server->takePushed($this->connection);
                if ($this->out !== '') {
                    $this->server->violation('the client wrote while server output was still unread: '
                        . Assert::escape(\substr($bytes, 0, 60), 80));
                }
                $this->out .= $this->server->receive($bytes);
                return \strlen($bytes);
            }

            public function enableTls(array $context, int $cryptoMethod): array
            {
                if (!$this->server->tlsPending()) {
                    return ['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []];
                }
                $this->server->tlsStarted();
                return ['ok' => true, 'timedOut' => false, 'info' => ScriptedStream::TLS_INFO, 'peer' => null, 'chain' => []];
            }

            public function unreadBytes(): int
            {
                return 0;
            }

            public function pollReadable(): bool
            {
                $this->out .= $this->server->takePushed($this->connection);
                return $this->out !== '' || $this->server->closing();
            }

            public function localName(): ?string
            {
                return $this->local;
            }

            public function peerName(): ?string
            {
                return $this->peer;
            }

            public function lastWarnings(): array
            {
                return [];
            }

            public function lastDeprecations(): array
            {
                return [];
            }

            public function close(): void
            {
                $this->closed = true;
            }
        };
    }

    /** @internal for the in-memory transport */
    public function violation(string $what): void
    {
        $this->violations[] = "connection {$this->connection}: {$what}";
    }

    // ---- command handling ----------------------------------------------------------------------

    private function line(string $line): string
    {
        $this->commands[] = ['connection' => $this->connection, 'line' => $line];
        if ($this->auth !== null) {
            return $this->authStep($line);
        }
        [$verb, $arg] = \array_pad(\explode(' ', $line, 2), 2, '');
        $verb = \strtoupper($verb);
        if ($this->refused && $verb !== 'QUIT') {
            return $this->reply('503 5.5.1 No service');
        }
        if (\strlen($line) + 2 > self::LINE_MAX) {
            return $verb === 'AUTH' ? $this->reply('500 5.5.6 Authentication Exchange line is too long')
                : $this->reply('500 5.5.2 Line too long');
        }
        return match ($verb) {
            'EHLO' => $this->ehlo($arg),
            'HELO' => $this->helo($arg),
            'STARTTLS' => $this->starttls($arg),
            'AUTH' => $this->authStart($arg),
            'MAIL' => $this->mail($arg),
            'RCPT' => $this->rcpt($arg),
            'DATA' => $this->dataCommand($arg),
            'RSET' => $this->rset(),
            'NOOP' => $this->reply('250 2.0.0 OK'),
            'QUIT' => $this->quit(),
            default => $this->reply('500 5.5.2 Command unrecognized'),
        };
    }

    private function ehlo(string $name): string
    {
        if ($name === '') {
            return $this->reply('501 5.5.4 EHLO needs a domain');
        }
        if (isset($this->profile['ehloReply'])) {
            return $this->reply($this->profile['ehloReply']);
        }
        $this->greeted = true;
        $this->transaction = null;
        $extensions = $this->tls
            ? ($this->profile['tlsExtensions'] ?? $this->profile['extensions'])
            : \array_merge($this->profile['extensions'], $this->profile['starttls'] ? ['STARTTLS'] : []);
        if ($this->tls) {
            $extensions = \array_values(\array_filter($extensions, static fn (string $e): bool => \strtoupper($e) !== 'STARTTLS'));
        }
        $this->advertised = \array_map(static fn (string $e): string => \strtoupper(\explode(' ', $e, 2)[0]), $extensions);
        $lines = \array_merge(["{$this->profile['name']} greets {$name}"], $extensions);
        $out = '';
        foreach ($lines as $i => $text) {
            $out .= '250' . ($i === \count($lines) - 1 ? ' ' : '-') . $text . "\r\n";
        }
        return $out;
    }

    private function helo(string $name): string
    {
        if ($name === '') {
            return $this->reply('501 5.5.4 HELO needs a domain');
        }
        $this->greeted = true;
        $this->transaction = null;
        $this->advertised = [];
        return $this->reply("250 {$this->profile['name']}");
    }

    private function starttls(string $arg): string
    {
        if ($arg !== '') {
            return $this->reply('501 5.5.4 Syntax error (no parameters allowed)');
        }
        if ($this->tls || !\in_array('STARTTLS', $this->advertised, true)) {
            return $this->reply('503 5.5.1 STARTTLS not available');
        }
        if (isset($this->profile['starttlsReply'])) {
            return $this->reply($this->profile['starttlsReply']);
        }
        $this->tlsPending = true;
        return $this->reply('220 2.0.0 Ready to start TLS') . ($this->profile['injectAfterStartTls'] ?? '');
    }

    private function authStart(string $arg): string
    {
        [$mechanism, $initial] = \array_pad(\explode(' ', $arg, 2), 2, null);
        $mechanism = \strtoupper((string) $mechanism);
        if (!$this->greeted || !\in_array('AUTH', $this->advertised, true)) {
            return $this->reply('503 5.5.1 AUTH not available');
        }
        if ($this->authed !== null || $this->transaction !== null) {
            return $this->reply('503 5.5.1 Already authenticated, or inside a transaction');
        }
        if ($this->profile['requireTls'] && !$this->tls) {
            return $this->reply('530 5.7.0 Must issue a STARTTLS command first');
        }
        if (!\in_array($mechanism, $this->profile['auth'], true)) {
            return $this->reply('504 5.5.4 Unrecognized authentication type');
        }
        $this->auth = ['mechanism' => $mechanism, 'step' => 0, 'user' => null, 'initial' => $initial !== null, 'json' => false];
        if ($initial !== null) {
            if ($mechanism === 'LOGIN') {
                $this->violation('LOGIN with an initial response (the library never sends one, §5.3)');
            }
            return $this->authStep($initial === '=' ? '' : $initial);
        }
        return $mechanism === 'LOGIN' ? $this->challenge('Username:') : $this->reply('334 ');
    }

    /** One client line inside an AUTH exchange. */
    private function authStep(string $line): string
    {
        $auth = &$this->auth;
        $auth['step']++;
        if ($line === '*') {
            if ($auth['mechanism'] === 'XOAUTH2' && $auth['json']) {
                $this->violation('"*" answered the XOAUTH2 error step (it takes an empty line, §5.3)');
            }
            return $this->authDone(false, '501 5.0.0 Authentication cancelled');
        }
        if ($auth['mechanism'] === 'XOAUTH2' && $auth['json']) {
            if ($line !== '') {
                $this->violation('the XOAUTH2 error step was answered with data instead of an empty line');
            }
            return $this->authDone(false, '535 5.7.8 Username and Password not accepted');
        }
        $decoded = \base64_decode($line, true);
        if ($decoded === false) {
            $this->violation('an AUTH response that is not base64');
            return $this->authDone(false, '501 5.5.2 Cannot decode response');
        }
        switch ($auth['mechanism']) {
            case 'PLAIN':
                $parts = \explode("\0", $decoded);
                if (\count($parts) !== 3) {
                    $this->violation('a PLAIN message without exactly two NULs');
                    return $this->authDone(false, '501 5.5.2 Bad PLAIN message');
                }
                $auth['user'] = $parts[1];
                return $this->authDone($parts[0] === '' && $parts[1] === self::USER && $parts[2] === self::PASSWORD);
            case 'LOGIN':
                if ($auth['step'] === 1) {
                    $auth['user'] = $decoded;
                    return $this->challenge('Password:');
                }
                return $this->authDone($auth['user'] === self::USER && $decoded === self::PASSWORD);
            default:   // XOAUTH2
                if (\preg_match('/\Auser=([^\x01]*)\x01auth=Bearer ([^\x01]*)\x01\x01\z/', $decoded, $m) !== 1) {
                    $this->violation('a malformed XOAUTH2 response');
                    return $this->authDone(false, '501 5.5.2 Bad XOAUTH2 response');
                }
                $auth['user'] = $m[1];
                if ($m[1] === self::USER && \in_array($m[2], $this->profile['tokens'], true)) {
                    return $this->authDone(true);
                }
                $auth['json'] = true;
                return $this->reply('334 ' . \base64_encode((string) \json_encode($this->profile['oauthError'])));
        }
    }

    private function authDone(bool $ok, ?string $failure = null): string
    {
        $this->auths[] = ['connection' => $this->connection, 'mechanism' => $this->auth['mechanism'],
            'user' => $this->auth['user'], 'ok' => $ok, 'initial' => $this->auth['initial']];
        $user = $this->auth['user'];
        $this->auth = null;
        if ($ok) {
            $this->authed = $user;
            return $this->reply('235 2.7.0 Authentication successful');
        }
        return $this->reply($failure ?? '535 5.7.8 Authentication credentials invalid');
    }

    private function challenge(string $text): string
    {
        return $this->reply('334 ' . \base64_encode($text));
    }

    private function mail(string $arg): string
    {
        if (\preg_match('/\AFROM:<([^<>]*)>((?: [^ ]+)*)\z/i', $arg, $m) !== 1) {
            return $this->reply('501 5.5.4 Syntax: MAIL FROM:<address>');
        }
        if (!$this->greeted) {
            return $this->reply('503 5.5.1 EHLO/HELO first');
        }
        if ($this->transaction !== null) {
            return $this->reply('503 5.5.1 Nested MAIL command');
        }
        if ($this->profile['requireTls'] && !$this->tls) {
            return $this->reply('530 5.7.0 Must issue a STARTTLS command first');
        }
        if ($this->profile['requireAuth'] && $this->authed === null) {
            return $this->reply('530 5.7.0 Authentication required');
        }
        $params = $m[2] === '' ? [] : \explode(' ', \ltrim($m[2], ' '));
        foreach ($params as $param) {
            $keyword = \strtoupper(\explode('=', $param, 2)[0]);
            $extension = ['SIZE' => 'SIZE', 'BODY' => '8BITMIME', 'SMTPUTF8' => 'SMTPUTF8', 'RET' => 'DSN', 'ENVID' => 'DSN'][$keyword] ?? null;
            if ($extension === null || !\in_array($extension, $this->advertised, true)) {
                $this->violation("MAIL parameter {$keyword} was not advertised");
                return $this->reply("555 5.5.4 {$keyword} parameter not recognized");
            }
            if ($keyword === 'SIZE' && $this->profile['sizeLimit'] !== null && (int) \substr($param, 5) > $this->profile['sizeLimit']) {
                return $this->reply('552 5.3.4 Message size exceeds fixed limit');
            }
        }
        $override = $this->hook('mail', $m[1], $params) ?? $this->mailLimitReply();
        if ($override !== null) {
            return $this->reply($override);
        }
        $this->transaction = ['from' => $m[1], 'mailParams' => $params, 'to' => []];
        $this->accepted = 0;
        $this->mails++;
        return $this->reply('250 2.1.0 Sender OK');
    }

    private function rcpt(string $arg): string
    {
        if (\preg_match('/\ATO:<([^<>]*)>((?: [^ ]+)*)\z/i', $arg, $m) !== 1) {
            return $this->reply('501 5.5.4 Syntax: RCPT TO:<address>');
        }
        if ($this->transaction === null) {
            return $this->reply('503 5.5.1 Need MAIL before RCPT');
        }
        $params = $m[2] === '' ? [] : \explode(' ', \ltrim($m[2], ' '));
        foreach ($params as $param) {
            $keyword = \strtoupper(\explode('=', $param, 2)[0]);
            if (!\in_array($keyword, ['NOTIFY', 'ORCPT'], true) || !\in_array('DSN', $this->advertised, true)) {
                $this->violation("RCPT parameter {$keyword} was not advertised");
                return $this->reply("555 5.5.4 {$keyword} parameter not recognized");
            }
        }
        $reply = $this->hook('rcpt', $m[1], $params) ?? $this->rcptLimitReply() ?? $this->profile['rcpt'][\strtolower($m[1])]
            ?? '250 2.1.5 Recipient OK';
        if (\str_starts_with($reply, '250') || \str_starts_with($reply, '251')) {
            $this->transaction['to'][] = $m[1];
            $this->accepted++;
        }
        return $this->reply($reply);
    }

    /** The per-connection profiles for MAIL: closeAfter (421), mailLimit (452), LIMITS MAILMAX (452 and a violation). */
    private function mailLimitReply(): ?string
    {
        $closeAfter = $this->profile['closeAfter'] ?? null;
        if ($closeAfter !== null && $this->connectionMessages >= $closeAfter) {
            return '421 4.7.0 Too many messages, closing connection';
        }
        $mailLimit = $this->profile['mailLimit'] ?? null;
        if ($mailLimit !== null && $this->connectionMessages >= $mailLimit) {
            return '452 4.5.3 Too many messages on this connection';
        }
        $mailMax = $this->profile['limits']['MAILMAX'] ?? null;
        if ($mailMax !== null && $this->mails >= $mailMax) {
            $this->violation('MAIL number ' . ($this->mails + 1) . " on this connection exceeds the advertised MAILMAX={$mailMax}");
            return '452 4.5.3 Too many transactions on this connection (MAILMAX)';
        }
        return null;
    }

    /** The per-transaction profiles for RCPT: rcptLimit with afterLimit, LIMITS RCPTMAX (452 and a violation). */
    private function rcptLimitReply(): ?string
    {
        $rcptMax = $this->profile['limits']['RCPTMAX'] ?? null;
        if ($rcptMax !== null && $this->accepted >= $rcptMax) {
            $this->violation('RCPT number ' . ($this->accepted + 1) . " in one transaction exceeds the advertised RCPTMAX={$rcptMax}");
            return '452 4.5.3 Too many recipients (RCPTMAX)';
        }
        $limit = $this->profile['rcptLimit'] ?? null;
        if ($limit === null || $this->accepted < $limit) {
            return null;
        }
        if ($this->groupLimited && isset($this->profile['afterLimit'])) {
            return $this->profile['afterLimit'];
        }
        $this->groupLimited = true;
        return $this->profile['rcptLimitReply'] ?? '452 4.5.3 Too many recipients';
    }

    private function dataCommand(string $arg): string
    {
        if ($arg !== '') {
            return $this->reply('501 5.5.4 DATA takes no parameters');
        }
        if ($this->transaction === null) {
            return $this->reply('503 5.5.1 Need MAIL before DATA');
        }
        if ($this->transaction['to'] === []) {
            return $this->reply('554 5.5.1 No valid recipients');
        }
        $override = $this->hook('data') ?? $this->profile['dataReply'] ?? null;
        if ($override !== null) {
            if (!\str_starts_with($override, '354')) {
                $this->transaction = null;
            }
            return $this->reply($override);
        }
        $this->data = '';
        return $this->reply('354 End data with <CR><LF>.<CR><LF>');
    }

    /** Message data up to the terminator, which must come in a write of its own (I5). */
    private function receiveData(string $bytes): string
    {
        $all = "\r\n" . $this->data . $bytes;   // the data starts at a line start
        $end = \strpos($all, "\r\n.\r\n");
        if ($end === false) {
            $this->data .= $bytes;
            return '';
        }
        $this->writes[] = 1;
        $body = \substr($all, 2, $end);   // up to and including the CRLF before "."
        $rest = (string) \substr($all, $end + 5);
        if ($end !== \strlen($this->data) && !($this->profile['tcp'] ?? false)) {   // the "." is not the first byte of this write
            $this->violation('the terminator was not in a write of its own');
        }
        $this->data = null;
        if (\preg_match('/\r(?!\n)|(?<!\r)\n/', $body) === 1) {
            $this->violation('a bare CR or LF in the message data');
        }
        $lines = $body === '' ? [] : \explode("\r\n", \substr($body, 0, -2));
        foreach ($lines as $k => $line) {
            if (\str_starts_with($line, '.')) {
                $lines[$k] = (string) \substr($line, 1);   // RFC 5321 §4.5.2
            }
        }
        $message = $this->transaction + ['data' => $lines === [] ? '' : \implode("\r\n", $lines) . "\r\n"];
        $this->transaction = null;
        $out = $this->finish($message);
        if ($rest !== '') {
            if (!($this->profile['tcp'] ?? false)) {
                $this->violation('bytes followed the terminator in the same write');
            }
            $out .= $this->receive($rest);
        }
        return $out;
    }

    private function finish(array $message): string
    {
        if ($this->profile['sizeLimit'] !== null && \strlen($message['data']) > $this->profile['sizeLimit']) {
            return $this->reply('552 5.3.4 Message size exceeds fixed limit');
        }
        $override = $this->hook('final', $message);
        if ($override !== null) {
            return $this->reply($override);
        }
        $this->messages[] = ['connection' => $this->connection] + $message;
        $this->connectionMessages++;
        return $this->reply('250 2.0.0 Ok: queued as FAKE' . \count($this->messages));
    }

    private function rset(): string
    {
        $this->transaction = null;
        return $this->reply('250 2.0.0 Reset state');
    }

    private function quit(): string
    {
        $this->closing = true;
        return $this->reply('221 2.0.0 Bye');
    }

    /** A hook's reply line, or null. */
    private function hook(string $name, mixed ...$args): ?string
    {
        $hook = $this->profile['hooks'][$name] ?? null;
        if ($hook === null) {
            return null;
        }
        return $hook($this->context(), ...$args);
    }

    private function context(): array
    {
        return [
            'connection' => $this->connection, 'tls' => $this->tls, 'authed' => $this->authed, 'mails' => $this->mails,
            'messages' => $this->connectionMessages, 'accepted' => $this->accepted, 'total' => \count($this->messages),
        ];
    }

    /** One reply line plus CRLF; a 421 closes the connection. */
    private function reply(string $line): string
    {
        if (\str_starts_with($line, '421')) {
            $this->closing = true;
        }
        return $line . "\r\n";
    }
}
