# tehsmtp: design (v1, lean)

**Status:** the final v1 design: signatures and short pseudocode, no implementation code. It merges three competing proposals after two critic rounds; the lean edition keeps every feature and correctness decision and drops process scaffolding (Resolved decisions, in the Decisions log). "Research item 165", "message item 6.19", P12, M50 or G34 point into `docs/research/{protocol,message,php}.md`.

**Verified findings the design relies on** (PHP 8.3.3; each is re-checked by the suite: V2/V3 TraceScrubTest, V4 DoubleIncludeTest, V5 and V7 RedactionTest, V6 the chunk-invariance harness):

| # | Finding | Consequence |
|---|---|---|
| V1 | Without opcache, a top-level class with no parent and no interface is bound at compile time, so an early-`return` guard returns before the interface-implementing classes exist | No top-level declarations (§2.1) |
| V2 | Overwriting a parameter before anything throws removes its value from the trace (PHP records current values; `zend.exception_ignore_args=0` is the default) | Scrub, then validate (§8.4) |
| V3 | 8.1 ignores `#[\SensitiveParameter]`: a bind-time TypeError caused by *another* argument of the same call records the raw credential; 8.2+ honours the attribute | Documented 8.1 residual risk (§8.4) |
| V4 | Under opcache, plain classes and interfaces without `extends` are copied into the class table when the cached script loads, so any early-`return` guard fatals on a second include or copy. Declarations inside a conditional block are never hoisted (three include paths, two copies, opcache on and off; the test needs `opcache.file_update_protection=0`) | One conditional block holds every declaration (§2.1, D26) |
| V5 | A secret in a bare closure leaks through `var_dump((array)$s)` and `print_r((array)$s)`; a closure over an anonymous holder whose `__debugInfo()` is `[]` leaks through none of `var_export`, `var_dump`, `print_r`, casts, `debug_zval_dump`, `json_encode` | `Secret` storage (§8.4) |
| V6 | The §3.9 `DotStuffer` equals whole-string stuffing over 20,000 random CRLF/dot bodies split into 1–4-byte pieces with `''` chunks inserted (0 mismatches) | §3.9; same corpus in §9.4 |
| V7 | `serialize($e)` throws when any trace argument is a Closure, an `OpenSSLCertificate` or an `OpenSSLAsymmetricKey`; a resource serialises as `i:0;` | Serialisable traces (§8.4) |
| V8 | K1: `stream_set_read_buffer($s, 0)` survives `enable_crypto`, and one `fread($s, 32768)` returns at most one TLS record (≤ 16384 bytes) and drains it. `stream_select` does see plaintext left inside OpenSSL, because it moves those bytes into PHP's buffer (`unread_bytes` > 0). After that, an `fread` asking for more than `unread_bytes` blocks until the stream timeout: after a 64-byte probe, the rest of a 102-byte reply arrived only at the 5 s deadline | Every read asks for `READ_CHUNK`, including the §3.6 and §4.4 probes (not 64); `readSome` reads `min($max, unread_bytes)` when `unread_bytes` > 0; TLS reads return ≤ 16 KiB |
| V9 | K2: after a TLS 1.3 handshake, the session tickets make `pollReadable()` true about 10 ms later, and `readSome(…, 0.2)` then returns Timeout with nothing lost (TLS 1.2 is never readable). A server close (close_notify, bare FIN or a killed process) reads as `''` with meta `eof` true, but only if a `stream_select` preceded the `fread`; otherwise, on TLS, `eof` stays false (PHP derives it from a stale C errno), so `StreamByteStream` treats `''` from a blocking TLS read as Eof. The flags are per call. `feof()` blocks while only a ticket is pending, whatever `stream_set_timeout` says; on TLS, `stream_set_timeout(0, 0)` means no timeout; a write after the close returns 0 | The §3.6 and §4.4 probe rules stand. `StreamByteStream` never calls `feof()`. It classifies by `stream_get_meta_data()`: bytes, else `timed_out`, else `eof`, else Error; `''` and `false` alike. With no time left it returns Timeout without a call, otherwise it passes ≥ 1 µs; `writeSome` treats 0 as a failure |
| V10 | K3: a blocking `stream_socket_enable_crypto` on a `tcp://` stream (STARTTLS or implicit) is bounded by `stream_socket_client`'s timeout argument. The limit applies afresh to each call and cannot be stretched: 2.0 → 2.01 s, 5.0 → 5.00 s, 1.5 → 1.51 s, even against a trickling server. `stream_set_timeout` never bounds it, and `default_socket_timeout` only does when the argument is omitted. A timeout warns "SSL: Handshake timed out" and leaves the stream non-blocking | D22 holds with no v1.x change: `StreamConnector` always passes `Timeouts->connect` explicitly; after a handshake timeout the stream is closed at once |
| V11 | Under opcache, the optimiser's dead-code elimination removes `$param = null;` (and `= ''`) as a dead store when the parameter can hold only a string, so the raw value stays in the trace; `\settype($param, 'null')` (an internal call with a by-reference argument) survives in every case. Found by track F; checked by `tests/unit/Secret/ScrubTest.php` in an opcache child with `file_update_protection=0` | Every scrub step (§2.5, §8.4) empties the parameter with `\settype($param, 'null')` |

The spike results (K1–K3, §11) are appended as V8–V10; V11 came from the build.

---

## 0. Principles

### 0.1 Simplifications
- **S1. Built messages are 7-bit-safe, except raw UTF-8 local parts.** Text uses QP or base64, headers RFC 2047, domains A-labels. The one exception is a non-ASCII local part, which RFC 6532 allows only as raw UTF-8 (§3.5). So rendering never depends on the server: the message is rendered and signed **once, before connecting**, SIZE is known in advance, and DKIM survives relays. Capabilities only decide whether the message may be sent. There is no 8-bit opt-in.
- **S2. `send()` either returns or throws.** It returns a `Result` when at least one recipient succeeded and none is Unknown. It throws `SmtpException` for a definite failure and `DeliveryUnknownException` for "possibly delivered", a **sibling** class, so `catch (SmtpException)` can never retry it.
- **S3. The library manages the connection:** opened lazily, reused after a liveness probe (RSET after idle), reconnected transparently at most once per `send()` and only before anything was committed (§3.8).
- **S4. Configuration is a flat list of named constructor arguments.** The only helper objects are `Timeouts`, `Dkim` and `Secret`. One `Mailer` talks to exactly one SMTP server (D19).
- **S5. The rendered message lives in a refcounted `Spool`** (`php://temp`, or a file under `spoolDir`); DKIM, SIZE and DATA each re-read it.
- **S6. I/O is blocking.** Only MAIL and RCPT are pipelined, in bounded groups; DATA never.
- **S7. Messages are never retried.** No queue; an Unknown outcome is never re-sent.
- **S8. The library builds every message:** a `Message` sent with `send()`; there is no API for pre-built bytes and no forwarding of other messages. An `.eml` file given to `attach()` goes as a generic base64 file (§6.6).

### 0.2 Threat model
| # | Adversary or hazard |
|---|---|
| T1 | An active network attacker: STARTTLS stripping, forged 454 or EHLO 5xx, plaintext injected before TLS, certificate substitution |
| T2 | A hostile or buggy server: unbounded or trickled replies, mixed codes, stray 3xx, a 421 at any point, capabilities that lie |
| T3 | Hostile data reaching the API: CR/LF/NUL, a comma smuggling a recipient, a `:` or SP in a header name smuggling a field, bare LF, `../` in filenames |
| T4 | People who read logs, traces or dumps: credentials in transcripts, messages, trace arguments, `var_dump`, `var_export`, array casts, `serialize` |
| T5 | A careless caller: insecure configuration, retry loops that duplicate mail, a connection shared across a fork, a boolean `send()` |
| T6 | The runtime: handlers that turn warnings or deprecations into exceptions, 8.2+ code on an 8.1 floor, `text=auto` rewriting fixtures, `assert()` compiled out, early binding (V1), opcache copying declarations at load (V4) |

**Non-goals:** direct MX delivery; MTA-STS or DANE enforcement (only hooks: `verifyPeer`, `pins`, the `host`/`connectAddress` split); queueing; obtaining OAuth tokens; failover (D19); defence against a compromised local host.

### 0.3 Invariants
Each invariant has a test that fails when it is broken (§9.6).

- **I1.** A credential is sent only over TLS whose chain and hostname were verified; or in plaintext to a **connected loopback peer IP** with `PlaintextAuth::LoopbackOnly`; or with an explicit "dangerously" opt-in for that exact case.
- **I2.** In `Tls::StartTls`, only EHLO, STARTTLS and QUIT are sent before TLS, and no byte received before TLS is interpreted after it.
- **I3.** Command lines and header bytes are built only from validated parts; there is no raw-command API. A string that names a mailbox means exactly one mailbox, and a header name is always one RFC 5322 field name.
- **I4.** The bytes signed, counted for SIZE and sent (before dot-stuffing) are identical, held in an immutable `Rendered`.
- **I5.** The only end-of-data sequence on the wire is the library's `CRLF.CRLF`, in its own write. No data without a 354; a failure mid-body never sends the terminator.
- **I6.** Every **read** has an absolute monotonic deadline plus byte and line caps. **Writes** are bounded per slice (RFC 5321 data-block semantics), with an optional absolute limit on the whole body (§3.10).
- **I7.** Every outcome is Success, Transient, Permanent or Unknown. Unknown is never retried automatically and `catch (SmtpException)` never catches it.
- **I8.** Per-recipient results always exist; there is no boolean API.
- **I9.** No global state is left behind: the error handler is scoped and restored; no ini changes, `set_time_limit`, `ignore_user_abort` or persistent sockets; no static mutable state except the `@internal` test hook `Guard::$deprecationSink`, null by default and assigned only by `tests/bootstrap.php` (§8.5).
- **I10.** With an injected `Clock`, `RandomSource` (on the `Mailer` *and* each `Message`) and `Connector`, the rendered bytes (Content-IDs included) and the wire transcript are reproducible byte for byte.
- **I11.** Capabilities belong to one connection and one TLS epoch and are checked by epoch on every use.
- **I12.** Memory is roughly O(largest in-memory text + spool threshold + 64 KiB), regardless of attachment size (§6.8).
- **I13.** No userland frame that can throw ever holds a revealed credential as an argument (V2, §8.4), including internal `TypeError`/`ValueError` from stream functions and exceptions an application's handler throws for a deprecation.

---

## 1. Public API

### (a) Simple text email
```php
require_once __DIR__ . '/tehsmtp.php';
use Tehsmtp\{Mailer, Message};

$mailer = new Mailer('smtp.example.com', username: 'me@example.com', password: getenv('SMTP_PASSWORD'));
$result = $mailer->send((new Message)
    ->from('Me <me@example.com>')
    ->to('you@example.org')                 // a string is exactly ONE mailbox
    ->subject('Hello')
    ->text("Hi!\nBye."));                   // LF is fine; normalised to CRLF when rendered
echo $result->messageId;
```
**Defaults:** port 587 with `Tls::StartTls` (required, fails closed); the chain and the name `smtp.example.com` are verified; AUTH is automatic (PLAIN, else LOGIN) and only over verified TLS; 7-bit rendering (S1); RFC 5321 timeouts; one lazily opened connection, QUIT on `close()` or, best effort, in the destructor.

**Local development relay** (Mailpit and similar): `new Mailer('127.0.0.1', port: 1025, tls: Tls::None)`. If the relay wants AUTH, add `plaintextAuth: PlaintextAuth::LoopbackOnly`; the loopback check uses the **connected peer IP**, never the host name (§5.1).

### (b) HTML, attachments and an inline image
```php
use Tehsmtp\{Mailer, Message, Address};

$msg = (new Message)                                       // new Message(random: $rng) for reproducible CIDs
    ->from('Shop <orders@shop.example>')
    ->to('Ann Lee <ann@example.org>', 'bob@example.net')   // variadic; each string = one mailbox
    ->cc(...Address::parseList($trustedHeaderValue))        // lists ONLY through the explicit parser
    ->bcc('audit@shop.example')                            // envelope only; never rendered
    ->subject('Your invoice №1042 ✔');                     // RFC 2047 applied automatically

$logo = $msg->embed(__DIR__ . '/logo.png');                // "cid:<32 hex>@cid.invalid"
$msg->html("<p>Hello Ann,</p><img src=\"$logo\" alt=\"Shop\">")
    ->text("Hello Ann,\nyour invoice is attached.")        // text/plain first in the alternative
    ->attach(__DIR__ . '/invoice-1042.pdf')                // streamed while rendering, never read whole
    ->attach(__DIR__ . '/ueberweisung.pdf', name: 'Überweisung.pdf', type: 'application/pdf')   // RFC 2231 filename*
    ->attachData($csv, 'items.csv', 'text/csv');

$result = $mailer->send($msg);
foreach ($result->rejected() as $r) { error_log("{$r->address} rejected: {$r->reply}"); }
foreach ($result->warnings as $w)   { error_log($w); }     // e.g. "cid-unreferenced: …"
```

### (c) XOAUTH2 through Gmail with STARTTLS
```php
use Tehsmtp\{Mailer, Reason, SmtpException};

$mailer = new Mailer('smtp.gmail.com',                     // 587 + required STARTTLS
    username: 'me@gmail.com',
    oauthToken: fn (bool $forceRefresh): string => $tokens->accessToken($forceRefresh));
try {
    $mailer->send($msg);
} catch (SmtpException $e) {
    if ($e->reason === Reason::Auth) {
        $status = $e->details['oauthError']['status'] ?? null;   // "401" even after the one automatic refresh
    }
}
```
Setting `oauthToken` selects XOAUTH2; the library never fetches tokens. The provider runs at every AUTH with `false`, and once more with `true` after a JSON status 401; if it throws, the send fails with `Reason::Auth` and nothing was sent (§5.2). `authInitialResponse` is `'auto'` (one step when `AUTH XOAUTH2 <b64>` fits in 512 octets, else two, as Microsoft-size tokens need), `'never'` or `'always'` (§5.3).

### (d) DKIM-signed
```php
use Tehsmtp\{Mailer, Dkim};

$rsa = Dkim::rsa('example.com', 's2026', 'file:///etc/dkim/s2026.pem');           // rsa-sha256, relaxed/relaxed
$ed  = Dkim::ed25519('example.com', 'ed2026', getenv('DKIM_ED25519_SEED_B64'));   // needs ext-sodium
$mailer = new Mailer('smtp.example.com', username: 'me@example.com', password: $pw, dkim: [$ed, $rsa]);
$mailer->send($msg);                    // render → encode → sign → self-verify → SIZE → dot-stuff → send

echo $rsa->dnsRecord();                 // s2026._domainkey.example.com. IN TXT ( "v=DKIM1; k=rsa; p=MIIB…" "…" )
```

### (e) Several messages on one connection
```php
use Tehsmtp\{Mailer, Message, SmtpException, DeliveryUnknownException};

$mailer   = new Mailer('smtp.example.com', username: 'news@example.com', password: $pw,
                       logger: fn (string $line) => error_log($line));   // already redacted and sanitised
$mailer->connect();                                                       // optional: fail fast on TLS or AUTH
$template = (new Message)->from('News <news@example.com>')->subject('September news');

foreach ($subscribers as $s) {
    $msg = (clone $template)->to($s['email'])->html(page($s))->text(plain($s));  // new Date, Message-ID, CIDs
    try {
        $r = $mailer->send($msg);                     // reused session: probe, RSET after idle, reconnect (§3.8)
        markSent($s, $r->messageId);
    } catch (DeliveryUnknownException $e) {           // timeout or EOF after "." — POSSIBLY delivered
        markNeedsReview($s, $e->result);              // never re-send automatically
    } catch (SmtpException $e) {                      // can never be Unknown
        $e->isTransient() ? requeueLater($s) : markBounced($s, (string) $e->reply);
    }
}
$mailer->close();                                     // QUIT, then 221; never throws
```

---

## 2. Class, enum and interface inventory

### 2.1 File rules and order
**Packaging amendment (Resolved decision 8).** The library ships as **five files in `src/`** instead of one; the user allowed up to about six. The class inventory, order and every convention below are unchanged; only the split is new. Callers copy `src/` and `require_once 'src/tehsmtp.php'`, which loads the rest.
```
src/tehsmtp.php  entry point + core (25 declarations)
    <?php  /** §0 docblock: quick start, requirements, extension matrix, file map */
    declare(strict_types=1); namespace Tehsmtp;
    if (!\class_exists(SmtpException::class, false)) {   // the ONLY top-level statement after namespace
§1  interfaces    TehsmtpException, Clock, RandomSource, ByteStream, Connector
§2  enums         Tls, PlaintextAuth, AuthMethod, Outcome, Reason, Stage, Scope, IoEvent; State @internal
§3  exceptions    SmtpException, DeliveryUnknownException, MessageException, ConfigException, UsageException
§4  core values   Secret, Timeouts, SystemClock, SystemRandom
§6a helpers       Text, Guard
        require_once __DIR__ . '/Message.php';  require_once __DIR__ . '/Dkim.php';
        require_once __DIR__ . '/Protocol.php'; require_once __DIR__ . '/Mailer.php';
    }                                            // end of the guard block; nothing after it
src/Message.php   Address, Message; Encoder, Idna; Renderer, Rendered, Spool            (7)
src/Dkim.php      Dkim, DkimCanon                                                        (2)
src/Protocol.php  Reply; Capabilities, Wire, DotStuffer, Sasl, Session; StreamByteStream, StreamConnector (8)
src/Mailer.php    Mailer, RecipientResult, Result                                        (3)
```
**Every file has the same shape:** `<?php`, a docblock, `declare(strict_types=1);`, `namespace Tehsmtp;`, then ONE guard `if (!\class_exists(<first class in the file>::class, false)) { … }` holding only declarations (and, in `tehsmtp.php` only, the four `require_once` lines at the end of the block). Declarations inside a conditional block are never hoisted or early-bound, with or without opcache (V1, V4), so a second include of the entry point, or a second copy of the whole `src/` folder, skips everything. The sub-files are loaded only by the entry point, after the core, so interfaces always precede their implementers (`StreamByteStream` implements `ByteStream`, and so on). No sub-file declares an interface. No file uses `use` imports (illegal inside a block) or traits; global classes are written fully qualified.
**Declarations: 45** = 5 interfaces + 9 enums + 5 exceptions + 8 public values + 3 facade + 15 internals (25 + 7 + 2 + 8 + 3 across the five files). The anonymous holder class inside `Secret` is an expression and not counted. The sentinel is `SmtpException` because every version of the file declares it; since nothing is hoisted, the check always runs before anything in the block exists.

**Written conventions**, enforced by review and the release read-through (R6), and by the token-scan checks named in the last item:
- **Structure.** `<?php` first (text before it would be output on every include), then the §0 docblock, then `declare(strict_types=1)` as the first statement; one unbraced namespace; the guard `if` is the only other top-level statement (no top-level `return`, function or statement, nothing after the block); the block holds only interface, enum and class declarations.
- **Topological order for every declaration**, because nothing in the block is hoisted: an interface before anything implementing it (the exceptions implement `TehsmtpException`; System\*/Stream\* classes theirs). No class extends a userland class. Types, defaults and constant expressions resolve lazily and impose no order.
- **8.1 syntax and symbols only.** Allowed: enums, promoted readonly properties, `new` in initialisers, `never`, first-class callables, anonymous classes. **Not allowed**, by the version that added it. 8.2: readonly classes, DNF types, standalone `true`/`false`/`null` types, constants in traits, an enum's `->value` or `->name` in a constant expression, and the symbols `SensitiveParameterValue`, `ini_parse_quantity`, `memory_reset_peak_usage`, `openssl_cipher_key_length`, `sodium_crypto_stream_xchacha20_xor_ic` and anything under `Random\` (never `catch (\Random\RandomException)`: 8.1's `random_bytes` throws `\Exception`, G28). 8.3: typed class constants, `#[\Override]`, a dynamic class-constant fetch `C::{$x}`, static-variable initialisers that are not constant expressions, re-initialising a readonly property in `__clone`, and `json_validate`, `mb_str_pad`, `str_increment`, `str_decrement`, `stream_context_set_options`.
- **Readonly and clone.** 8.1 and 8.2 cannot re-assign a readonly property on a clone, so builders (`Message`) use private mutable properties and value objects (`Rendered`, `Reply`) are rebuilt through their constructors.
- **Forbidden in the shipped file:** `PHP_EOL`; `strtolower`, `strtoupper`, `ucfirst`, `lcfirst`, `ucwords` (locale-dependent on 8.1; use `Text::lower/upper`); `mb_encode_mimeheader`, `iconv_mime_encode`, `quoted_printable_encode`, `chunk_split`; `fgets`, `stream_get_line`; `pfsockopen`, `STREAM_CLIENT_PERSISTENT`, `set_time_limit`, `ignore_user_abort`, `ini_set`; `assert(`, `uniqid`, `mt_rand`, `rand(`; the `TLS_CLIENT`, `SSLv23_*` and `ANY_CLIENT` constants; `@`-suppression, `error_get_last`, `set_error_handler` outside `Guard`; `$_SERVER`; `filter_var`; `base64_decode` without strict `true`.
- **Float comparisons.** Never negate a float comparison (`!($x > 0.0)`): opcache's optimiser rewrites it as `$x <= 0.0`, which lets NAN through; write `\is_nan($x) || $x <= 0.0` (verified on 8.3 with opcache, with and without JIT).
- **Guard frames.** Every `Guard::run` closure is a single internal-function call whose arguments are variables, literals, property reads or `->reveal()`. No userland code runs inside a Guard frame, so our own bugs (an undefined key, say) are never collected as warnings (§8.4). The only static property is `Guard::$deprecationSink`; nothing in the shipped file assigns it.
- **The automated checks.** `SyntaxFloorTest` (§9.5) flags every "Not allowed" item a token scan can see (all but the static-initialiser rule), in `tehsmtp.php` and `tests/`. Why this one: the dev box has only 8.3 (G38), and 8.2+ syntax and 8.2+ symbols are the slips a suite on a newer PHP cannot see, each fatal for 8.1 users on that path. The structure rules are covered by DoubleIncludeTest (§9.1), I9 by GlobalStateTest (§9.6). At release R6 two more token scans over the five files in `src/` were added, so the release read-through no longer has to catch them: `ForbiddenCallsTest` (the whole "Forbidden" list, with a negative control) and `GuardFramesTest` (the Guard-frame rule); `ReadmeTest` keeps README.md true to the code.

**Inclusion.** `require_once` is the documented way in. A second include through another path, or a second bundled copy, is a no-op (opcache on and off, V4). If two *different* versions are bundled, the first one loaded wins; `Mailer::VERSION` shows which, and the README recommends a single copy.

### 2.2 Interfaces and enums
```php
interface TehsmtpException extends \Throwable {}
interface Clock        { public function now(): \DateTimeImmutable; public function monotonic(): float; } // seconds
interface RandomSource { public function bytes(int $length): string; }
interface ByteStream {                     // thin I/O primitive; NEVER throws, not even internal Errors (I13)
    public function readSome(int $max, float $timeout): string|IoEvent;   // ≥1 byte, or Timeout/Eof/Error
    public function writeSome(string $bytes, float $timeout): int|IoEvent; // ≥1 byte written, or Timeout/Error
    public function enableTls(array $context, int $cryptoMethod): array;
        // ['ok'=>bool,'timedOut'=>bool,'info'=>?array,'peer'=>?\OpenSSLCertificate,'chain'=>list<\OpenSSLCertificate>]
    public function unreadBytes(): int;          // PHP's stream buffer (stream_get_meta_data); -1 = unknown
    public function pollReadable(): bool;        // stream_select with zero wait; true on error (forces a probe read)
    public function localName(): ?string;        // raw stream_socket_get_name($s, false): "addr:port" (§5.1)
    public function peerName(): ?string;         // raw stream_socket_get_name($s, true), parsed per §5.1
    public function lastWarnings(): array;       // warnings, notices, caught-Throwable class+message of the last call
    public function lastDeprecations(): array;   // deprecations captured by the last call (§8.5)
    public function close(): void;
}
interface Connector { public function connect(string $address, int $port, float $timeout, ?string $bindTo): ByteStream; }
                                                 // throws SmtpException(Connect); never handles secrets

enum Tls: string {
    case None = 'none';                   // plaintext
    case StartTls = 'starttls';           // STARTTLS REQUIRED, verified (default unless port 465)
    case Opportunistic = 'opportunistic'; // RFC 7435: STARTTLS if offered, UNAUTHENTICATED encryption, never AUTH
    case Implicit = 'implicit';           // SMTPS: TLS before the greeting
    public function defaultPort(): int;   // None 25, StartTls 587, Opportunistic 25, Implicit 465
}
enum PlaintextAuth { case Never; case LoopbackOnly; case DangerouslyAllowAny; }
enum AuthMethod: string { case XOAuth2 = 'XOAUTH2'; case Plain = 'PLAIN'; case Login = 'LOGIN'; }
enum Outcome { case Success; case Transient; case Permanent; case Unknown; }
enum Reason {
    case Connect; case Timeout; case ConnectionLost;
    case Tls;        // handshake or STARTTLS failure (network or protocol)
    case TlsVerify;  // chain, name, pin or verifyPeer refusal: Permanent; never retried with weaker settings
    case Injection;  // unsolicited bytes around STARTTLS: Permanent (integrity problem; needs a human)
    case Protocol;   // bad grammar, mixed codes, limits exceeded, wrong reply count, desync, unexpected 2yz
    case Rejected;   // negative reply to the greeting, EHLO/HELO, MAIL, DATA or the final reply
    case Recipients; // no recipient accepted, or an allOrNothing violation
    case Auth; case Capability; case TooLarge;
    case Local;      // spool or temp failure, attachment vanished or changed, RNG failure
}
enum Stage: string { case Prepare='prepare'; case Connect='connect'; case Tls='tls'; case Greeting='greeting';
    case Ehlo='ehlo'; case Helo='helo'; case StartTls='starttls'; case Auth='auth'; case Mail='mail'; case Rcpt='rcpt';
    case Data='data'; case Body='body'; case Final='final'; case Rset='rset'; case Quit='quit'; case Idle='idle'; }
enum Scope: string { case Session='session'; case Transaction='transaction'; case Recipient='recipient'; }   // §8.3
enum IoEvent { case Timeout; case Eof; case Error; }
/** @internal */ enum State { case Disconnected; case Connecting; case TlsHandshake; case AwaitGreeting; case Greeted;
    case Ready; case StartTlsSent; case NeedEhlo; case AuthInProgress; case InTransaction; case AwaitData;
    case Streaming; case AwaitFinal; case Quitting; case Closed; case Broken; }
```

### 2.3 Exceptions (flat; classification is data)
```php
final class SmtpException extends \RuntimeException implements TehsmtpException {      // definite failure
    public function __construct(string $message,
        public readonly Reason $reason, public readonly Outcome $outcome,   // outcome: Transient|Permanent only
        public readonly Stage $stage,   public readonly Scope $scope,       // scope: §8.3
        public readonly ?string $command = null,   // REDACTED command that got the deciding reply ("RCPT TO:<a@b>",
                                                   //   "AUTH PLAIN [redacted]", "[body]", "."); null: connect/TLS/greeting/prepare
        public readonly ?Reply $reply = null,
        public readonly ?Result $result = null,    // per-recipient detail once RCPT was reached
        public readonly bool $retrySafe = false,   // Transient AND nothing committed
        public readonly bool $connectionUsable = false,   // session still Ready (e.g. after RSET)
        public readonly array $details = [],       // phpWarnings, phpDeprecations, errno, tlsDiagnostics, oauthError, hint, warnings
        public readonly array $transcript = [],    // last ≤ 50 redacted, sanitised lines
        ?\Throwable $previous = null);
    public function isTransient(): bool; public function isPermanent(): bool; public function isClientError(): bool;
}
final class DeliveryUnknownException extends \RuntimeException implements TehsmtpException { // SIBLING, not a subclass
    public readonly Stage $stage;      // Final (or Body for a failed terminator write)
    public readonly Scope $scope;      // always Transaction
    public readonly ?string $command;  // "." (the terminator)
    public readonly Result $result;    // includes recipients delivered in earlier chunks
    public readonly array $details; public readonly array $transcript;
}
final class MessageException extends \InvalidArgumentException implements TehsmtpException {
    public readonly string $field;     // "to[1]", "subject", "from", "envelope.to", "envelope.from", "header.name",
                                       // "header.value", "attachment[2].name", "attachment[0].type", "envid", …
    public readonly bool $injection;   // CR/LF/NUL/C0/DEL, a ':' / SP in a header name, a bad rawHeader fold
}
final class ConfigException extends \LogicException implements TehsmtpException { public readonly ?string $extension; }
final class UsageException  extends \LogicException implements TehsmtpException {}
    // fork, re-entrancy, clone of a Mailer, use of an UNSERIALIZED Mailer / Message / Dkim / Secret (§8.4)
```
Internal misuse, such as a `Session` method called in the wrong state, raises a plain `\LogicException` (a library bug), so a 503 from the server always means a server problem or a desynchronised stream.

### 2.4 Public value objects
```php
final class Secret {                                        // credentials, tokens, key material; storage §8.4
    public static function of(#[\SensitiveParameter] string $value): self;       // one parameter; never throws
    /** @internal */ public static function wrap(string|self|null $v): ?self;    // never throws; never sees a Closure
    /** @internal */ public function reveal(): string;     // only inside expressions passed to INTERNAL functions;
                                                            //   a poisoned Secret throws UsageException
    public function length(): int;
    public function __debugInfo(): array;                   // ['secret' => '[redacted 17 bytes]']
    public function __serialize(): array;                   // ['secret' => '[redacted]']
    public function __unserialize(array $data): void;       // POISONED: reveal() throws UsageException, length() is 0
    public function wipe(): void;                           // sodium_memzero when present, else overwrite
}                                                           // no __toString: (string)$secret is an Error

final class Timeouts {   // seconds (float), validated positive and finite; per-stage semantics in §3.10
    public function __construct(public readonly float $connect = 30.0,   // TCP connect AND each TLS handshake (D22)
        public readonly float $greeting = 300.0, public readonly float $command = 300.0, public readonly float $data = 120.0,
        public readonly float $block = 180.0,  public readonly float $final = 600.0, public readonly float $quit = 10.0,
        public readonly ?float $bodyTotal = null,   // optional absolute limit on the whole body transfer
        public readonly float $idleProbe = 30.0,    // idle longer ⇒ RSET must return 250 before reuse
        public readonly float $maxIdle = 240.0);    // idle longer ⇒ QUIT and reconnect (server idle limit is 300)
    public static function interactive(): self;     // 10/30/30/30/60/120/5; docblock carries the duplicate warning
}

final class Address {
    public readonly string $email;      // local part as given (case kept) @ domain (A-label, lower-case) or literal
    public readonly string $name;       // display name, '' if none
    public function __construct(string $email, string $name = '');   // validates the addr-spec; never parses $name
    public static function parse(string $mailbox): self;             // EXACTLY one mailbox (name-addr or addr-spec)
    public static function parseList(string $list): array;           // list<self>; comments dropped, groups flattened
    public function localPart(): string;   public function domain(): string;   public function unicodeDomain(): ?string;
    public function needsSmtpUtf8(): bool;                           // non-ASCII local part
    public function forEnvelope(): string;                           // minimally quoted local part @ A-label
    public function headerTokens(): array;                           // list<string>, fold-ready (§6.3)
    public function forHeader(): string;                             // DISPLAY only: tokens joined with SP, unfolded
    public function key(): string;                                   // de-duplication: exact local part, lower-cased domain
    public function __toString(): string;                            // forHeader()
}

final class Reply {
    public function __construct(public readonly int $code,
        public readonly array $lines,             // DISPLAY text after the code: sanitised, each ≤ 512 (§8.5); never parsed
        public readonly ?string $enhanced = null, // "5.1.1", class-checked, extracted from the RAW first line
        public readonly bool $local = false,      // synthesised by tehsmtp (connection lost, local 5.3.4, …)
        public readonly bool $enhancedAdvertised = true);
    public function outcome(): Outcome;           // by the first digit
    public function isClientError(): bool;        // 500–504 or 555: a tehsmtp bug or an unadvertised parameter
    public function text(): string;               // lines joined with "\n", enhanced codes removed
    public function __toString(): string;         // "550 5.1.1 User unknown"
    /** @internal */ public static function parse(int $code, array $rawTexts, bool $parseEnhanced, bool $advertised,
                                                  array &$warnings): self;   // raw texts are NOT stored
}

final class RecipientResult {
    public readonly Address $address;  public readonly Outcome $outcome;
    public readonly ?Reply $reply;       // the DECIDING reply (§8.2)
    public readonly int $transaction;    // chunk index; -1 = never attempted
    public readonly bool $cascaded;      // inherited from a MAIL or DATA failure (the 503s are not blamed)
}

final class Result {
    public readonly string $messageId;   // the rendered Message-ID
    public readonly int $size;           // octets declared in SIZE
    public readonly array $recipients;   // list<RecipientResult>
    public readonly array $replies;      // list<Reply>: final reply of each transaction (often holds the queue ID)
    public readonly array $warnings;     // list<string>, each "<stable-code>: <message>"
    public readonly array $tls;          // ['protocol','cipher','verified','peerSha256'] or []
    public function ok(): bool;          // every recipient Success
    public function accepted(): array;   public function rejected(): array;   public function deferred(): array;
    public function unknown(): array;    // each list<RecipientResult>
    public function for(string|Address $address): ?RecipientResult;
}
final class SystemClock implements Clock {}           // DateTimeImmutable('now'); hrtime(true)/1e9
final class SystemRandom implements RandomSource {}   // random_bytes; \Exception ⇒ SmtpException(Local, Transient, Prepare, retrySafe)
```

### 2.5 Facade
```php
final class Mailer {
    public const VERSION = '1.0.0';                    // untyped class constant (8.1); tells which bundled copy is active
    public function __construct(
        string $host,                                  // name VERIFIED against the certificate; dialled unless $connectAddress
        ?int $port = null,                             // null → $tls->defaultPort()
        ?Tls $tls = null,                              // null → Implicit if port 465, else StartTls
        ?string $username = null,
        #[\SensitiveParameter] string|Secret|null $password = null,
        #[\SensitiveParameter] string|Secret|\Closure|null $oauthToken = null,  // Closure: fn(bool $forceRefresh): string
        ?AuthMethod $authMethod = null,                // null = automatic (§5.2)
        ?string $helo = null,                          // EHLO identity override
        Dkim|array $dkim = [],                         // one signer or list<Dkim>
        ?string $connectAddress = null,                // dial this IP or name, still verify $host (§4.3)
        ?string $bindTo = null,                        // local source "ip:0"
        ?string $caFile = null, ?string $caPath = null,// REPLACE the platform store (§4.3)
        array $pins = [],                              // 64-hex cert SHA-256 or "sha256/<b64 SPKI>" (§4.3)
        ?\Closure $verifyPeer = null,                  // fn(array $chainPem, string $host, array $tlsInfo): bool (§4.3)
        string $tlsMin = '1.2',                        // '1.2' | '1.3' | '1.1' | '1.0' (the last two: legacy opt-in)
        array $sslOptions = [],                        // ALLOWLIST (§4.3)
        bool $insecureSkipVerify = false,              // loud name on purpose
        bool $insecureAuthOverUnverifiedTls = false,   // separate second opt-in (research item 88)
        PlaintextAuth $plaintextAuth = PlaintextAuth::Never,
        bool $allowUnusualPort = false,                // override for the port/mode check (§4.2)
        Timeouts $timeouts = new Timeouts(), int $maxRecipients = 100, bool $pipelining = true, bool $allOrNothing = false,
        bool $strictDsn = false,                       // DSN asked for but not offered: false = drop + warning (§3.4)
        string $authInitialResponse = 'auto',          // 'auto' | 'always' | 'never' (§5.3)
        bool $utcDates = false,                        // Date in +0000 (hides the server time zone)
        ?string $idDomain = null,                      // Message-ID right-hand side (default: From domain)
        ?string $spoolDir = null, int $spoolMemory = 2097152,   // render spool (§6.8)
        ?\Closure $logger = null,                      // fn(string $line): void, already redacted and sanitised
        ?Clock $clock = null, ?RandomSource $random = null, ?Connector $connector = null,  // determinism and test seams
    );
    public function send(Message $message, string|Address|null $from = null, ?array $to = null,
                         array $notify = [], ?string $ret = null, ?string $envid = null): Result;
        // $from: reverse-path override ('<>' = null sender); $to: envelope override, each entry ONE mailbox;
        // $notify/$ret/$envid: DSN (RFC 3461), used only if the server offers DSN (§3.5)
    public function connect(): array;     // fail fast: greeting → EHLO → STARTTLS → EHLO → AUTH; returns info()
    public function ping(): bool;         // NOOP on a Ready session; false if the session was discarded
    public function close(): void;        // QUIT and 221 if Ready; idempotent; never throws
    public function info(): array;        // connected, host, port, mode, server (sanitised), capabilities,
                                          // tls[protocol,cipher,verified,peerSha256], authMechanism, localAddress
    public function __destruct();         // best-effort close() when the pid matches; catches \Throwable; no-op when inert
    public function __debugInfo(): array; // secrets masked
    public function __serialize(): array; // ['mailer' => '[redacted]'] (§8.4)
    public function __unserialize(array $data): void;  // INERT Mailer: every method throws UsageException
    public function __clone();            // throws UsageException (a clone would share the socket)
    // private: prepare(Message): Rendered; session(): Session; open(): Session; authenticate(Session);
    //          preflight(Rendered, envelope, Capabilities): array (mail params, warnings); deliver(...): Result
}
```
**Constructor contract (scrub, then validate; §8.4).** The first statements empty every parameter that must not reach a trace: `password`, and `oauthToken` when it is a string or `Secret`, go through `Secret::wrap`; a Closure `oauthToken` becomes the provider property; `logger`, `verifyPeer`, `clock`, `random` and `connector` move to properties; each of these parameters is then emptied with `\settype($param, 'null')` (a plain `$param = null` is a dead store that opcache's optimiser removes, V11). Nothing before that can throw. Only then does validation run, in private methods whose arguments are scalars or library objects, raising `ConfigException` for:
- host syntax (a name, or IPv4/IPv6 with or without brackets); port 1–65535; `connectAddress` and `bindTo` syntax; `idDomain` not a valid domain (converted to an A-label with `Idna::toAscii`, so it can never carry CR, LF, SP or `>` into Message-ID);
- credentials: both `password` and `oauthToken`; a credential without `username`; an `authMethod` that doesn't match the credential type; an empty credential, NUL or invalid UTF-8 (checked on the `Secret` in a private method whose only arguments are objects); `Opportunistic` with any credential; `None` with credentials under `PlaintextAuth::Never`; `authInitialResponse` outside `'auto'`/`'always'`/`'never'`;
- TLS: any TLS mode without ext-openssl; `tlsMin` outside the allowed set, or `'1.3'` with `OPENSSL_VERSION_NUMBER < 0x10101000`; badly formatted pins; `sslOptions` keys outside the allowlist; `insecureSkipVerify`, `caFile` or `pins` with `None` or `Opportunistic`; `verifyPeer` with `None`;
- the port/mode check (§4.2); `maxRecipients < 1`; `helo` syntax (never `localhost`); a `spoolDir` that is not a writable directory; a `dkim` element that is not a `Dkim`.

```php
final class Message {
    public function __construct(?RandomSource $random = null);
        // $random: CIDs (§6.2), default SystemRandom; clones share it
    public function from(string|Address $mailbox): static;                     // exactly one mailbox
    public function sender(string|Address|null $mailbox): static;              // omitted if equal to From
    public function to(string|Address ...$mailboxes): static;                  // REPLACES; each string = ONE mailbox
    public function addTo(string|Address ...$mailboxes): static;               // appends; same for cc/addCc and bcc/addBcc
    public function cc(string|Address ...$m): static;  public function addCc(string|Address ...$m): static;
    public function bcc(string|Address ...$m): static; public function addBcc(string|Address ...$m): static;
    public function replyTo(string|Address ...$m): static;
    public function subject(string $subject): static;                          // UTF-8; HTAB allowed; no CR/LF/NUL/C0/DEL
    public function text(string $utf8): static;  public function html(string $utf8): static;
    public function attach(string $path, ?string $name = null, ?string $type = null): static;  // a file path only (§6.2); $type: §6.6
    public function attachData(string $bytes, string $name, ?string $type = null): static;
    public function embed(string $path, ?string $name = null, ?string $type = null): string;   // a file path only; "cid:…"
    public function embedData(string $bytes, string $name, ?string $type = null): string;
    public function header(string $name, string $value): static;              // unstructured, 2047 applied (§6.2)
    public function rawHeader(string $name, string $foldedAscii): static;    // pre-folded; fold rule §6.2
    public function listUnsubscribe(array $uris, bool $oneClick = false): static;   // RFC 2369 / 8058 (§6.2)
    public function autoSubmitted(string $value = 'auto-generated'): static;  // RFC 3834
    public function date(\DateTimeInterface $d): static;
    public function messageId(string $id): static;                            // validated msg-id; brackets added
    public function inReplyTo(string ...$ids): static;  public function references(string ...$ids): static;
    public function recipients(): array;                                       // list<Address>: To+Cc+Bcc, de-duplicated
    public function toString(?Clock $clock = null, ?RandomSource $random = null): string;
        // .eml without DKIM; defaults: SystemClock and the Message's RandomSource; no From ⇒ MessageException('from')
    public function __clone();   // new Date, Message-ID and CIDs (from the shared RandomSource), HTML rewritten (§6.2)
    public function __serialize(): array; public function __unserialize(array $data): void;   // placeholder; INERT (§8.4)
    /** @internal */ public function snapshot(): array;
    /** @internal */ public function stamp(\DateTimeImmutable $date, string $messageId): void;
}

final class Dkim {
    public static function rsa(string $domain, string $selector,
        #[\SensitiveParameter] string|Secret|\OpenSSLAsymmetricKey $key,           // PEM, 'file://…', DER, or a key object
        #[\SensitiveParameter] string|Secret|null $passphrase = null,
        string $canonicalization = 'relaxed/relaxed', ?array $headers = null, ?array $oversign = null,
        ?int $expireAfter = null, bool $selfVerify = true): self;               // headers/oversign validated (§7.4)
    public static function ed25519(string $domain, string $selector,
        #[\SensitiveParameter] string|Secret $key,   // 32-byte seed, 64-byte secret key, base64 of either, PKCS#8 PEM, 'file://…'
        string $canonicalization = 'relaxed/relaxed', ?array $headers = null, ?array $oversign = null,
        ?int $expireAfter = null, bool $selfVerify = true): self;
    public readonly string $algorithm;  public readonly string $domain;  public readonly string $selector;
    public readonly array $warnings;    // e.g. "dkim-weak-key: RSA 1024 bits < 2048 recommended"
    public function dnsName(): string;  public function dnsValue(): string;  public function dnsRecord(): string;
    public function __debugInfo(): array;                        // masked
    public function __serialize(): array;                        // ['dkim' => 'd=…; s=…; [key redacted]']
    public function __unserialize(array $data): void;            // POISONED: signRendered() throws UsageException
    /** @internal */ public function signRendered(Rendered $r, int $time): string;   // returns the DKIM-Signature field
    /** @internal */ public function signTemplate(string $headerSection, string $unsignedField): string;
        // test seam: hashes a caller-given tag list byte for byte (RFC 8463 App. A uses i=, q=, "a : b" h= spacing)
}
```
The factories scrub `key` and `passphrase` before validating (§8.4), a key object included. There is no public signing of arbitrary bytes: a `Dkim` signs only messages the library rendered (S8).

### 2.6 Internals (compact)
Helpers whose behaviour lives in the sections named, by method:
- **`Text`** (bytes, ASCII and UTF-8; never mbstring or ctype): `crlf` (`/\r\n|\r|\n/` → CRLF), `isUtf8` (`preg_match('//u')`), `assertClean($s, $field, $allowTab)` (throws `MessageException(injection)`), `assertFieldName` (§6.2), `lower`/`upper` (`strtr`; 8.1 `strtolower` is locale-dependent), `sanitize($s, $max = 512)` (display only, §8.5), `isIpLiteral`, `isLoopbackIp` (127/8, ::1, ::ffff:127/104), `socketIp(?string): ?string` (§5.1).
- **`Encoder`**: `qp`, `base64` (in memory) and `base64Stream($in, $out): int` (§6.6; `$out` is a stream or an object with `write(string)`, the validator tee); `encodedWords($utf8, $firstLineUsed, $maxWord, $phrase)` (§6.3); `foldUnstructured`, `foldStructured($name, list<list<string>> $items, string $separator = ',')` (§6.3; `';'` for MIME parameters, `''` for msg-id lists); `param` (RFC 2231, §6.6); `quoteString`, `xtext`, `utf8AddrXtext` (§3.5); `date($d, bool $utc)`; helpers `filename` (the §6.6 file-name cleaning), `isToken` (RFC 2045 token) and `codePoints`.
- **`Idna`**: `toAscii(string $domain, ?string &$error = null, ?array &$warnings = null): ?string` (§6.4) returns the lower-case A-label domain, or null with `$error` set, so each caller raises `MessageException` or `ConfigException` itself; `idn-not-normalized` warnings are appended to `$warnings`. `punycode`. **`DkimCanon`**: static `header($field, $relaxed)`; streaming `push($chunk)`, `digest()` (§7). **`DotStuffer`**: `push($chunk): string`, `finish()` (§3.9).
- **`Capabilities`**: static `fromEhlo($rawTexts, $epoch, $tls)` and `none($epoch, $tls)`; `has`, `params`, `authMechanisms`, `sizeLimit` (null unknown, 0 unlimited), `rcptMax`, `mailMax`, `epoch`, `viaHelo`, `toArray` (§3.4).
- **`Renderer`**: `__construct(Clock, RandomSource, bool $utcDates, ?string $idDomain, ?string $spoolDir, int $spoolMemory)` (`$idDomain` already an A-label), `render(Message): Rendered` (§6); `write(string)` is the §6.1 validator tee that the encoders write the body through. **`Sasl`**: an instance, `(new Sasl(Wire $wire, float $timeout, bool $enhancedAdvertised))->run(AuthMethod, string $user, Secret, string $irMode): array`, so no static frame that can throw holds the Wire as an argument; static `plain()` and `xoauth2()` build the credential line as a `Secret` (§5.3), static `bearerToken(Secret): bool` checks a token's syntax.

The classes on the trust and I/O boundaries in full:
```php
final class Guard {  // scoped set_error_handler; collects, restores in finally; never calls the app handler
    static run(\Closure $fn, ?array &$warnings = null, ?array &$deprecations = null): mixed;
        // E_WARNING | E_NOTICE → $warnings; E_DEPRECATED | E_USER_DEPRECATED → $deprecations; call sites catch \Throwable
    /** @internal test hook */ public static ?\Closure $deprecationSink = null;   // the ONLY static property (§8.5)
    static opensslErrors(): array;  static clearOpenssl(): void;
}
final class Rendered {  // immutable; the ONLY input DATA accepts (the trust boundary)
    __construct(string $headers, Spool $spool, int $bodySize, bool $needsSmtpUtf8, string $messageId,
                array $warnings, array $bodyHashes = []);   // validates; a bad section is a \LogicException (bug)
    public readonly string $headers;       // fields, each ending CRLF; no blank line
    public readonly int $bodySize;
    public readonly bool $needsSmtpUtf8;   // a raw UTF-8 local part in a header (the S1 exception)
    public readonly string $messageId;  public readonly array $warnings;
    withPrepended(string ...$fields): self;    // new header bytes; the SAME Spool object (shared, refcounted)
    spool(): Spool;  size(): int;              // size = strlen(headers) + 2 + bodySize
    bodyHash(bool $relaxed): string;           // cached raw sha256 over the spool (cache carried by withPrepended)
    chunks(int $size = 65536): \Generator;     // headers, "\r\n", body chunks; NEVER yields '' (rewinds each time)
}
final class Spool {  // owns one stream; the ONLY code that fcloses or unlinks it
    static open(?string $dir, int $memory): self;  // php://temp/maxmemory:<n>, or tempnam($dir) + fopen('w+b')
    write(string $bytes): void;  rewind(): void;  read(int $max): string;  size(): int;
    close(): void;             // idempotent: fclose, then unlink when file-backed; later reads ⇒ \LogicException (bug)
    __destruct();              // close(): runs when the last holder releases this Spool
}
final class Wire {  // between Session and ByteStream: buffering, caps, deadlines, redaction, transcript ring
    const MAX_LINE = 16384, MAX_LINES = 256, MAX_REPLY = 65536, READ_CHUNK = 32768, WRITE_SLICE = 16384,
          GROUP_BYTES = 4000, RING = 50, PROBE = 0.2;
    __construct(ByteStream $io, Clock $clock, ?\Closure $logger);   // never throws
    readReply(Stage $stage, float $timeout, bool $enhancedAdvertised, array $allowed3xx = [],
              ?array &$rawTexts = null): Reply;   // $rawTexts: untruncated, unsanitised, ONLY for parsers
    writeLine(string $line, float $timeout, ?string $logAs = null): void;   // non-sensitive
    writeSecretLine(Secret $line, float $timeout, string $logAs): void;     // reveal() only inside the ByteStream call
    writeGroup(array $lines, float $timeout): void;   // ONE buffer to writeSome (looped on partial writes); lines logged singly
    writeBody(string $bytes, float $block, ?float $absDeadline): void;      // WRITE_SLICE slices
    assertQuiescent(): ?Reply;  assertNothingBeforeTls(): void;             // §3.6, §4.4
    takeWarnings(): array;      // bare-lf-from-server, enhanced-code-mismatch, enhanced-code-inconsistent, php-deprecation
    redacting(bool $on): void;  transcript(): array;  bufferedBytes(): int;
    note(string $text): void;   // an informational "*  …" line for the logger and the ring (§8.5)
    __debugInfo(): array;       // buffered, redacting, transcript only; never the ByteStream or the logger
}
final class Session {  // one TCP connection; created and discarded by Mailer
    __construct(Connector $c, Timeouts $t, Clock $clock, ?\Closure $log, ?\Closure $verifyPeer, array $pins);   // never throws
    open(string $host, string $dial, int $port, bool $implicit, array $ssl, int $crypto, ?string $bindTo,
         bool $requireTls = false, bool $requireAuth = false): Reply;   // the last two: tlsGate and authGate (§3.1)
    hello(string $name, bool $allowHelo): Capabilities;    // expects Greeted or NeedEhlo
    startTls(bool $opportunistic): bool;   // false = refused, plaintext continues (Opportunistic only); true ⇒ NeedEhlo
    auth(AuthMethod $m, string $user, Secret $secret, string $irMode): void;   // ONE attempt; the §5.2 loop is Mailer's
    transaction(Rendered $r, string $reversePath, array $mailParams, array $rcpts,
                bool $pipelining = true, bool $allOrNothing = false): array;   // §3.7; reports instead of throwing
    reset(): void;  noop(): bool;  probe(): bool;  quit(): void;  abort(): void;
    state(): State;  caps(): ?Capabilities;  tlsInfo(): ?array;  verified(): bool;  peerIsLoopback(): bool;
    epoch(): int;  pid(): int;  idleSeconds(): float;  transactions(): int;  localName(): ?string;
    tls(): bool;  authenticated(): bool;  takeWarnings(): array;  transcript(): array;  note(string $text): void;
    /** @internal test seam */ forgePid(int $pid): void;   // Misuse tests on Windows, which has no fork (§9.4)
}
final class StreamByteStream implements ByteStream {}
    // the ONLY code touching the socket. Each method is try { Guard::run(ONE internal call) } catch (\Throwable)
    // → IoEvent::Error or the method's sentinel; only the Throwable's class and message are kept (§8.4)
final class StreamConnector implements Connector {}    // tcp:// + STREAM_CLIENT_CONNECT; stream_set_read_buffer($s, 0)
```
`Session`, `Wire`, `Spool` and `StreamByteStream` serialise to a placeholder, like `Mailer` (§8.4).

---

## 3. Connection and protocol state machine

### 3.1 States, gates and legal commands
Session methods are synchronous. Between public calls the session is Disconnected, Greeted, Ready, NeedEhlo (after `startTls()` returned true), Closed or Broken; each method begins with `expect(State …)`. Flags are kept apart from the state: `tls`, `verified`, `authed`, `epoch`, `pid`, `lastActivity`, `txCount` (`transactions()`).

**Gates:** `tlsGate` = mode is None or Opportunistic, or TLS is active. `authGate` = no credentials configured, or `authed`. `mailGate` = Ready ∧ `tlsGate` ∧ `authGate` ∧ `caps.epoch === epoch`.

| State | Entered on | Legal outgoing |
|---|---|---|
| Disconnected | `new Session` | `open()` |
| Connecting | `open()` | — |
| TlsHandshake | Implicit: after TCP. STARTTLS: after 220 and the drain | handshake only |
| AwaitGreeting | TCP up (and TLS, pins and `verifyPeer`, if implicit) | **nothing**: writes are locked until the whole greeting is parsed |
| Greeted | 220 greeting | EHLO; HELO (§3.3); QUIT |
| Ready | 250 to EHLO or HELO | STARTTLS (advertised in this epoch, mode StartTls or Opportunistic, no TLS yet, not authed); AUTH (§5.1); MAIL (`mailGate`); RSET; NOOP; QUIT |
| StartTlsSent | `STARTTLS` written | read the reply only |
| NeedEhlo | handshake, pins and `verifyPeer` OK; `caps = null`, `epoch++` | EHLO, **immediately** (no 220 is ever awaited) |
| AuthInProgress | `AUTH` written | per 334: one base64 line, `*`, or an empty line (XOAUTH2 error step) |
| InTransaction | 250 to MAIL | RCPT; DATA (≥ 1 accepted and all RCPT replies read); RSET; QUIT |
| AwaitData | `DATA` written | read the 354 only |
| Streaming | 354 | body bytes, then `.\r\n` in its own write; on a local failure `abort()`, **never** `.` |
| AwaitFinal | `.\r\n` written | read the final reply |
| Quitting | `QUIT` written | read 221 (short timeout; errors ignored) |
| Closed | after QUIT or close | — |
| **Broken** | I/O error, timeout, protocol violation (including an unexpected 2yz), 421, TLS failure, injection, aborted body, non-250 to RSET | nothing: close the socket, no QUIT. **Terminal**: `Mailer` builds a new session (new capabilities, TLS and AUTH) |

**Transitions.** After a final reply of any code except 421 the transaction has ended and the state is Ready; no RSET is needed. A transaction that failed or was abandoned before `.` (MAIL rejected, no recipient accepted, DATA rejected, allOrNothing violation) is followed at once by `reset()`, which requires 250, else Broken. **Exception:** the per-connection limit (§3.8) sends no RSET.

### 3.2 Setup sequence (`Mailer::open`)
```
dial = connectAddress ?? host
s = new Session(connector ?? new StreamConnector, timeouts, clock, logger, verifyPeer, pins)
s.open(host, dial, port, implicit: tls===Implicit, ssl: context(§4.3), crypto, bindTo)
    connect tcp://dial:port within t.connect; then stream_set_read_buffer(s, 0)
    if implicit: TLS handshake BEFORE reading anything; pins; verifyPeer (§4.3); tls=true, verified=!insecure
        a pin or verifyPeer refusal here CLOSES without QUIT (writes are locked until the greeting) → TlsVerify, Permanent
    read the full greeting within t.greeting, writing nothing
    220 → Greeted | 421 → close, Transient | 554 or 521 → QUIT (short timeout), close, Permanent | other → Protocol
name = heloName(s)                                          // per CONNECTION (§3.3)
allowHelo = noCredentials && (tls !== StartTls || s.tls)
caps = s.hello(name, allowHelo)                             // reply rules: §3.3
if tls ∈ {StartTls, Opportunistic} and !s.tls:
    if caps.has(STARTTLS):
        if s.startTls(opportunistic: tls === Opportunistic): caps = s.hello(name, allowHelo)   // §4.4
        else: warning "plaintext-session: STARTTLS refused (<code>)"                    // Opportunistic only (§4.1)
    elif StartTls: s.quit(); throw SmtpException(Capability, Permanent, "STARTTLS not offered: possible stripping")
    else: warning "plaintext-session: STARTTLS not offered"                           // Opportunistic only
if credentials: authenticate(s)                                                       // §5
```

### 3.3 EHLO identity, HELO fallback, EHLO replies
**Identity**, computed **per connection** and used for every EHLO and HELO on it, before and after TLS: (1) `helo` if configured; (2) `gethostname()` if it contains a dot, has valid letters-digits-hyphens syntax and is not `localhost`/`localhost.localdomain`; (3) an address literal from the local IP (`Text::socketIp(s.localName())`, §5.1): `[192.0.2.1]`, `[IPv6:2001:db8::1]`, IPv4-mapped turned into IPv4. `$_SERVER` is never read. The name is ASCII and ≤ 255 octets.

**HELO fallback (D29).** The trigger is **EHLO 500 or 502 only, in every epoch**, and only when `allowHelo` (§3.2): never with credentials and never before TLS in StartTls mode, so a forged EHLO error cannot strip STARTTLS or AUTH. HELO (`Stage::Helo`) carries the same identity, even an address literal. After HELO the capabilities are `Capabilities::none()`, warning `helo-fallback`; the preflight (§3.5) then refuses anything that needs an extension. Pre-TLS capabilities are never reused.

| EHLO reply | Action |
|---|---|
| 250 | capabilities (§3.4) |
| any other 2yz (e.g. a second 220 after TLS) | Protocol, Broken |
| 500, 502 | HELO if `allowHelo`; else QUIT, Capability, Permanent ("HELO fallback is not allowed with credentials or before TLS") |
| 501 | QUIT, Rejected, Permanent; hint "EHLO identity rejected; set helo:" |
| any other 5yz (503, 504, 530, 550, 552, 554, …) | QUIT, Rejected, Permanent |
| 421 | Transient, Broken |
| any other 4yz | QUIT, close, Transient |

**HELO replies:** 250 → Ready with `Capabilities::none()`; anything else follows the EHLO table with no further fallback (500/502 → QUIT, Rejected, Permanent).

### 3.4 EHLO capability model (`Capabilities::fromEhlo`)
**Parsing.** The input is the **raw, untruncated reply texts** (`$rawTexts`, §3.6), never `Reply::$lines`. Line 1 (`Domain [SP greet]`) is kept only as sanitised text and never used as an identity. Every later line is `keyword *(SP param)`; a keyword failing `(ALPHA/DIGIT) *(ALPHA/DIGIT/"-")` is ignored, unknown keywords are kept and ignored, keywords are upper-cased with `Text::upper`. `AUTH …` lines, the legacy `AUTH=…` line and duplicates are merged and de-duplicated. More than 256 lines or 64 KiB is a Protocol error.

**Epochs.** The epoch is recorded when the capabilities are built; STARTTLS increments it and sets them to null; every use checks `caps.epoch === session.epoch` (I11).

| Keyword | Parsed as | Used when | Absent |
|---|---|---|---|
| STARTTLS | flag | pre-TLS only; ignored after TLS and under Implicit | follow the mode (§3.2) |
| AUTH | mechanism list | post-TLS list only | credentials configured → Capability, Permanent (P43) |
| PIPELINING | flag | `pipelining: true` → MAIL and RCPT groups | one command at a time |
| SIZE | `^\d{1,20}$`: 0 = unlimited; no value = unknown; non-numeric ignored; beyond `PHP_INT_MAX` (string compare) = unlimited | `SIZE=<size()>` whenever advertised; limit > 0 ∧ size > limit → TooLarge, Permanent (local 552 5.3.4) before MAIL | no parameter |
| 8BITMIME | flag | `BODY=8BITMIME` iff `rendered.needsSmtpUtf8` (§3.5) | pairing rule, §3.5; never sent unadvertised |
| SMTPUTF8 | flag | when the message or envelope needs it (§3.5) | Capability, Permanent ("5.6.7 SMTPUTF8 required"); never downgraded |
| DSN | flag | RET and ENVID on MAIL; NOTIFY and ORCPT on RCPT, only when asked | drop them, warning `dsn-dropped`; with `strictDsn` → Capability, Permanent |
| ENHANCEDSTATUSCODES | flag | informational | codes are still parsed when valid (marked unadvertised) |
| LIMITS (RFC 9422) | `RCPTMAX=n`, `MAILMAX=n`, clamped | chunk size = min(maxRecipients, RCPTMAX); reconnect after MAILMAX transactions (§3.8) | config values |
| CHUNKING, BINARYMIME, REQUIRETLS, DELIVERBY, MT-PRIORITY, FUTURERELEASE | recognised | never used | — |

### 3.5 Per-message preflight and ESMTP parameters (`Mailer::preflight`)
Runs after the session is Ready and **before MAIL**. On failure: `SmtpException(Capability|TooLarge, Permanent, scope Transaction, connectionUsable: true)`; nothing was sent, so the session stays Ready. The missing-From and empty-envelope checks run earlier, before any I/O (§3.8, §6.2).

- **SMTPUTF8 and 8BITMIME** (the home of this rule). `needsSmtpUtf8` = `rendered.needsSmtpUtf8` or any envelope address with `needsSmtpUtf8()`; it requires **both SMTPUTF8 and 8BITMIME** to be advertised (RFC 6531), else Capability, Permanent, even when SMTPUTF8 alone is offered. `BODY=8BITMIME` is sent only for `rendered.needsSmtpUtf8` (UTF-8 header octets, the only 8-bit data a built message carries); an envelope-only UTF-8 address sends `SMTPUTF8` but no `BODY`.
- **MAIL parameters**, in the order `SIZE`, `BODY`, `SMTPUTF8`, `RET`, `ENVID`: values checked against esmtp-value (`%d33-60 / %d62-126`); no keyword twice. The decoded `ENVID` must be printable US-ASCII (`%x20-7E`), since DSNs echo it; it is xtext-encoded and the **encoded, on-the-wire value** must be 1–100 characters (RFC 3461), else `MessageException(field: 'envid')`.
- **RCPT parameters.** `NOTIFY` is `NEVER` alone or a set of SUCCESS, FAILURE, DELAY. `ORCPT` is sent only with NOTIFY: `rfc822;xtext(addr)` for ASCII addresses, else `utf-8;` + the **RFC 6533 utf-8-addr-xtext** form (non-ASCII and `+`, `=`, `\` become `\x{HEX}`), valid with or without SMTPUTF8 and checked against the RFC 6533 ABNF; the whole parameter is ≤ 500 characters.
- **The MAIL `AUTH=` parameter is never sent.**
- **Line budgets, checked before writing.** MAIL: 512, +26 when SIZE is sent (RFC 1870), +16 for BODY (RFC 6152), +10 for SMTPUTF8 (RFC 6531), +100 when RET or ENVID is sent (RFC 3461); with the path capped at 256 octets and ENVID at 100 wire characters the longest MAIL line is 433 octets including CRLF, so this is a backstop. RCPT: 512, or up to 1036 when DSN is advertised. Path 256, local part 64, domain 255, label 63. Over budget → `MessageException`.
- **allOrNothing capacity.** `count(recipients) > maxRecipients` → `ConfigException` **before connecting**; `count(recipients) > RCPTMAX` (known only after EHLO) → Capability, Permanent here.

### 3.6 Reply parsing and quiescence (`Wire`)
```
readReply(stage, timeout, enhancedAdvertised, allowed3xx, &rawTexts):
  deadline = clock.monotonic() + timeout                   // ABSOLUTE; one per reply (I6)
  loop line = readLine(deadline):
      loop: if "\n" in buf → pop the line; strip ONE trailing "\r" (a bare LF from the server is tolerated,
                              warning bare-lf-from-server; a bare CR is never a line end)
            if strlen(buf) > MAX_LINE → Protocol "reply line too long"
            r = io.readSome(READ_CHUNK, deadline - now)    // 32 KiB ≥ one TLS record, so nothing is stranded in OpenSSL (Y11)
            Timeout → loop until the deadline, then Timeout | Eof → ConnectionLost | Error → ConnectionLost + warnings
      require /^([2-5][0-5][0-9])(?:([ -])(.*))?$/ else Protocol     // a bare "250" is valid
      require the same code as line 1 else Protocol (desync or injection) → Broken
      ≤ MAX_LINES lines, ≤ MAX_REPLY bytes, else Protocol; stop at a line not marked "-"
  3yz not in allowed3xx (354 after DATA, 334 in AUTH) → Protocol
  rawTexts = texts                                        // untruncated and unsanitised; for parsers only
  Reply::parse(code, texts,
               parseEnhanced: code[0] !== '3' && stage ∉ {Greeting, Ehlo, Helo},
               advertised: enhancedAdvertised, warnings)   // warnings go to takeWarnings()
```
- **Raw versus display text.** Parsers (`Capabilities::fromEhlo`, the SASL challenge decode, the XOAUTH2 JSON) get the raw texts; `Reply::$lines` holds only sanitised display text (§8.5) for logs, transcript, exceptions and `Result`. Parsed text is never truncated; its only bounds are the protocol caps (Protocol error). Raw texts are not stored after the call.
- **Enhanced codes:** `^([245])\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})(?=[ \t]|$)` on the raw text of each line; the reply's code comes from line 1. A class that differs from the basic code's first digit → ignored, warning `enhanced-code-mismatch`. A later line with a valid code different from line 1's, or line 1 without one and a later line with one → warning `enhanced-code-inconsistent` (research item 58); line 1's code is still used, and a later line without a code is not flagged. `text()` strips the code from every line that has one. Enhanced codes refine a classification and never override the basic code.
- **Why not `fgets`:** it re-arms its timeout on every receive, so a trickling server defeats any deadline (shown on 8.3).
- **`assertQuiescent()`** runs before every command or group except the first EHLO and the first EHLO after TLS: (1) the own buffer must be empty, else Protocol (desync); (2) if `pollReadable()`, `readSome(READ_CHUNK, PROBE)` (never a short read: V8): Timeout is benign (typically a TLS 1.3 NewSessionTicket that OpenSSL absorbed); Eof → ConnectionLost (closed while idle); bytes are parsed as a reply, a 421 handled as a 421 (Broken, Transient), anything else Protocol, Broken.

### 3.7 PIPELINING and the transaction (`Session::transaction`)
```
expect(Ready ∧ mailGate); wire.assertQuiescent()
cmds   = [MAIL FROM:<rp> params] + [RCPT TO:<r> params …]
groups = pipelining && caps.has(PIPELINING) ? pack(cmds, ≤ GROUP_BYTES=4000 octets)   // fits any TCP window (P14)
                                            : one command per group
adv = caps.has(ENHANCEDSTATUSCODES)
for g in groups:
    if mailFailed || limitHit: break                   // no RCPT after a failed MAIL; no new group after a limit reply
    wire.writeGroup(g, t.command)                      // ONE write per group; each line logged on its own
    for c in g: rep[c] = wire.readReply(c.stage /* Mail | Rcpt */, t.command, adv)
        // every reply has its OWN deadline; replies matched by order and count
        421 / EOF / timeout → c and every later command get a local Reply(421 | 451 4.4.2, local) → abort() → Broken
    MAIL negative → mailFailed (the rest of the group is still read: the 503s are recorded as cascades)
    if !mailFailed: for each RCPT r of g, in order:
        if limitHit:                                   // an EARLIER RCPT reply in this group was a limit reply
            rep[r] is 250 or 251 → accepted
            anything else        → limit-deferred, WHATEVER its code (research 165: deferred, never rejected)
        elif isLimit(rep[r])     → limitHit; r is limit-deferred
isLimit(rep) = rep.code === 452 || (rep.code === 552 && rep.enhanced ∈ {null, "X.5.3"})
    // 552 with X.3.4, X.2.x, X.1.x, X.7.x or any other detail → Permanent for THAT recipient; the RCPT phase continues
accepted = rcpts whose reply is 250 or 251                // 251 is accepted; the forward path is never followed
if mailFailed && rep[MAIL] is 4yz (not 421) && transactions() ≥ 1
                                          → return tx(perConnectionLimit)   // no RSET; §3.8
if mailFailed || accepted == []           → reset(); return tx(notDelivered)
if allOrNothing && |accepted| < |rcpts|   → reset(); return tx(allOrNothingViolated)
d = command("DATA", Stage::Data, t.data)   // NEVER pipelined (D6)
d ≠ 354 → (421 ? abort() : reset()); return tx(by d)
streamBody(r)                               // §3.9
wire.writeLine(".", t.block)                // ".\r\n" in ITS OWN write; a failure here ⇒ Unknown (X6)
final = wire.readReply(Stage::Final, t.final, adv)   // Timeout, EOF or Protocol here ⇒ Unknown for every accepted recipient
2yz → Success(accepted) | 421 → abort(), Transient | other 4yz/5yz → Ready, by code
```
- **Equivalence.** Pipelining never changes the outcome: every scripted scenario runs pipelined and serial, and each recipient's `outcome` and `Reason` must match (research item 140). The `transaction` index and deciding reply may differ when a limit reply lands inside a group: serial mode never sends the later RCPTs in that transaction and carries them over; pipelined mode keeps the later 250s and carries the rest.
- **Wrong reply count.** Extra bytes stay in the buffer and `assertQuiescent()` reports them as Protocol. `pipelining: false` exists for servers that pipeline badly.

### 3.8 Chunking, 452 carry-over, reuse and reconnect (`Mailer::deliver`)
```
// BEFORE rendering and before any I/O, in send():
//   envelope validated (§6.4); pending = dedupe(envelope)   (exact local part, lower-cased domain)
//   pending === [] → MessageException(field: 'envelope.to')
cap = min(maxRecipients, caps.rcptMax() ?? ∞)
reconnected = false
while pending:
    chunk = take(pending, cap); tx = session.transaction(rendered, rp, params, chunk)   // same bytes ⇒ one DKIM signature
    if tx failed with EOF/421 BEFORE its MAIL got 250, or tx is perConnectionLimit:  // nothing was committed (D20)
        if tx is perConnectionLimit: session.quit()                                   // discard; never reused
        if !reconnected: reconnected = true; session = open(); retry the same chunk; continue
        else: chunk → Transient by the MAIL reply, warning "per-connection-limit" (if that was the cause);
              remaining pending → Transient, not attempted; stop
    record the deciding replies (§8.2)
    if tx Unknown or session Broken → remaining pending: Transient, not attempted; stop
    if limitHit:
         allOrNothing ? (whole send fails: Recipients, Transient) : carry = limit-deferred + unsent → front of pending
    if this tx accepted none && carry ≠ [] → carry becomes Transient; stop            // progress guard (X10)
```
**Per-connection limit** (research item 204; the home of this rule): a MAIL reply of **any 4yz except 421** on a session with `transactions() ≥ 1`. No RSET; the session is QUIT and discarded, and the reconnect above applies; a 4yz again on the fresh session is an ordinary Transient failure with warning `per-connection-limit`.

**Reuse check** at the start of every `send()` on an existing session: (1) `pid === getmypid()`, else `UsageException` (the socket is not touched in a forked child); (2) not re-entrant, else `UsageException` (e.g. `send()` from the logger); (3) state Ready; (4) `idle > maxIdle` or MAILMAX reached → QUIT and reconnect; (5) `assertQuiescent()`; (6) `idle > idleProbe` → RSET must return 250. An EOF or 421 during (5) or (6) uses the single reconnect.

**Automatic behaviour, in full:** the one reconnect per `send()` (EOF or 421 before MAIL 250, or the per-connection limit); 452 carry-over on the same session; one XOAUTH2 refresh after a 401 (§5.2); the HELO fallback (§3.3). **Nothing else is retried**: a message that got a negative reply is never re-sent, and there is no second server (D19).

### 3.9 DATA and dot-stuffing (`Session::streamBody`, `DotStuffer`)
```
DotStuffer state: atLineStart = true; carry = ''
push(c):
    if c === '': return ''                           // an empty chunk NEVER changes state
    c = carry . c; carry = ''
    if c ends with "\r": carry = "\r"; c = substr(c, 0, -1)    // a CRLF split across chunks
    if c === '': return ''                           // the chunk was a lone "\r": held back, state unchanged
    if atLineStart && c starts with '.': c = '.' . c           // the first line is included
    c = str_replace("\r\n.", "\r\n..", c)
    atLineStart = (c ends with "\n")                 // updated ONLY from non-empty output
    return c
streamBody(r):
    foreach r.chunks(65536) as c:                    // headers, "\r\n", body; chunks() never yields ''
        out = stuffer.push(c); if out !== '': wire.writeBody(out, t.block, bodyDeadline)   // 16 KiB slices
    stuffer.finish()                                 // carry === '' && atLineStart, else \LogicException (bug) → abort()
                                                     // the Renderer guarantees the final CRLF (§6.1); none is added here
```
- **Both layers defend against empty chunks.** `Rendered::chunks()` skips the `''` that `fread` returns before `feof` is set on php://temp and file spools (an empty body, or one whose length is a multiple of 65536), and `DotStuffer::push('')` is a no-op anyway, so a `''` or a held-back `\r` can never hide a line-initial `.`.
- **Empty body.** The empty text/plain of §6.5 ends the data with the header/body separator CRLF, so `finish()` holds and the terminator makes a correct `CRLF.CRLF`.
- **Local failure during the body** (e.g. an unreadable spool): `abort()`, no ".", Broken, Transient (nothing delivered).
- **Write failure during the body:** `readReply` briefly within `t.quit` in case the server already explained (552, 554); Broken; Permanent if that reply was 5yz, else Transient.

### 3.10 Timeouts
| Stage | `new Timeouts()` | `interactive()` | Notes |
|---|---|---|---|
| connect (TCP **and** every TLS handshake) | 30 | 10 | PHP applies the `stream_socket_client` timeout to the handshake (G2; D22), implicit and STARTTLS alike (verified by K3, V10), afresh for **each** handshake, so connect plus handshake can take up to twice the value. DNS is **not** bounded (P44): see `connectAddress` |
| greeting | 300 | 30 | |
| command (EHLO/HELO/STARTTLS/AUTH step/RSET/NOOP; each MAIL or RCPT reply) | 300 | 30 | absolute per reply |
| DATA → 354 | 120 | 30 | |
| body slice | 180 | 60 | per 16 KiB slice, progress-based: PHP re-arms its wait on each partial send, as RFC 5321 §4.5.3.2.5 ("each TCP SEND"); `bodyTotal` is checked between slices (overrun ≤ one slice) |
| final reply | 600 | 120 | shorter means more duplicate deliveries (P13) |
| QUIT | 10 | 5 | |

Any timeout makes the session Broken: Transient before ".", Unknown after. The library never calls `set_time_limit` or `ignore_user_abort`; the README covers Windows `max_execution_time` (wall-clock) and web requests aborted between "." and the final reply.

### 3.11 QUIT, destructor and fork
- **QUIT** only from Ready, with `t.quit`, then 221 is read; errors are ignored and the socket closed. **Broken** sessions are simply closed.
- **`__destruct`** runs `if (pid matches && !busy && !inert) close()` inside `try/catch (\Throwable)` and never throws.
- **Forks.** The README says: call `$mailer->close()` before `pcntl_fork()`, or create Mailers after forking. A child that frees an inherited TLS resource probably sends `close_notify` on the shared socket; the pid guard cannot prevent that.
- **No persistent sockets**, ever (§2.1).

---

## 4. TLS policy and configuration

### 4.1 Modes
| Mode | Behaviour |
|---|---|
| `StartTls` (default unless port 465) | STARTTLS required and verified; fails closed (P1). Not advertised → QUIT, Capability, Permanent ("possible stripping"). Reply to STARTTLS: 220 → handshake; 454 or other 4yz/5yz → QUIT, Tls, Transient; 501 → Protocol (client bug); 421 → close, Transient; any other 2yz → Protocol, Broken |
| `Implicit` | TCP → handshake → pins → `verifyPeer` → greeting. A pin or `verifyPeer` refusal closes without QUIT (writes are locked until the greeting). STARTTLS advertised afterwards is ignored |
| `Opportunistic` | Port-25 relaying only. STARTTLS if advertised, PKIX verification **off** (RFC 7435 unauthenticated encryption; no protection against an attacker in the middle, P38). Not advertised → plaintext, warning `plaintext-session`. Reply to STARTTLS: 220 → handshake; **421 → Broken, Transient; 501 → Protocol; any other 4yz or 5yz → plaintext in the same epoch, warning `plaintext-session`**; any other 2yz → Protocol, Broken. TLS up → warning `tls-unauthenticated`. A handshake failure or `verifyPeer` refusal → Broken, Tls/TlsVerify, no plaintext retry. **Credentials are rejected at construction** (D12) |
| `None` | plaintext; AUTH only through `PlaintextAuth` (§5.1) |

The mode is **never** inferred from how the server behaves.

### 4.2 Port/mode check (construction time)
Rejected unless `allowUnusualPort: true`: `StartTls`, `None` or `Opportunistic` on 465; `Implicit` on 25 or 587. Runtime hints: a handshake warning "wrong version number" → "server answered in plaintext; did you mean Tls::StartTls?"; a greeting timeout under StartTls on a port other than 25 or 587 → "…or does this port expect Tls::Implicit?".

### 4.3 Context, pins and `verifyPeer` (`Mailer::sslContext`)
- **Dial address** `connectAddress ?? host`. **`peer_name`** is always `host`, brackets removed, with no override: to verify a name other than the one you dial, set `host` to that name and `connectAddress` to the IP. The verified identity always comes from the caller (RFC 7817) and never needs an "insecure" exception (research item 88; Y8; D11).
- **`verify_peer`, `verify_peer_name`** `true` and **`allow_self_signed`** `false`, except with `insecureSkipVerify` (and verification is off in Opportunistic).
- **`SNI_enabled`** = `!isIpLiteral(host)`; PHP would otherwise send SNI for IP addresses, which RFC 6066 forbids.
- **`crypto_method`**: `'1.2'` → `TLSv1_2_CLIENT | TLSv1_3_CLIENT` (97) when `OPENSSL_VERSION_NUMBER >= 0x10101000`, otherwise `TLSv1_2_CLIENT` (33) alone, so the mask never names a protocol the linked OpenSSL lacks; `'1.3'` → `TLSv1_3_CLIENT` (refused at construction below 1.1.1); `'1.1'` and `'1.0'` add the legacy bits by the same rule (warning `legacy-tls`). `TLS_CLIENT`, `SSLv23_CLIENT` and `ANY_CLIENT` are never used (§2.1).
- **`disable_compression`** `true`; **`capture_peer_cert`** `true` (pins, `info()`); **`capture_peer_cert_chain`** when `verifyPeer` is set, else only through `sslOptions`.
- **`cafile`, `capath`** only if configured; they **replace** the platform store.
- **`sslOptions`**: **allowlist only**: `security_level`, `verify_depth`, `ciphers` (TLS ≤ 1.2), `capture_peer_cert_chain`, `local_cert`, `local_pk`; anything else → `ConfigException`.

**Pins** are checked **by the library** after the handshake, from the captured certificate: certificate SHA-256 (`openssl_x509_fingerprint`) or SPKI SHA-256; several are allowed for rotation, which `peer_fingerprint` cannot express (Y9, D23).

**`verifyPeer`** (the home of this rule; D30): `fn(array $chainPem, string $host, array $tlsInfo): bool`. `$chainPem` is `list<string>`, the PEM certificates leaf first (strings, so a hook's exception stays serialisable, §8.4; `openssl_x509_read()` gives an object); `$tlsInfo` has the `Result->tls` shape. It is called **after the handshake and pins, before EHLO** (under Implicit, before the greeting is read). Only `=== true` continues; `false`, any other value or a throw is a refusal. **It can only refuse**: it never makes a session `verified` and never opens the AUTH gate. Allowed in StartTls, Implicit and Opportunistic (the place for a DANE or MTA-STS check, research item 222), rejected with `None`.

**A pin mismatch or `verifyPeer` refusal:** under STARTTLS QUIT over TLS; under Implicit close (no greeting yet); then `SmtpException(TlsVerify, Permanent, previous: the hook's throwable, if any)`. One exception: a `UsageException` thrown by or through `verifyPeer` (re-entrancy: the hook called `send()`, `connect()` or `ping()` on the same `Mailer`, X15) propagates **as the `UsageException`**, not as `TlsVerify`: it is misuse, not a verdict on the certificate. The connection is still closed first (QUIT over TLS under StartTls, a plain close under Implicit) and is never marked verified.

**Verification and the AUTH gate.** `verified` is true only after a successful handshake with both verify options on and the pins passing. `insecureSkipVerify` logs `* TLS NOT VERIFIED`, adds `tls-unauthenticated` to every Result, and keeps AUTH blocked unless `insecureAuthOverUnverifiedTls: true` is also set.

**Handshake failure:** the socket is closed at once (no plaintext QUIT), the session goes to Broken, every captured warning goes into `details['phpWarnings']`. Best-effort classification by warning substring: "certificate verify failed", "did not match expected CN" or "peer_fingerprint" → **TlsVerify, Permanent** (never retried or weakened); "Handshake timed out" → Timeout, Transient; anything else → Tls, Transient.

**CA handling.** The default is the platform trust: on Windows PHP uses the system store when no cafile/capath is set; elsewhere OpenSSL's compiled-in paths. On TlsVerify, `details['tlsDiagnostics']` holds the configured `caFile`/`caPath`, the `openssl.cafile`/`openssl.capath` ini values, `openssl_get_cert_locations()['default_cert_file']` and whether it exists, plus hints (stale ini values, containers without ca-certificates, intercepting proxies). The library never falls back to `verify_peer=false` by itself.

**Relaxing for development**, in order of preference: (1) `caFile: 'dev-ca.pem'` (still verified, AUTH allowed); (2) `connectAddress: '10.0.0.5'` with `host: 'mail.internal'` for tunnels and IPs; (3) `pins` on top; (4) `insecureSkipVerify` (+ `insecureAuthOverUnverifiedTls` if AUTH is needed), both loud; (5) `Tls::None` with `plaintextAuth: LoopbackOnly` for a local relay.

### 4.4 STARTTLS sequence (injection defence)
```
wire.writeLine("STARTTLS")                        // alone; never pipelined
r = readReply(Stage::StartTls, t.command, adv); r ≠ 220 → mode rules (§4.1)   // Opportunistic may return false here
wire.assertNothingBeforeTls():
    own buffer === ''  AND  io.unreadBytes() === 0                // read buffer is 0; unreadBytes is a second check
    AND (!io.pollReadable() OR io.readSome(READ_CHUNK, PROBE) === Timeout)   // never a short read (V8)
        bytes → SmtpException(Injection, Permanent) → Broken, NO handshake     (CVE-2011-0411 class; P2)
        Eof   → SmtpException(ConnectionLost, Transient)                       ('' is never treated as benign)
io.enableTls(context, crypto) → failure: close at once (no plaintext QUIT); classify (§4.3)
pins; verifyPeer (refusal: QUIT over TLS, TlsVerify); epoch++; caps = null; state NeedEhlo; return true
own buffer === '' AND unreadBytes === 0            // NO select here: TLS 1.3 tickets make the socket readable (X1)
EHLO immediately (never wait for a 220)            // bytes that arrive before it are caught by the next quiescence check
```

---

## 5. AUTH mechanism selection

### 5.1 Security gate (checked before any credential byte is encoded)
| Transport at AUTH time | Allowed? |
|---|---|
| TLS active and verified | yes |
| TLS active, unverified (`insecureSkipVerify`) | only with `insecureAuthOverUnverifiedTls` |
| Opportunistic | never (credentials rejected at construction) |
| Plaintext, `PlaintextAuth::LoopbackOnly` | only if the connected peer IP is loopback: 127.0.0.0/8, ::1 or ::ffff:127.0.0.0/104. Never decided from a name: `localhost` may resolve anywhere |
| Plaintext, `DangerouslyAllowAny` | yes (logged; warning on every Result) |
| Plaintext, `Never` | refused at construction |

A refusal is `SmtpException(Capability, Permanent, stage Auth, scope Session)` and nothing is sent. A passing `verifyPeer` hook never changes this table.

**Peer and local addresses** (`Text::socketIp`). `peerName()` and `localName()` return the raw `stream_socket_get_name()` string, whose IPv6 form may be `[::1]:25` or `::1:25`. The IP is the text before the **last** `:`, with one pair of brackets stripped, and `inet_pton()` must accept it. A null or unparsable peer name is never loopback, so AUTH is refused (fail closed); an unparsable local name, when the EHLO identity needs it (§3.3), is a library bug (`\LogicException`). Unit vectors cover `127.0.0.1:25`, `[::1]:25`, `::1:25`, `::ffff:127.0.0.1:25` and garbage; ServerProcess tests (integration/Ipv6) cover real IPv4 and IPv6 peers.

### 5.2 Selection
```
offered = caps.authMechanisms()                    // post-TLS epoch only
offered === [] → Capability, Permanent "credentials configured but no AUTH advertised; refusing to send unauthenticated" (P43)
candidates = (token ? [XOAUTH2] : [PLAIN, LOGIN]) ∩ (authMethod ? [authMethod] : all) ∩ offered   // order XOAUTH2 > PLAIN > LOGIN
candidates === [] → Capability, Permanent (offered list sanitised in the message)
token = provider(false) — BEFORE "AUTH" is written (provider rules below)
attempts ≤ 2, rules evaluated IN THIS ORDER:
    235 → authed
    any other 2yz (e.g. 250) → Protocol, Broken                                     (never treated as success)
    XOAUTH2 JSON status "401", provider is a Closure, not yet refreshed → token = provider(true); same mechanism, once
        (checked BEFORE the 535 rule: the JSON error step is always followed by a 535)
    504 (not supported despite being advertised) or 534 (too weak) → next candidate, if any       (research item 103 MAY);
        none left → Capability (504) or Auth (534), Permanent
    535, 530, 538 (any enhanced code, e.g. 5.7.139) → Auth, Permanent — NO fallback with the same credentials (lockout risk)
    432 / 454 / other 4yz → Auth, Transient (432: hint "password change required")
    421 → Broken, Transient
```
**Token provider failures** (research item 126). The provider is always called while the session is Ready and before any AUTH byte of that attempt is written, so nothing credential-related is in flight. It throws an `\Exception` (e.g. the token endpoint is down) → QUIT and discard the session, then `SmtpException(Auth, Transient, scope Session, command null, retrySafe: true, previous: $e)`. The one `\Exception` this rule excludes is `UsageException`: a provider that calls back into the same `Mailer` (re-entrancy, X15) gets the `UsageException` propagated to the caller as such, per §8.1, after the QUIT (no AUTH byte is sent). It throws an `\Error` (e.g. a `TypeError` from a buggy provider), or returns a non-string or a token failing the syntax check (§5.3) → QUIT, then `SmtpException(Auth, Permanent, previous: $e when thrown)`; retrying a broken provider cannot help. The same rules apply to `provider(true)`.

**Other rules.** No SASLprep and no NFC: credentials are sent as the caller's UTF-8 bytes, identically on every host (D15). authzid is always empty. No re-EHLO after AUTH (PLAIN, LOGIN and XOAUTH2 negotiate no security layer).

### 5.3 The exchange (`Sasl::run`)
- **Redaction window.** `wire.redacting(true)` starts before `AUTH <mech>` is written and stops at the first reply that isn't 334. Client lines are logged as `AUTH PLAIN [redacted]` or `[redacted N octets]`, 334 lines as `334 [challenge N bytes]`. Credential lines go out only through `writeSecretLine(Secret)` (I13).
- **Initial response (`authInitialResponse`, research item 122).** `'auto'`: initial response if `strlen("AUTH MECH " . b64 . "\r\n") ≤ 512`. `'never'`: always two steps. `'always'`: always one step, for servers that require it; over 512 octets this leaves RFC 4954 §4, warning `auth-long-initial-response`. A zero-length response is sent as `=`. Two steps: send `AUTH MECH`, require an empty `334` or `334 `, then send the base64 line (response lines are not bound by 512). LOGIN never uses an initial response.
- **Challenges** are decoded from the **raw** reply text, never `Reply::$lines`, with `base64_decode($t, true)`. On a decode failure: cancel with `*`, read the reply (usually 501), then Protocol. At most 8 steps.
- **PLAIN:** `"\0" user "\0" pass`. NUL, empty or invalid UTF-8 values are rejected at construction; warning `long-plain-credential` above 255 octets. A non-empty 334 → `*`, then Protocol.
- **LOGIN:** answers by **step number** (334 → base64(user), 334 → base64(pass)); the prompt text is decoded for debugging only. A third 334 → `*`, then Auth, Permanent.
- **XOAUTH2:** `user=U\x01auth=Bearer T\x01\x01` as one base64 line. U is non-empty and free of `\x01`, CR, LF, NUL. T is checked **when fetched** against `^[A-Za-z0-9\-._~+/]+=*$`; a bad provider result is Auth, Permanent with nothing sent. If the reply to the credentials is `334 <b64 JSON>`, send an **empty line (never `*`)**, read the final reply, and decode the JSON from the raw text into `details['oauthError']` (`status`, `schemes`, `scope`); unparseable JSON is not fatal. The token is held only in a `Secret` and wiped after use.

---

## 6. Message model and serialisation pipeline

### 6.1 Pipeline and trust boundary
```
Message ─Renderer::render()─▶ Rendered{headers, Spool, bodySize, needsSmtpUtf8, messageId, warnings}
                                   │   (the body is written into the Spool through the validator tee)
            Dkim::signRendered() × n  →  withPrepended(fields) (same Spool)  →  self-verify (§7)
                                   │
       size() → SIZE= │ needsSmtpUtf8 → BODY=8BITMIME + SMTPUTF8, or Capability before MAIL (§3.5)
                                   │
       DATA → 354 → chunks → DotStuffer → Wire (16 KiB slices) → ".\r\n" in its own write
                                   │
       finally: rendered.spool().close()  (fclose + unlink; Spool::__destruct is the backstop)
```
- **Fixed order:** normalise → encode → sign → count → dot-stuff (P21). **Nothing changes the bytes after signing.**
- **`Rendered` is the trust boundary.** The Renderer writes the body through a validator tee that checks: no bare CR or LF; no NUL; no octet > 0x7F in the body (S1); no line over 998 octets (excluding CRLF); a non-empty body ends in CRLF (the encoders add none, so the Renderer appends one when a single leaf's encoded content does not already end in CRLF, and always after the close-delimiter `--b--`). Every input was validated or encoded before, so a violation is a library bug (`\LogicException`).

### 6.2 Message model
- **Addresses.** Setters take `string|Address ...`, and **each string is exactly one mailbox**, parsed by `Address::parse`; a web-form value such as `"victim@x, attacker@y"` is a `MessageException`, never two recipients (T3, X4). Lists come in only through `...Address::parseList($s)`. Validation happens in each setter, so errors surface at the line that caused them. **From is mandatory:** `Renderer::render()` and `Message::toString()` throw `MessageException(field: 'from')` when `from()` was never called (message item 2.1), before any I/O.
- **Header inputs.** CR, LF, NUL, other C0 characters and DEL are rejected in every header input except the folds of `rawHeader()` (below); HTAB is allowed in unstructured values.
  - **Names** in `header()` and `rawHeader()` must match `^[\x21-\x39\x3B-\x7E]{1,76}$` (RFC 5322 ftext: no SP, no `:`; capped so `Name: ` always leaves room to fold), else `MessageException(field: 'header.name', injection: true)`. So `header('To: evil@x.example, X-A', 'v')` cannot create a second visible To field.
  - **Owned names**, compared after `Text::lower` (so `bcc`, `BCC`, `content-TYPE` all match), are refused by `header()` and `rawHeader()`: return-path, received, bcc, dkim-signature, mime-version, **any name starting with `content-`**, date, from, sender, to, cc, reply-to, message-id, in-reply-to, references, subject, list-unsubscribe, list-unsubscribe-post, auto-submitted (the last three have typed setters).
  - **`rawHeader()` values** are pre-folded ASCII: `%x20-7E` and HTAB, plus CRLF **only** when immediately followed by SP or HTAB; no leading or trailing CRLF; no whitespace-only line; every physical line ≤ 998 octets, the first counting `Name: `. Anything else → `MessageException(field: 'header.value', injection: true)`. This is the only public input where CRLF may enter header bytes.
- **`listUnsubscribe(array $uris, bool $oneClick)`.** Every URI is an absolute ASCII URI with scheme `https`, `http` or `mailto`, made of `%x21-7E` and free of `<`, `>`, `"` and `,` (safe inside `<…>`), else `MessageException(field: 'listUnsubscribe[i]')`. `oneClick: true` requires at least one `https:` URI (RFC 8058 §3.1) and emits `List-Unsubscribe-Post: List-Unsubscribe=One-Click`.
- **Bodies.** `text()` and `html()` require valid UTF-8 and no NUL. The API is UTF-8 only (D27).
- **Attachment sources.** `attach()` and `embed()` take only a file path, never a stream or resource; bytes already in memory go through `attachData()`/`embedData()`. The path is checked for `is_file` and `is_readable` at the call (`MessageException(field: 'attachment[i]')`) and opened `'rb'` when rendering, then streamed, never read whole. Every render (`send()`, `toString()`, or a clone's) re-opens the path and streams the file as it is then, so a clone's attachments share only the path string; a file changed since `attach()` is sent as it is at that render, and the render spool is the one snapshot that DKIM, SIZE and DATA all read (S5). A file that can no longer be opened or read at render time falls under the §6.8 rule: `SmtpException(Local, Transient, stage Prepare)` before any transaction exists. The type rules are in §6.6.
- **Date and Message-ID** are stamped on the first render and then fixed, from the **Renderer's** Clock and RandomSource (the Mailer's). Date: `D, d M Y H:i:s O` in English, or `+0000` with `utcDates`. Message-ID: `<{hex(time)}.{hex(random 16)}@{idDomain ?? From-domain A-label}>`, never `uniqid()` or `gethostname()`.
- **Content-IDs** are assigned at `embed()`/`embedData()`: `<{hex(random 16)}@cid.invalid>`, from the **Message's own RandomSource** (default `SystemRandom`), because a CID exists before any Renderer does and is written into the caller's HTML. The right-hand side is fixed, so there is no ordering dependency on `from()`; `embed()` returns the exact `cid:` URL. An RNG failure in `embed()`, `embedData()` or `__clone()` becomes `SmtpException(Local, Transient, Stage::Prepare, Scope::Transaction, retrySafe: true, previous: the \Exception)` (§8.3). Tests build Messages with `SeededRandom`, so golden `.eml` files with inline images are byte-stable (I10).
- **`__clone()`** makes a new message: Date and Message-ID are cleared; the clone **shares the RandomSource instance** (a seeded sequence continues reproducibly); every CID is regenerated from it, and each `cid:<old>` token in the clone's HTML is rewritten by exact-token replacement (128-bit random tokens make it unambiguous).

### 6.3 Headers
**Fixed order**, never changed after signing: Date, From, Sender, Reply-To, To, Cc, Subject, Message-ID, In-Reply-To, References, List-* / Auto-Submitted, custom headers (insertion order), MIME-Version, Content-Type, Content-Transfer-Encoding. **Never emitted:** Bcc, Return-Path, Received, X-Mailer or priority headers. Only Bcc recipients → `To: undisclosed-recipients:;`.

**Line lengths and folding**
- `Name: value`; folding aims for 78 characters, hard limit 998. **Any line containing an encoded-word is ≤ 76 characters**, the `Name: ` prefix counting on the first line. A fold only inserts CRLF before existing whitespace and never produces a whitespace-only line.
- **Unstructured fields** (Subject, custom headers) are RFC 2047-encoded only when needed: non-ASCII, a word too long to fold, or a word that looks like `=?…?=`. `encodedWords(…, firstLineUsed: strlen("Name: "), maxWord: 75, …)` sizes the first word.
- **Address fields** (From, Sender, Reply-To, To, Cc) are folded from tokens, not strings (message items 1.7, 1.8, 3.15, 5.3). Each mailbox supplies `Address::headerTokens()`: the words of an unquoted phrase as separate tokens; a quoted-string phrase as **one** token; an encoded phrase as its encoded-words, each **≤ 64 characters**; then `<addr-spec>` (or the bare addr-spec when there is no name). `Encoder::foldStructured(name, items, ',')` joins a mailbox's tokens with SP and items with `, `, filling lines greedily. **Fold points:** after an item's `,`, and **inside a mailbox only between the encoded-words of the phrase or between the phrase and `<addr-spec>`**; never inside a token (addr-spec, encoded-word, quoted string, msg-id). The folder breaks before any token that would push a line containing an encoded-word over 76, including an `<addr-spec>` after an encoded-word; other lines aim for 78. **Why 64:** `Reply-To: ` (10, the longest prefix) + 64 = 74 ≤ 76, so the first encoded-word always fits on the first line and `SP` + 64 on every continuation; a 64-character B word carries 39 octets.
- **msg-id fields** (Message-ID, In-Reply-To, References) fold only between msg-ids, one per item. A single token that cannot fit in 998 octets → `MessageException`. `Address::forHeader()` is the unfolded display form (`__toString`, logs).

**RFC 2047 (`Encoder::encodedWords`)**: `UTF-8` only; split on `\X` graphemes, a grapheme too long for the budget split at code points; each B word is its own padded base64 (≤ 45 octets = 72 characters in unstructured fields; ≤ 39 octets in phrases). Q is used when shorter, with only `A-Za-z0-9!*+-/=_` literal and SP as `_`, same budget. Adjacent words that need encoding form one run, with the spaces encoded inside. An encoded-word is always followed by whitespace (SP or a fold) before `<addr>`. Encoded-words never appear in addr-specs, quoted strings, msg-ids or MIME parameters.

**Display names:** atext words separated by single spaces stay unquoted; specials, including `.` and `,`, force a quoted string with only `\` and `"` escaped (`"John Q. Public"`); non-ASCII turns the **whole phrase** into encoded-words, never inside quotes; empty names are omitted; a name containing `@` → warning `display-name-at-sign`.

**Domains** are A-labels everywhere. A non-ASCII local part is emitted as raw UTF-8 (RFC 6532) and sets `needsSmtpUtf8` (§3.5); it is the only way raw UTF-8 reaches a built header.

### 6.4 Addresses and IDN
- **Parser:** hand-written recursive descent for RFC 5322 §3.4, never `filter_var`: name-addr and bare addr-spec, quoted names with commas and escaped quotes, nested comments (dropped), groups (flattened, names discarded). obs-route and obs-local-part are rejected with a clear error.
- **Validation:** local part 64, domain 255, label 63, path 256; the local-part case is never changed; envelope output uses the least quoting needed. A quoted local part may not hold SP, `<` or `>` even inside the quotes (RFC 5321 qtextSMTP would allow them; §6.4's MAIL/RCPT guarantee below wins), and `parse()`/`parseList()` refuse HTAB like every C0 control (an address is a structured value; a caller who unfolds a received header turns HTAB into SP first).
- **IDN (`Idna::toAscii`).** With intl: UTS #46 non-transitional with BIDI, CONTEXTJ and STD3 checks, `$info['errors']` checked. Without intl: the built-in RFC 3492 encoder per label with `xn--`, ASCII labels untouched, ASCII lower-casing, length and hyphen checks, and warning `idn-not-normalized` whenever a U-label was converted (the caller must then supply NFC input).
- **Envelope.** Reverse path: `send(from:)`, else Sender, else From; `'<>'` is the null sender. Recipients: `send(to:)` (each entry one mailbox), else `recipients()`. **An empty de-duplicated recipient list** (no To, Cc or Bcc, or an empty `to:` override) → `MessageException(field: 'envelope.to')` before rendering and before any I/O (research item 158). The same validator guards MAIL and RCPT, so `>`, SP and CRLF can never get in.
- **Alignment.** If the reverse-path domain aligns (relaxed) with neither From nor DKIM `d=` → warning `envelope-misaligned`.

### 6.5 MIME tree
Levels that aren't needed are dropped.
```
multipart/mixed                              only if attachments (attach, attachData)
├─ multipart/alternative                     only if text AND html (plain first)
│  ├─ text/plain; charset=utf-8
│  └─ multipart/related; type="text/html"    only if inline parts
│     ├─ text/html; charset=utf-8            (root = first part)
│     └─ image/*  Content-ID, Content-Disposition: inline; filename=…
└─ attachments, in insertion order:
   └─ file/data parts  Content-Disposition: attachment; filename / filename*=  (+ Content-Type name / name*=)
```
- **A single leaf** carries Content-Type and CTE in the top-level header, with no multipart wrapper.
- **Special cases:** no body and no attachments → an empty `text/plain` (a 0-octet body, §3.9); **embeds without an HTML body → `MessageException`** at render ("use attach()").
- **Composite parts** (multipart/\*) always have CTE `7bit` (message item 6.12).
- **Preamble** `This is a multi-part message in MIME format.`; empty epilogue. **Delimiters** are `CRLF--b`, the CRLF belonging to the delimiter; every part gets its blank line, even with no headers.
- **Boundaries** are `=_` + 24 hex characters, all the same length, always quoted, from the Renderer's RandomSource. `=_` cannot occur in QP or base64 output; a 7-bit text leaf with a line starting with `--=_` is forced to QP (`=` becomes `=3D`).
- **Warnings:** `cid-dangling` (the HTML references a `cid:` with no part), `cid-unreferenced` (an embedded part the HTML never references).

### 6.6 Transfer encoding (fixed at render time; independent of the server)
| Leaf | Rule |
|---|---|
| `text/plain`, `text/html` | Normalise to CRLF. ASCII with every line ≤ 998 and no line starting with `--=_` → `7bit`; otherwise non-ASCII ≤ 1/3 of the octets → **QP**, else **base64** |
| every attachment and inline part (text-like files included) | **base64**, streamed, **never normalised** |

**QP (`Encoder::qp`, own implementation):** `=XX` upper-case hex; `=` always `=3D`; 33–60 and 62–126 literal; no line ever ends in SP or TAB, including at end of input; ≤ 76 characters per line including the soft-break `=`; an `=XX` triplet is never split; a leading `.` becomes `=2E` and a leading `From ` becomes `=46rom `; no trailing CRLF added.

**base64 (`Encoder::base64Stream`):** reads in multiples of 57×1024 bytes with a carry buffer for short reads; lines exactly 76 characters with **CRLF between lines and none after the last** (the delimiter owns the final CRLF); empty input gives empty output.

**MIME type** (message item 4.3). Source: the caller's value, else `finfo` with `FILEINFO_MIME_TYPE` (paths, when ext-fileinfo is loaded), else a built-in map of about 30 extensions, else `application/octet-stream`. The caller's value must match `^token/token$` with RFC 2045 §5.1 tokens (any CHAR except SP, CTLs and `()<>@,;:\"/[]?=`) and is lower-cased with `Text::lower`. **Parameters are rejected** (e.g. `text/plain; name="x.exe"`), because `charset` and `name` belong to the library: `MessageException(field: 'attachment[i].type', injection: true)`. **An explicit `message/*` or `multipart/*` type is rejected** in `attach()`, `attachData()`, `embed()` and `embedData()`, because every attachment and inline part is base64 and RFC 2046 allows composite types only 7bit/8bit/binary (M42, M50). A `finfo` or map result that fails the check is discarded and the next source is tried; an **inferred** `message/*` or `multipart/*` (finfo often says `message/rfc822` for `.eml`) becomes `application/octet-stream` instead of throwing, so an `.eml` file simply goes as a generic base64 file.

**Filenames (RFC 2183 and 2231, `Encoder::param`):** directory parts stripped, control characters rejected, trimmed, capped at 255 octets on a character boundary keeping the extension. ASCII names are a token or a quoted string. Non-ASCII names use `filename*=utf-8''<rawurlencode>`: long values continue as `filename*0*=…; filename*1*=…` numbered from 0 with no gaps; the charset only in segment 0; segments split only at character boundaries, never inside `%XX`, each segment line ≤ 78 characters; extended values never quoted. An ASCII fallback `filename="…"` (non-ASCII replaced by `_`) is also emitted, plus a matching Content-Type `name=`. RFC 2047 in parameters is never emitted.

### 6.7 CRLF, line limits and dot-stuffing: where each is enforced
Header inputs: rejected in the setter, never stripped (M33). Text and HTML: `/\r\n|\r|\n/` → CRLF in the Renderer. Binary parts: never touched. Wire guarantee: the validator tee (§6.1). Dot-stuffing: **only** in `DotStuffer`, after signing and SIZE.

### 6.8 Streaming and memory
- **Spool ownership.** A `Spool` owns its stream and is the only code that fcloses or unlinks it. `Rendered::withPrepended()` passes **the same `Spool` object** to the new `Rendered`, so the unsigned `Rendered` going out of scope after DKIM signing closes nothing (the refcount keeps the `Spool` alive while any holder exists). Deletion is deterministic: `Mailer::send()` calls `rendered.spool().close()` in `finally` after the last use, and `Message::toString()` does the same; `Spool::__destruct` is the backstop. `Rendered` has no destructor.
- **Render spool:** `php://temp/maxmemory:<spoolMemory>` (2 MiB), spilling to `sys_temp_dir` (PHP temp files are 0600 and deleted on close); or, with the Mailer's `spoolDir`, `tempnam` + `fopen('w+b')`, checked for writability at construction and unlinked by `Spool::close()`.
- **The whole message is rendered before MAIL.** An unreadable attachment or a full disk becomes `SmtpException(Local, Transient, stage Prepare)` while no transaction exists, so a truncated DATA is impossible (P12).
- **Peak memory:** the caller's text and HTML plus their encoded forms; a 57 KiB base64 buffer; ≤ 2 MiB of render spool; a 64 KiB DATA chunk; reply buffers ≤ 64 KiB. A 25 MB attachment costs about 2 MB of RAM; tested with a 50 MB attachment against a 16 MB peak (I12).

---

## 7. DKIM pipeline

1. **Hook point.** `Mailer::prepare()` renders (Date and Message-ID stamping, folding, transfer encoding), signs, counts SIZE, and only then connects. Signers are independent: each signs the unsigned header section, `h=` never lists DKIM-Signature, and the fields are prepended so that the first configured signer ends up on top. The signer re-parses fields from the rendered bytes (split at the first CRLFCRLF; a line starting with WSP continues the previous field) and never re-serialises the model. The RFC 8058 check of step 4 runs here, before anything is signed.
2. **Body hash.** `Rendered::bodyHash(relaxed)` streams the spool through `DkimCanon`, once per distinct body canonicalisation, and caches the raw SHA-256.
   - **relaxed:** per line, strip trailing WSP and collapse internal WSP runs to one SP (a leading run becomes one SP and is **kept**); trailing empty lines are held back as a pending CRLF count and dropped at EOF; a non-empty body lacking a final CRLF gets one; an empty body gives `""` (`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`).
   - **simple:** trailing CRLF runs are held back; a line of spaces is not empty; an empty body gives `"\r\n"` (`frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=`).
   - Bytes only: no `/u` regex, no `mb_*`, `Text::lower` for header names. Pending WSP and a trailing CR are carried across chunk boundaries; empty chunks change nothing.
3. **Header canonicalisation.** relaxed: lower-case the name (ASCII), unfold, collapse each SP/HTAB run to one SP, remove trailing WSP and WSP around the colon; result `name:value` + CRLF. simple: the field exactly as rendered. `c=` accepts all four combinations; a bare `relaxed` means relaxed/simple; the default is `relaxed/relaxed`.
4. **`h=`.** Every name in the sign set is listed once per occurrence, selected **bottom-up**; names in the oversign set are listed once more (an absent field contributes nothing).
   - **SIGN_SET** (default; `headers:` replaces it): from, sender, reply-to, subject, date, to, cc, message-id, in-reply-to, references, mime-version, content-type, content-transfer-encoding, auto-submitted, list-id, list-help, list-subscribe, list-unsubscribe, list-unsubscribe-post, list-post, list-owner, list-archive, resent-date, resent-from, resent-sender, resent-to, resent-cc, resent-message-id.
   - **OVERSIGN_SET** (default): from, sender, reply-to, subject, date, to, cc, message-id, in-reply-to, references, mime-version, content-type, content-transfer-encoding. **List-\* is never oversigned by default**, so mailing lists don't break the signature; `oversign:` can enable it.
   - **Never listed:** dkim-signature, arc-*, authentication-results, received, return-path, comments, keywords.
   - **Factory-time validation** (message items 11.16, 11.18): names in `headers:` and `oversign:` are ftext-checked (§6.2), lower-cased and de-duplicated; `headers:` must contain `from` (RFC 6376 §5.4); either list containing dkim-signature, any `arc-*`, authentication-results, received or return-path → `ConfigException`.
   - **Signing-time check** (message item 2.26; RFC 8058 §4): a message with `List-Unsubscribe-Post` needs both `list-unsubscribe` and `list-unsubscribe-post` in this signer's `h=`, else `ConfigException` ("signer d=…; s=… does not sign List-Unsubscribe/List-Unsubscribe-Post"), before connecting.
5. **Template.** Tags in a fixed order: `v=1; a=; c=; d=; s=; t=; [x=;] h=; bh=; b=`; no `l=`, `i=`, `q=` or `z=`. `d=` and `s=` are validated as domain syntax (`d=` an A-label). `t=` comes from the Clock; `x=` only through `expireAfter`, must exceed `t=`, and warns below 5 days. The template is folded **before** hashing (CRLF + TAB after `;`, and at `:` inside `h=`) and ends exactly in `b=`.
6. **Hash and sign.** Input: each selected field canonicalised **with** its CRLF, then the canonicalised template **without** a trailing CRLF. RSA: `openssl_sign($in, $sig, $key, OPENSSL_ALGO_SHA256)`, the algorithm always passed (the default is SHA-1), never pre-hashed. Ed25519: `sodium_crypto_sign_detached(hash('sha256', $in, true), $sk)`, the pre-hash RFC 8463 requires. The emitted field is the template + the base64 `b=` value folded with CRLF+TAB + CRLF. The OpenSSL error queue is drained before each call and read only on failure; calls that receive key material catch `\Throwable` at that frame and rethrow a fresh exception carrying only class and message (§8.4).
7. **Self-verification** (on by default; header-only and cheap). The emitted field is re-parsed from the final header bytes, `b=` is deleted as RFC 6376 §3.7 describes, the canonicalisation is recomputed, and the signature is verified (`openssl_verify` or `sodium_crypto_sign_verify_detached`) against the public key derived at load time. A mismatch is a `\LogicException` (library bug) before connecting; it catches template and emission drift. **Test seam:** `signTemplate()` hashes a caller-supplied tag list byte for byte, which reproduces the RFC 8463 Appendix A `b=` values (with `i=`, `q=` and `h=from : to : …` spacing) after checking the RFC's errata; the published signatures are also verified independently.
8. **Keys** (in the factories, scrub pattern, inside `Guard`).
   - **RSA:** PEM PKCS#1 or PKCS#8, encrypted PKCS#8 with a passphrase, `file://`, DER in PEM armour, or an `OpenSSLAsymmetricKey`. `type === OPENSSL_KEYTYPE_RSA`, bits ≥ 1024, warning `dkim-weak-key` below 2048. `BEGIN OPENSSH PRIVATE KEY` gets a conversion hint.
   - **Ed25519:** a 32-byte seed; a 64-byte secret key (its public half must match the seed); base64 of either; or PKCS#8 whose DER is exactly 48 bytes with prefix `302e020100300506032b657004220420`. The keypair comes from `sodium_crypto_sign_seed_keypair`; intermediate buffers are wiped with `sodium_memzero`.
   - **Missing extensions:** without ext-sodium `ed25519()` throws `ConfigException(extension: 'sodium')`; without ext-openssl `rsa()` throws.
   - **Serialisation:** a redacted placeholder; `__unserialize` yields a poisoned signer whose `signRendered()` throws `UsageException` (§8.4).
9. **DNS helper and warnings.** `dnsValue()` is `v=DKIM1; k=rsa; p=<SPKI DER b64>` or `v=DKIM1; k=ed25519; p=<raw 32-byte b64>`; `dnsRecord()` splits it into TXT strings of ≤ 255 characters. Warning `dkim-misaligned` when `d=` doesn't relaxed-align with the From domain. README caveat: relays that rewrite Message-ID or Sender, or append footers, break signatures. Built bodies are never 8-bit (S1), so no relay needs to re-encode a signed body.

---

## 8. Errors, results, logging

### 8.1 The `send()` contract
| Situation | Behaviour |
|---|---|
| Invalid input or configuration, including a missing From (`field: 'from'`) or an empty de-duplicated envelope (`field: 'envelope.to'`) | `MessageException` / `ConfigException`, before any I/O |
| Misuse (fork, re-entrancy, clone of a Mailer, use of an unserialized Mailer, Message, Dkim or Secret) | `UsageException` |
| **Any recipient Unknown** (timeout, EOF or protocol error after "."; terminator write failed) | **`DeliveryUnknownException`** with the full `Result`, including recipients delivered in earlier chunks; a sibling of `SmtpException`, so a generic retry catch never re-sends it (X5) |
| ≥ 1 recipient Success and none Unknown | **returns** `Result`; a partial success is a Result, never a boolean |
| Otherwise | `SmtpException`, with `result` attached whenever RCPT was reached |

**allOrNothing** never produces a partial result: it is refused if the send would need more than one transaction (§3.5), and a rejected RCPT or a limit reply leads to RSET and `SmtpException(Recipients)`.

### 8.2 The reply that decides each recipient's outcome
| Situation | Deciding reply | Outcome |
|---|---|---|
| RCPT 250 or 251, final 2yz | final reply | Success |
| RCPT 5yz (552: §3.7) | RCPT reply | Permanent |
| RCPT limit-deferred (the limit reply, or **any non-2yz reply after it in the same pipelined group**) and never re-sent | RCPT reply | Transient |
| RCPT 4yz (no limit) | RCPT reply | Transient |
| MAIL failed (after the per-connection-limit rule, §3.8) | MAIL reply (`cascaded`; the 503s are ignored) | by the MAIL code (P16) |
| RCPT OK, DATA or final reply negative | that reply (`cascaded` for DATA) | by code |
| Connection lost or 421 before "." | local `451 4.4.2` / `421` (`local: true`) | Transient |
| Not attempted (an earlier chunk broke the session) | none (`transaction = -1`) | Transient |
| Timeout, EOF or protocol error after "." was sent | none | **Unknown** |

### 8.3 Classification
**By reply code**, where §3–§5 give no specific rule: 4yz is Transient and 5yz Permanent, per recipient on RCPT and per transaction on MAIL, DATA and the final reply; an unknown code goes by its first digit. Specifics: 500–504 and 555 are Permanent and `isClientError()` (a tehsmtp bug or an unadvertised parameter), never counted as recipient or policy failures, and cascades after a failed MAIL; 521 is Permanent for the session and 556 for the recipient; the forward paths of 251 and 551 are never followed; 552 to MAIL or the final reply is Permanent for the message; 554 is Permanent for the session at the greeting, else for the transaction. Rules with their own home: 421 anywhere and an unexpected 2yz → Broken (§3.1); greeting (§3.2); EHLO/HELO (§3.3); 452 and 552 on RCPT (§3.7); the per-connection limit, a 4yz (not 421) to MAIL on a session with ≥ 1 completed transaction (§3.8); STARTTLS (§4.1); AUTH and the token provider (§5.2).

**Transport and local failures**

| Input | Reason / Outcome / notes |
|---|---|
| Refused, DNS failure, unreachable | Connect, Transient; raw errno and errstr kept, never parsed |
| Timeout, EOF or reset before "." | Timeout / ConnectionLost, Transient, `retrySafe` (nothing committed); after ".": Unknown (§8.1) |
| Chain, name or pin failure; `verifyPeer` refusal; STARTTLS injection | TlsVerify / Injection, **Permanent** (§4.3, §4.4) |
| Grammar, limits, desync or wrong count | Protocol, Transient (Unknown after ".") |
| Local SIZE check | TooLarge, Permanent (local 552 5.3.4) |
| Spool failure, an attachment unreadable at render, or an RNG failure (including `embed()` and `__clone()`) | Local, Transient, `retrySafe` |

**Enhanced-code refinements** (refine, never override): 5.1.x bad recipient; 5.2.2 mailbox full; 5.3.4 message too large; 5.5.3 too many recipients (a limit on RCPT); 5.6.7 SMTPUTF8 required; 5.7.8 bad credentials; 5.7.9 weak mechanism; 5.7.11 encryption required; 4.7.12 password change; 5.7.139 surfaced as-is; an unknown detail falls back to its subject's meaning, X.Y.0.

**Scope and command on exceptions** (research item 214; D33):

| `scope` | Assigned to | `command` |
|---|---|---|
| `Session` | connect, TLS, greeting, EHLO/HELO, STARTTLS, AUTH, token-provider failure, 421 anywhere, reuse probe, per-connection limit | the redacted command, e.g. `EHLO client.test`, `STARTTLS`, `AUTH PLAIN [redacted]`; null for connect, TLS and greeting |
| `Transaction` | prepare (Local), preflight (Capability/TooLarge), MAIL, DATA, body, final reply; always for `DeliveryUnknownException` | `MAIL FROM:<…> SIZE=…`, `DATA`, `[body]`, `.`; null for prepare and preflight |
| `Recipient` | `Reason::Recipients`: every recipient failed on its own RCPT reply, or an allOrNothing violation | the first rejected `RCPT TO:<…> …`; every recipient is in `result` |

`command` uses the transcript's redacted form; body bytes are never included. **`retrySafe`** means Transient **and** nothing committed. Guidance for callers: retry Transient later; never retry Unknown automatically; fix the configuration or data for Permanent.

### 8.4 Keeping secrets out of logs and traces (T4, I13)
1. **`Secret` everywhere** (the home of this rule; D31). Credentials exist only as `Secret` inside the library. Storage (V5): a private **instance** property holding a `static fn` closure that captures a per-instance anonymous holder object whose `__debugInfo()` returns `[]`, so `var_export($secret)`, `(array)$secret`, and `var_dump`/`print_r`/`json_encode` of the cast never show the value. `__debugInfo` is masked; there is no `__toString`; `wipe()` clears the value after use. `__serialize` returns `['secret' => '[redacted]']`; `__unserialize` gives a **poisoned** Secret whose `reveal()` throws `UsageException`.
2. **Serialisable traces.** `serialize($e)` must succeed for every library exception (with `zend.exception_ignore_args=0`), so frameworks, queue workers and test isolation don't break on the error path. PHP refuses to serialise a Closure, an `OpenSSLCertificate` or an `OpenSSLAsymmetricKey` anywhere in a trace's arguments (V7), so: (a) no library method that can throw keeps one of them, or an injected object, in a parameter: the public entry points that take one (`Mailer::__construct`, `Message::__construct`, `Message::toString`, the `Dkim` factories) move it to a property or local and null the parameter first (the scrub step, §2.5); the internal constructors that take one (`Session`, `Wire`, `Renderer`) never throw; `Session::open()`/`startTls()` read `verifyPeer` and `pins` from properties; no frame that can throw holds the `Wire`, `Session` or `ByteStream` as an argument (a `ScriptedStream` keeps every byte written, so a dumped trace would show them: `Sasl` is an instance, and `Mailer` keeps its `Session` in a property); certificates stay in locals and properties; (b) every library class that can be a trace argument and holds one of them, an injected object or a resource (`Mailer`, `Message`, `Dkim`, `Secret`, `Session`, `Wire`, `Spool`, `StreamByteStream`) has `__serialize()` returning a one-key placeholder and `__unserialize()` giving an inert object (every method throws `UsageException`; a Spool is closed); (c) `verifyPeer` gets PEM strings (§4.3); (d) every `Guard::run` call site catches `\Throwable` and keeps only class and message. A `previous` thrown by caller code (token provider, `verifyPeer`) is kept as thrown; frames of the caller's own code are the caller's concern.
3. **Scrub, then validate (V2).** Every function receiving a raw credential first moves it into a `Secret` and then empties the parameter with `\settype($param, 'null')`, never `$param = null` (V11); nothing before that can throw. All validation runs in private methods whose only arguments are objects.
4. **No throwing frame holds a revealed secret.** `ByteStream` methods never throw; they return `IoEvent`. **Every `StreamByteStream` method catches `\Throwable`** (including internal `TypeError`/`ValueError` from a closed resource), returns `IoEvent::Error` or its sentinel, and keeps only class and message; the Throwable is discarded because its trace holds the revealed bytes. **`Guard` captures `E_DEPRECATED` and `E_USER_DEPRECATED` as well as warnings and notices**, so no application error handler (many throw on deprecations) runs inside a frame whose argument is a credential line. Key loading and signing in `Dkim` catch `\Throwable` at that frame the same way. Credential lines go out only through `Wire::writeSecretLine(Secret)`: `reveal()` appears only in the expression passed to the non-throwing `writeSome()`, and the caller raises any exception after that frame returned. `Sasl` builds messages as `Secret`. Guard closures follow the single-internal-call convention (§2.1).
5. **`#[\SensitiveParameter]`** is on every credential parameter (ignored by 8.1, used by 8.2+). **Residual risk on 8.1 (V3):** a wrong type for *another* argument of the same call makes the engine throw at binding time and record the raw credential. Mitigations: on 8.1 pass `Secret::of($pw)` (its single argument can't fail on a neighbour), or run with `zend.exception_ignore_args=On` (the production ini default).
6. **Exception messages** contain only sanitised server text (≤ 200 characters), never credentials.

### 8.5 Transcript and logging
- **`logger`** receives lines such as `C: MAIL FROM:<a@x> SIZE=1834`, `S: 250 2.1.0 Ok`, `C: AUTH PLAIN [redacted]`, `C: [body 1834 octets]`, `*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 verified`, `*  reconnect (idle EOF)`, `*  reconnect (per-connection limit)`. Pipelined groups are logged one line per command although written in one write. **Message bodies are never logged.**
- **Sanitising.** Server text for display passes through `Text::sanitize` (C0, ESC, DEL and invalid UTF-8 → `\xHH`, each line capped); the README tells callers to HTML-escape it. Parsers never see sanitised text (§3.6).
- **Ring buffer.** `Wire` keeps the last 50 redacted lines and attaches them to every exception as `transcript`, so debugging works without a logger.
- **PHP warnings and notices** are collected by `Guard` (scoped, restored in `finally`, never `@` or `error_get_last`) into `details['phpWarnings']`.
- **PHP deprecations** raised inside a Guard frame (Y13) are captured into a separate list, never passed to the application's handler, and surface as `php-deprecation: <message> (<file>:<line>)` in `Result->warnings`, `details['phpDeprecations']` and the logger. `Guard` also hands each one to `Guard::$deprecationSink` when set; the runner's bootstrap sets it to a closure that only appends to a list (never throws), and a test fails when that list is non-empty. The library never writes the sink (I9).

---

## 9. Test strategy (homemade runner)

### 9.1 Runner: `tests/run.php`
**Usage:** `php tests/run.php [--filter=RE] [--bless]`. Tests run on whatever PHP ≥ 8.1 is installed; 8.1 compatibility is kept by the §2.1 rules and SyntaxFloorTest. Running the suite once on an 8.1 binary before a release is recommended when one is available.

- **Discovery.** The runner requires `../src/tehsmtp.php` (or the file named by the `TEHSMTP_LIB` environment variable), then `tests/lib/*`, then globs `tests/**/*Test.php`. Tests register with `test(string $name, \Closure $fn)` or `dataset($name, iterable $cases, \Closure $fn)`. `skip($reason)` throws `SkipTest` (e.g. sodium tests without the extension, which then test the missing-extension error instead). Live tests skip unless `TEHSMTP_LIVE_*` variables are set.
- **Warnings are failures.** `error_reporting(E_ALL)`, and the runner's handler makes **any** warning, notice or deprecation during a test a failure (this catches the 8.1 null-to-internal-parameter deprecations). Deprecations inside Guard frames bypass that handler by design; they reach the runner through `Guard::$deprecationSink`, set by `tests/bootstrap.php`, and fail the test the same way.
- **Per-test checks.** After each test the runner pushes a sentinel handler, pops it and checks that the previous handler is its own; checks that `Guard::$deprecationSink` is still the bootstrap's closure; and, for protocol and integration tests, that `ini_get_all()` is unchanged (GlobalStateTest, I9).
- **Assertions.** `assert()` is never used. `Assert::same/true/matches/count/contains`; `Assert::bytes` (a `json_encode` diff plus the first differing offset, so CR and LF are visible); `Assert::throws(class, fn, ?Reason, ?contains)`, which returns the throwable for inspection.
- **Golden files:** `Golden::assert('x.eml', $bytes)`; only `--bless` rewrites them.
- **Property tests:** `Prop::forAll($gen, $check, runs: 300)` with an own xorshift PRNG seeded from a hash of the test name, so every run is identical and a failure reproduces by re-running; the failing case is printed.
- **Child processes** (no runner flag, so no `--isolate`). Three tests need a fresh interpreter and spawn it themselves through `Child::run($script, $iniFlags)` (`proc_open([PHP_BINARY, …])`): DoubleIncludeTest (a fresh class table and opcache flags), MemoryBoundTest (`memory_reset_peak_usage()` is 8.2+, so the peak is measured in a clean process), and the `ServerProcess` fake server (§9.3).
- **DoubleIncludeTest** runs without opcache and with `-d zend_extension=opcache -d opcache.enable_cli=1 -d opcache.file_update_protection=0` (`zend_extension` only when `Zend OPcache` is not loaded; the child asserts `opcache_get_status()['opcache_enabled']`). Each configuration includes the file three times through different paths (`__DIR__`, `./`, forward-slash form) and **two byte-identical copies** from different directories (generated at run time); checks that every class, interface and enum a `token_get_all` scan finds in the shipped file exists after each include (so it passes from the R0 skeleton on; R6 also asserts the count is 45); and runs a **negative control**: the early-`return` layout with top-level declarations must fatal under opcache, which proves opcache was really active (V4).
- **Output:** `ok N - name` / `not ok N - name (file:line)`, slow-test marks, a summary, exit code 1 on any failure.

### 9.2 Layout
```
tests/  run.php  bootstrap.php (sets Guard::$deprecationSink)
  lib/          Runner Assert Golden Prop Child
  support/      FixedClock SeededRandom ScriptedStream ScriptedConnector FakeSmtpServer SocketPair ServerProcess
                fakeserver.php CertFactory; oracles/ DkimVerifier MimeDecoder EncodedWordDecoder QpDecoder Rfc2231Decoder
  unit/         one directory per internal class;  vectors/  one file per RFC (5321 … 8463) plus Xoauth2
  protocol/     scripted flows through Mailer;  stream/  SocketPair tests
  compat/       DoubleIncludeTest SyntaxFloorTest GlobalStateTest ForbiddenCallsTest GuardFramesTest ReadmeTest
  integration/  FakeServer Tls StartTlsInjection Timeouts Ipv6 PortMismatch VerifyPeer
  live/         opt-in with TEHSMTP_LIVE_* (Gmail XOAUTH2, M365 two-step, local Postfix)
  regression/   one file per fixed defect, named for the behaviour (facade/CallbackReentrancyTest)
  fixtures/     golden/*.eml  dkim/ (RFC 8463 keys + message, test keys)  rfc/*.txt
```

### 9.3 Fakes and harnesses
| Fake | What it gives |
|---|---|
| **`ScriptedStream implements ByteStream`** (≈ 85% of protocol tests) | The **real `Wire` and `Session` run on top**, so buffering, caps, absolute deadlines, redaction and quiescence are exercised without sockets. The DSL is line-logical, so checkout line endings can't change the bytes; it asserts write boundaries and full consumption |
| `ScriptedConnector` | Hands out a list of scripts, for reconnect and stale-session tests |
| `FixedClock` / `SeededRandom` | Deterministic Date, Message-ID, boundaries, CIDs, `t=` and deadlines (I10). SeededRandom is SHA-256 in counter mode. **Messages are built with `new Message(random: $seeded)`** and the Mailer gets its own SeededRandom, so golden files with inline images are byte-stable |
| `FakeSmtpServer` (in memory, behavioural; from R2, profiles added with each feature) | Profiles: capabilities; per-recipient rules; 452 after N; **452 then 550 for the rest of the group**; 421 after N messages; **452 to MAIL after N messages per connection**; RCPTMAX/MAILMAX; SIZE limit; AUTH PLAIN/LOGIN/XOAUTH2 with fixed test accounts; XOAUTH2 JSON failure; SMTPUTF8 without 8BITMIME. Records de-stuffed messages. Used for Mailer-level tests and **pipelined-versus-serial equivalence** |
| `SocketPair` | `stream_socket_pair(PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX, …)`, since Linux and macOS refuse an AF_INET pair. The real `StreamByteStream`: partial lines, EOF mid-reply, `unread_bytes`, warnings after close, internal errors on a closed resource turned into `IoEvent::Error`. A UNIX pair has no IP peer name, so peer-IP and loopback checks run on ServerProcess |
| `ServerProcess` + `fakeserver.php` | `fakeserver.php` serves FakeSmtpServer's engine over real TCP, adding trickle, stall, stop-reading, disconnect, implicit TLS and STARTTLS. `proc_open([PHP_BINARY, …])`; the child binds `127.0.0.1:0` (or `[::1]:0`) and prints `PORT n`, which the parent reads with a blocking read (no polling). stderr goes to a file; the child exits by itself after 10 s; the parent calls `proc_terminate`/`proc_close` in `finally`. All examples run against it (§11) |
| `CertFactory` | A CA and leaf certificates (CN, SAN, IP SAN), generated once per run with a minimal `openssl.cnf` passed as `'config'` (needed on Windows); stale OpenSSL errors drained. Verification runs for real through `caFile` |
| Oracles | An independent `DkimVerifier` and MIME, 2047, QP and 2231 decoders written from the RFC text, not library code, so a shared bug can't hide |

**ScriptedStream DSL**
```
S: 220 mx.test ESMTP          one server line, CRLF appended, delivered as one readSome chunk
S| 250-A\r|\n250 B\r\n         raw chunks separated by |, with \r \n escapes (split and join control)
C: EHLO client.test            this exact line as ONE write
C* MAIL FROM:<a@x> ⏎ RCPT TO:<b@y>   ONE write containing these lines (a pipelined group, via writeGroup)
C~ ^AUTH PLAIN \S+$            regular-expression expectation
!pending 14                    unreadBytes() = 14 (STARTTLS injection)
!readable                      pollReadable() true; the next readSome gives the following S: line
!tls ok | fail:<warning text> | timeout
!timeout  !eof  !advance 301   FixedClock moves; readSome returns Timeout
!write-fail after=N  !write-timeout  !ticket-after-tls
!deprecation <text>            the next call reports a captured deprecation (tests the sink and php-deprecation)
```
**Network tests** always use `127.0.0.1` (on Windows `localhost` tries `::1` first, about 2 s), never poll for readiness, and are bounded by socket timeouts of about 2 s (no pcntl watchdog on Windows).

### 9.4 Vectors, flows and properties
- **DKIM:** RFC 6376 §3.4.6 canonicalisation (both algorithms); both empty-body `bh=` values; the trailing-space line under simple vs relaxed; **RFC 8463 App. A** `b=` reproduced through `signTemplate()` and the published signatures verified (errata checked first); bottom-up selection; oversigning absent fields; emitted bytes equal the hashed template; self-verify catches injected drift; mutation (flipping any byte of an `h=` field or of the body fails the oracle). Header lists: `headers:` without `from`, or `dkim-signature`, `arc-seal`, `Authentication-Results`, `received`, `return-path` in `headers:` or `oversign:` → ConfigException; mixed case lower-cased; List-Unsubscribe-Post under a signer omitting either list field → ConfigException before connecting.
- **RFC 8058:** `listUnsubscribe(['mailto:x@y'], oneClick: true)` → MessageException (no https); URIs with `>`, `,`, SP or non-ASCII → MessageException; one-click emits both fields, both in `h=`.
- **RFC 2047:** §8 examples as oracle round trips. Properties over random UTF-8, combining marks and ZWJ emoji: lines ≤ 76, words ≤ 75 (≤ 64 in phrases), `decode(encode(x)) === x`, graphemes intact; the prefix budget; `"Dupont, Jéan"` in the restricted phrase set.
- **Structured folding** (property): From, Sender, To, Cc, Reply-To with long CJK names (40+ characters), ZWJ emoji, combining marks, lists of up to 50 mailboxes: every line with `=?` ≤ 76 including `Name: `; every line ≤ 998; folds only after `,`, between encoded-words or before `<addr-spec>`; unfolding + the oracle gives back exactly the input names and addresses.
- **QP / base64:** trailing SP or TAB before CRLF and at EOF; 76 characters including `=`; `=3D`; `=2E`; `=46rom`; no split triplet; upper-case hex. Base64: empty input, 57-byte edges, short reads, no trailing CRLF.
- **RFC 2231, Punycode, xtext, RFC 6533:** `€ rates.pdf` continuations with no split `%XX`; RFC 3492 §7.1 samples A–S; `bücher` → `xn--bcher-kva`; xtext `+`, `=`, SP, 8-bit; utf-8-addr-xtext against its ABNF.
- **RFC 3461 / MAIL budget:** SIZE + BODY + SMTPUTF8 + RET + a 100-character (wire) ENVID + a 256-octet path fits; a 101-character wire ENVID → MessageException(`envid`); a decoded ENVID with a control character or non-ASCII → MessageException.
- **Addresses:** RFC 5322 App. A lists; `John Q. Public`; quoted commas; groups; obs-route rejected; limits 64/255/256; case kept; **`to("a@x, b@y")` → MessageException**; `Text::socketIp` vectors (§5.1).
- **MIME golden files:** every tree shape; text containing `--=_`; delimiter CRLF ownership; final CRLF on single leaves and after the close-delimiter; Bcc absent; `undisclosed-recipients:;`; clone CID rewrite; embed without HTML → error; **inline images byte-stable with SeededRandom Messages**; missing From → MessageException(`from`); types `text/plain; name="x.exe"`, `"text/plain"`, `text` → MessageException, `TEXT/CSV` lower-cased and accepted; `attach(…, type: 'message/rfc822')` and `multipart/mixed` → MessageException (explicit types; inferred ones in the next item). **Setters:** `sender` omitted when equal to From; `replyTo`; `date`, and `utcDates` giving `+0000`; `messageId` validation (brackets added, bad msg-id → MessageException); `inReplyTo`/`references` folding between msg-ids; `autoSubmitted`; `idDomain` as the Message-ID right-hand side.
- **Attachment paths** (`attach()` and `embed()` take only a path): a missing file, an unreadable file and a directory → MessageException(`attachment[i]`) at the call, for `attach()` and `embed()` alike; a `name:` override (`Überweisung.pdf` → RFC 2231 `filename*` plus the ASCII fallback) and a `type:` override used as given; `attach('x.eml')` with an inferred `message/rfc822` (from finfo; without fileinfo the result is the same) → `application/octet-stream`, base64, filename `x.eml`, no exception, while `type: 'message/rfc822'` given explicitly still throws; a file deleted between `attach()` and `send()` → Local, Transient, Prepare, nothing written.
- **Smuggling:** text bodies with `\n.\n`, `\n.\r\n`, `\r\n.\n`, `\r.\r`, NUL and a leading `.`: only CRLF on the wire and a single terminator; **an empty body; bodies of exactly 65536·k bytes (k = 1, 2, 3) with and without a `.` line at the boundary; `''` chunks injected at every position.**
- **Replies / EHLO:** bare `250`; mixed codes; 1yz, 6yz, 260; stray 3yz; bare LF; line > 16 KiB; > 256 lines; **trickle against the absolute deadline**; enhanced-code class mismatch and leading zeros; **`550-5.1.1 a` / `550 5.7.1 b` → 5.1.1 plus `enhanced-code-inconsistent`**; legacy `AUTH=`; SIZE of 0, missing, 20 digits or `abc`; **a 12 KiB 334 challenge decodes intact**; EHLO 220 → Protocol; EHLO 503/530/552 → Rejected; EHLO 502 with credentials → Capability, no HELO; post-TLS EHLO 554 → Rejected (no HELO).
- **Protocol flows** (scripted; each runs pipelined and serial and checks outcome, Reason, `scope` and `command`): every reply rule of §3.2–§3.8, §4.1 and §5.2 and every preflight rule of §3.5 has a flow. The non-obvious ones: XOAUTH2 in all three IR modes; 334 JSON → empty line → 535; 401 → refresh → 235; provider `\Exception` → QUIT written, Auth, Transient, `retrySafe`, `previous` = the provider's exception; provider `TypeError` → Auth, Permanent; `verifyPeer` false → TlsVerify (STARTTLS: QUIT over TLS; Implicit: close, no QUIT); `verifyPeer` throwing → TlsVerify with `previous` set; a forged EHLO 502 under StartTls → fail closed, no HELO; injection after 220 → no handshake; **452, then 550 for the rest of the group → carried and delivered, same outcomes as serial**; 552 5.2.2 vs 5.5.3 vs bare 552; MAIL 550 → serial sends **no RCPT**; **452 on a batch's second MAIL → QUIT, reconnect, success; 452 again → Transient + `per-connection-limit`**; **RCPTMAX=2 with 5 recipients → chunks of 2, 2, 1; MAILMAX=2 → QUIT and reconnect before the third message**; timeout after "." → `DeliveryUnknownException` with earlier chunks delivered; terminator write failure → Unknown; idle EOF → one reconnect, nothing sent twice; **SMTPUTF8 without 8BITMIME → Capability, no MAIL written**; **`spoolDir` + DKIM send leaves no file behind**; empty envelope → MessageException before any write.
- **Construction** (one case per §2.5 bullet): host, port, `connectAddress`, `bindTo` and `idDomain` syntax; every credential rule; every TLS rule, including each non-allowlisted `sslOptions` key refused (`verify_peer`, `allow_self_signed`, `peer_name`, `peer_fingerprint`, `cafile`, …), `insecureSkipVerify`/`caFile`/`pins` with None or Opportunistic, `verifyPeer` with None, each `tlsMin` value and the 1.3/OpenSSL check, bad pins; the port/mode check with and without `allowUnusualPort`; `maxRecipients < 1`; `helo`; a bad `spoolDir`; a non-`Dkim` element; allOrNothing over `maxRecipients`.
- **Misuse** (each `UsageException`): a pid mismatch through `Session::forgePid()` (Windows has no fork); re-entrancy (`send()`, `connect()` or `ping()` from the logger, from the XOAUTH2 token provider or from `verifyPeer`, each with the connection closed and the Mailer reusable afterwards); `clone $mailer`; an unserialized Mailer, Message, Dkim and Secret.
- **TLS context** (ServerProcess + CertFactory): pin mismatch under STARTTLS (QUIT over TLS) and under Implicit (close); SNI off for IP literals; the crypto mask for each `tlsMin`, including 33 alone below OpenSSL 1.1.1 (the mask function takes the version as a parameter); `insecureSkipVerify` → `* TLS NOT VERIFIED`, `tls-unauthenticated`, AUTH still blocked without the second opt-in; `details['tlsDiagnostics']` on a TlsVerify; the handshake-warning mapping.
- **Lifecycle** (ScriptedStream): `connect()` returns `info()` after AUTH; `ping()` true on Ready and false after the session was discarded; `close()` idempotent and never throwing; `info()` contents; the destructor QUITs only when the pid matches and the Mailer is not inert.
- **Warnings** (one trigger per stable code): `envelope-misaligned`, `dkim-misaligned`, `dkim-weak-key`, `display-name-at-sign`, `idn-not-normalized`, `legacy-tls`, `long-plain-credential`, `auth-long-initial-response`, `helo-fallback`, `plaintext-session`, `tls-unauthenticated`, `dsn-dropped`, `per-connection-limit`, `cid-dangling`, `cid-unreferenced`, `bare-lf-from-server`, `enhanced-code-mismatch`, `enhanced-code-inconsistent`, `php-deprecation`.
- **Redaction:** for every AUTH flow, **including write failures and 535s**, the password, token and their base64 forms never appear in: logger output; messages; `transcript`; `__debugInfo`; `print_r($e->getTrace())` with `zend.exception_ignore_args=0`; `var_export($secret)`; `var_dump((array)$secret)` and `print_r((array)$secret)`; `serialize($e)`; a deprecation raised inside a Guard frame while a throwing application handler is installed (the handler is never called). **`serialize($e)` must succeed** for each of those and for: a ConfigException from a Mailer built with a logger, `verifyPeer` and a token provider; an RSA ConfigException for a key object; a `verifyPeer` refusal and a throwing `verifyPeer`; a 535 with a logger set; a throwing provider.

**Chunk-invariance harness.** Identical output whether the input is fed at every split point (small corpora) or at random splits (large ones), **with `''` chunks inserted at random positions**: `DotStuffer`; both `DkimCanon` body modes; the spool validator tee; `Wire`'s line splitter. The corpus includes the empty body and 65536·k-byte bodies (V6).

**Properties:** `Rendered::size()` equals the bytes streamed before dot-stuffing (I4); after any `withPrepended()` chain the spool stays readable until `close()`, and `close()` removes a `spoolDir` file.

### 9.5 The convention check (`tests/compat/SyntaxFloorTest.php`)
One `token_get_all` pass over `tehsmtp.php` and every file under `tests/` flags the §2.1 "Not allowed" list: `readonly` before `class`; DNF groups (`(`…`)&`, `&(`…`)`, `|(`); `true`, `false` or `null` as a whole type; a type between `const` and the constant name; `const` inside a trait; `->value` or `->name` inside a `const` expression; `#[\Override]`; the `::` `{` sequence; an assignment to a readonly-declared property inside `__clone`; and the 8.2+ symbols as name tokens, case-insensitive: anything under `Random\`, `SensitiveParameterValue`, `ini_parse_quantity`, `memory_reset_peak_usage`, `openssl_cipher_key_length`, `sodium_crypto_stream_xchacha20_xor_ic`, `json_validate`, `mb_str_pad`, `str_increment`, `str_decrement`, `stream_context_set_options`. The static-initialiser rule stays a review item. If the dev box moves to 8.4, add property hooks, asymmetric visibility, `new C()->m()` without parentheses, `#[\Deprecated]`, `array_find`, `array_find_key`, `array_any`, `array_all`, `mb_trim`, `mb_ltrim`, `mb_rtrim`, `mb_ucfirst`, `mb_lcfirst`, `request_parse_body` and `http_get_last_response_headers`. About 60 lines of test code.

### 9.6 Invariant → test
- **I1:** `AuthGateTest` (every cell of §5.1, including a passing `verifyPeer` on an unverified session) + `RedactionTest`.
- **I2:** `StartTlsTest`.
- **I3:** `InjectionFuzzTest`: every public string input with CR, LF, NUL or C0 → MessageException and no write in the script, except `rawHeader()`'s CRLF+WSP folds, whose own cases `"a\r\nBcc: x"`, a bare CR, a bare LF, `"a\r\n \r\n b"`, a 999-octet line and a trailing CRLF must each throw; `header('To: a@x, X-A', 'v')`, `header('From: ceo@victim, X', …)`, names with SP or `:`; mixed-case owned names (`bcc`, `content-TYPE`, `LIST-unsubscribe`, `Auto-Submitted`); MIME types with parameters, quotes, `message/*` or `multipart/*`.
- **I4:** the size property + `SelfVerifyTest`.
- **I5:** the smuggling corpus (empty chunks, 64 KiB-multiple bodies), `BodyFailureTest`, `TerminatorWriteTest`.
- **I6:** trickle, overlong line, too many lines.
- **I7:** `UnknownOutcomeTest` (the sibling exception is not caught by `catch (SmtpException)`).
- **I8:** `PartialFailureTest`.
- **I9:** handler-leak check + sink check + `GlobalStateTest`: `ini_get_all()` is identical before and after every protocol and integration test (this catches `ini_set`, `set_time_limit` through `max_execution_time`, and `ignore_user_abort`); a Reflection scan over every `Tehsmtp\` class finds exactly one static property, `Guard::$deprecationSink`; SocketPair and ServerProcess tests assert `get_resource_type()` of the socket is `'stream'`, not `'persistent stream'`.
- **I10:** golden `.eml` files (inline images with SeededRandom Messages) and golden transcripts.
- **I11:** `CapabilityEpochTest`.
- **I12:** `MemoryBoundTest` (in a child process: a 50 MB attachment, peak < 16 MB).
- **I13:** `TraceScrubTest`, including a closed-resource `writeSome` (returns `IoEvent::Error`, nothing thrown) and a deprecation inside a Guard frame under a throwing application handler.

---

## 10. Pitfalls: where each is handled
One line per pitfall, or per group sharing one handling: the pitfall, then where it is handled. P, M and G are the pitfall lists in `docs/research/protocol.md`, `message.md` and `php.md`; X came from the robust proposal, Y from the synthesis. An ID that shares its handling with another list is on that line. X14 and Y7 concerned pre-built input, and Y23 forwarded `.eml` files; neither exists any more (S8).

### 10.1 Protocol (P1–P45)
- **P1** STARTTLS stripping → §3.2, §3.3, §4.1
- **P2, G1** STARTTLS injection; plaintext buffered before crypto → §4.4
- **P3, P37** pre-TLS or cached capabilities reused → §3.4 (I11)
- **P4** no EHLO after STARTTLS, or waiting for a 220 → §4.4
- **P5** plaintext after a failed handshake → §4.3
- **P6, G3–G4, Y8** wrong `peer_name`, SNI for IPs, a `peer_name` override → §4.3 (D11)
- **P7** credentials over plaintext or unverified TLS → §5.1
- **P8, X9, Y2, Y4, Y17** credential leaks (logs, traces, a throwing write frame, closure dumps, `serialize`) → §5.3, §8.4
- **P9, X4, Y18** CR/LF/NUL, comma-list and header-name injection → §6.2, §9.6 (I3)
- **P10, G24** SMTP smuggling; bare LF → §6.1 (I5)
- **P11, Y15** dot-stuffing bugs; an empty chunk flipping `atLineStart` → §3.9, §9.4
- **P12** "." after an error mid-body → §3.9, §6.8
- **P13, X5, X11** duplicates from a short final timeout or a retried Unknown → §3.10, §8.1, §8.3
- **P14, G23** pipelining deadlock → §3.7
- **P15** pipelined reply mismatches → §3.7 (D6)
- **P16** 503s after a failed MAIL blamed on recipients → §3.7, §8.2
- **P17, G12–G13** hostile-server DoS; partial or unbounded `fgets` lines → §3.6
- **P18, Y22** server text in logs or HTML; parsers fed sanitised text → §3.6, §8.5
- **P19** lenient reply parsing → §3.6
- **P20, Y6** extensions after a HELO fallback; per-message HELO decisions → §3.3, §3.5
- **P21, P22, M51** DKIM broken by later changes; wrong SIZE → §6.1, §7
- **P23** 552 on RCPT → §3.7
- **P24, X10, Y20** recipients lost or looping after a 452 → §3.7, §3.8
- **P25** XOAUTH2 traps → §5.2, §5.3
- **P26** LOGIN prompt matching → §5.3
- **P27** NUL inside PLAIN → §2.5, §5.3
- **P28** bad EHLO names → §3.3
- **P29, X13** Implicit/STARTTLS port mix-ups → §4.2
- **P30** talking before the greeting → §3.1
- **P31, X7** persistent or shared connections; forks → §3.8, §3.11
- **P32** runtime aborts → §3.10
- **P33, G5, G8–G10, Y13** framework error handlers; TLS causes only in warnings; `@`; deprecations in I/O frames → §4.3, §8.4, §8.5 (D35)
- **P34** 20-digit SIZE overflow → §3.4
- **P35** an enhanced code overriding the basic code → §3.6
- **P36** following 251/551 → §3.7, §8.3
- **P38, Y5** opportunistic TLS called secure, or less reachable than plaintext → §4.1 (D12)
- **P39, Y21** idle close by the server; per-connection limits → §3.8 (D20)
- **P40** lower-casing local parts → §6.4
- **P41** non-strict `base64_decode` → §5.3
- **P42** boolean `send()` → §8.1
- **P43** silently skipping AUTH → §5.2
- **P44, G18** DNS outside the connect timeout → §3.10 (D11)
- **P45** a desynced reply stream → §3.6

### 10.2 Message (M1–M55)
- **M1–M3, M21** canonicalisation details → §7.2, §7.3
- **M4–M6** DKIM-Signature CRLF, refolding, `b=` position → §7.5–§7.7
- **M7–M9, G25–G26** SHA-1 default, pre-hashing, hex digests, Ed25519 in openssl → §7.6
- **M10** DNS `p=` formats → §7.9
- **M11** signing the model or before stamping; relays rewriting fields → §7.1, §7.9
- **M12** LF/CRLF changes around signing → §2.1, §6.1
- **M13** signing an 8-bit body → S1, §3.5
- **M14** oversigning List-* → §7.4
- **M15** locale-dependent `strtolower` → §2.1
- **M16** `/u` regex on bytes → §7.2
- **M17** top-down field selection → §7.4
- **M18** bad `x=`/`t=` → §7.5
- **M19** weak keys, rsa-sha1 → §7.8
- **M20** `l=` → §7.5
- **M22–M30, M55, G29–G33, Y19** encoded-word errors; PHP's encoders and `chunk_split`; no legal fold point for long names → §2.1, §6.3, §6.6
- **M31–M32** phrase quoting and escaping → §6.3
- **M33** stripping CR/LF instead of rejecting → §6.2, §6.7
- **M34–M35** Bcc or Return-Path emitted → §6.2, §6.3
- **M36** locale-built Date → §6.2
- **M37** `uniqid()` Message-ID → §6.2
- **M38** folding that adds whitespace → §6.3
- **M39** `filter_var` as truth; lower-casing → §6.4
- **M40** line-ending regex order → §2.6 (`Text::crlf`)
- **M41** 8-bit without 8BITMIME; UTF-8 headers without SMTPUTF8 → §3.5
- **M42** QP or base64 on a composite → §6.5, §6.6
- **M43** QP errors → §6.6
- **M44** unwrapped base64 → §6.6
- **M45** normalising binary; not normalising text → §6.6
- **M46** a boundary inside a part; prefix or unquoted boundaries → §6.5
- **M47** wrong nesting → §6.5
- **M48** delimiter CRLF ownership → §6.5, §6.6
- **M49** RFC 2231 errors → §6.6
- **M50** an `.eml` as base64 `message/rfc822` → §6.6
- **M52, G36** `text=auto`/`autocrlf` rewriting fixtures → §9.3, §11
- **M53** needless SMTPUTF8 → §3.5
- **M54** IDN errors → §6.4

### 10.3 PHP runtime (G1–G40; the rest are on P and M lines above)
- **G2** handshake bounded by the connect timeout → §3.10 (D22, K3)
- **G6** crypto constant aliases → §4.3
- **G7, X12** Windows store, stale `openssl.cafile`; `caFile` replacing the store → §4.3, README
- **G11** the first write after a close succeeds → §3.7
- **G14** misleading write-timeout errno → §2.2
- **G15** unreliable `feof` → §3.6
- **G16** Windows `localhost` tries ::1 first → §9.3
- **G17** WinSock errno, localised errstr → §8.3
- **G19** short reads → §3.9, §6.6
- **G20** Windows `max_execution_time` → §3.10
- **G21** `stream_select` on pipes on Windows → §9.3
- **G22** RST on close with unread data → §3.11
- **G27** Windows OpenSSL `'config'`; stale errors → §9.3
- **G28** `random_bytes` exception class differs by version → §2.1, §2.4, §6.2
- **G34, Y1, Y14** forward class chains; hoisting breaks an early-return guard → §2.1, §9.1 (V1, V4)
- **G35** `strict_types` doesn't bind callers → §2.5, §6.2
- **G37** `gethostname()` is not an FQDN → §3.3
- **G38** 8.3-only dev box → §2.1, §9.1, §9.5
- **G39** `assert()` compiled out → §2.1, §9.1
- **G40** unwritable temp directory → the Mailer's `spoolDir` (§2.5, §6.8)

### 10.4 Robust proposal (X) and synthesis (Y), not covered above
- **X1, X2, Y11** a TLS 1.3 ticket makes the socket readable; select can't see OpenSSL's buffer; 8 KiB reads strand a record → §3.6, §4.4 (K1, K2)
- **X3** readonly + clone on 8.1 → §2.1
- **X6** terminator merged into the last chunk → §3.7 (D21)
- **X8, Y16** spool hygiene; the unsigned `Rendered` deleting a shared spool → §6.8 (D32)
- **X15** re-entrancy → §3.8
- **Y3** bind-time TypeError leaks on 8.1 → §8.4
- **Y9** `peer_fingerprint` holds one value → §4.3 (D23)
- **Y10** cloned templates share CIDs → §6.2
- **Y12** RCPTMAX known only after EHLO → §3.5

---

## 11. Repo layout and build order

```
src/             ← the ONLY shipped code: tehsmtp.php (entry + core), Message.php, Dkim.php, Protocol.php, Mailer.php (§2.1)
README.md        see the list below
.gitattributes   * text=auto  *.php text eol=lf  *.md text eol=lf  tests/fixtures/** -text  *.eml -text  *.pem -text
.editorconfig  .gitignore (tests/.tmp/)
docs/            DESIGN.md (this document)  research/{protocol,message,php}.md
examples/        01-simple 02-html-attachments 03-gmail-xoauth2 04-dkim (also prints dnsRecord()) 05-batch
                 06-local-dev-relay   (.php; 01–05 are §1 a–e)
tests/           §9.2
```
**README.md** holds: the quick start (§1 a–e and the local relay); the option table; the `send()` contract; the extension matrix; runtime notes (Windows `max_execution_time`, fork, DNS not bounded, the Unknown outcome, one bundled copy and `Mailer::VERSION`); TLS notes (`caFile`/`caPath` replace the platform store; `details['tlsDiagnostics']`; the §4.3 order for relaxing in development; Opportunistic is encryption without authentication, with no protection against an attacker in the middle); AUTH notes (credentials are sent as the given bytes, with no SASLprep or NFC); an IDN note (supply NFC input when intl is missing); DKIM caveats (relays that rewrite Message-ID or Sender, or append footers, break signatures); "HTML-escape any server text you display"; the `sys_temp_dir` or `spoolDir` requirement on hosts with an unwritable temp directory; and a **Security** section (threat model, invariants, insecure opt-ins, the 8.1 trace caveat, how to report issues).

**Examples** run against `tests/support/fakeserver.php` through environment overrides: `TEHSMTP_EXAMPLE_HOST`, `_PORT`, `_TLS` and `_CAFILE` for the target; `_USER`, `_PASSWORD` and `_TOKEN` for AUTH (default: the fake server's test accounts); `_DKIM_KEY` and `_DKIM_ED25519` (default: the test keys in `tests/fixtures/dkim`). Example 04 signs RSA-only when ext-sodium is missing.

**Extension matrix** (also in the file header)

| Extension | Status |
|---|---|
| core, standard, pcre, hash, json, date, SPL, random_bytes | always present |
| openssl | TLS modes, rsa-sha256, pins, `verifyPeer`. Without it: only `Tls::None`, and `Dkim::rsa` throws |
| sodium | ed25519-sha256; `sodium_memzero` in `Secret::wipe()` (else overwrite) |
| intl | UTS #46 IDNA. Without it: the Punycode fallback |
| fileinfo | MIME sniffing for paths |
| Zend OPcache | not needed; supported (the guard is verified with it on, V4) |
| mbstring, iconv, ctype, filter | never required |

**Milestones** (R0–R6). Every milestone exits with the suite green; the ones that complete a public feature also run its examples against the fake server.

| # | Milestone | Deliverables | Exit criteria |
|---|---|---|---|
| R0 | Skeleton and spikes | `.gitattributes`; the skeleton file (guard block, interfaces, enums, exceptions, `Secret`); the runner (strict handler, deprecation sink, per-test checks, `--filter`, `--bless`, `Child`); FixedClock, SeededRandom; DoubleIncludeTest; SyntaxFloorTest; GlobalStateTest; spikes K1–K3 | suite green; spike results recorded as V8–V10, and the design changed where a spike says so |
| R1 | Message side | `Text`, `Encoder`, `Idna`, `Guard`, `SystemClock`, `SystemRandom`, `Address`, `Message` (RandomSource), `Renderer`, `Rendered`, `Spool`, `toString()` | suite green |
| R2 | **Plaintext protocol through the facade: first usable release (0.1)** | `Reply`, `Capabilities`, `Wire`, `DotStuffer`, `Session`, `Result`, `RecipientResult`, the runtime exceptions, `Mailer::send` over `Tls::None`; `StreamByteStream`, `StreamConnector`, `Timeouts`; `ScriptedStream`, `ScriptedConnector`, `SocketPair`; `FakeSmtpServer` (basic profiles), `ServerProcess` + `fakeserver.php` | suite green; example 06 runs against the fake server |
| R3 | TLS and AUTH | Implicit, StartTls, Opportunistic; context and allowlist; pins; `verifyPeer`; injection guard; diagnostics; port check; `Sasl` (PLAIN, LOGIN, XOAUTH2 with the JSON step, refresh and three IR modes); the gate; provider-failure rules; redaction; `CertFactory`; the fake server's AUTH accounts | suite green; examples 01 (STARTTLS + PLAIN) and 03 run against the fake server |
| R4 | Extensions and batches | preflight (SIZE, 8BITMIME, SMTPUTF8, DSN, ORCPT, MAIL budget); pipelined groups; chunking; carry-over; allOrNothing; reuse check; reconnect (including the per-connection limit); RCPTMAX, MAILMAX; the limit profiles | suite green; examples 02 and 05 run against the fake server |
| R5 | DKIM | `Dkim`, `DkimCanon`, key loading, header-list validation, RFC 8058 check, self-verify, `signTemplate`, DNS helper; `DkimVerifier` | suite green; example 04 runs against the fake server |
| R6 | Release 1.0.0 | README; opt-in live tests; a top-to-bottom read of the shipped file against the §2.1 conventions; DoubleIncludeTest asserts 45 declarations; the suite on 8.1 if a binary is available (recommended) | suite green; all six examples run against the fake server; tag 1.0.0 |

**Spikes (R0; K1–K3).** Only questions whose answer could change the design; the opcache guard is already verified (V4), and the 8.1 name format and the old-OpenSSL mask are handled by rule (§5.1, §4.3).
- **K1: unbuffered TLS reads.** With `stream_set_read_buffer($s, 0)` set before `enable_crypto`, is it still in effect afterwards, and does one `fread($s, 32768)` return short yet drain a whole 16 KiB TLS record, so nothing is stranded inside OpenSSL where `stream_select` can't see it? If not, `Wire`'s read loop and the quiescence checks change (§3.6, §4.4, Y11).
- **K2: probes on TLS streams.** After a TLS 1.3 handshake, does a NewSessionTicket make `pollReadable()` true while `readSome(64, PROBE)` returns Timeout (neither bytes nor EOF), and how do `feof` and a server-side close look on a TLS stream? If not, the drain and probe rules change (§3.6, §4.4, X1/X2).
- **K3: STARTTLS handshake budget.** Is `stream_socket_enable_crypto` on a `tcp://` stream bounded by the connect timeout, as the implicit handshake is (G2)? If not, D22's v1.x alternative is needed now.

---

## Decisions log

**Resolved decisions** (the user's final answers to the earlier open questions, plus the lean rewrite):
1. **License: none.** No license file, header or README section.
2. **Composer: none.** The `src/` folder is the only distribution.
3. **Built messages stay strictly 7-bit** (S1, D5). No 8-bit opt-in.
4. **No failover.** Exactly one SMTP server per `Mailer` (D19).
5. **UTF-8-only input API** (D27).
6. **No pre-built-message API and no forwarding** (the former sendRaw and the forwarding API): every message is built through `Message` and `send()` (S8). D16, D17 and D36 are withdrawn and their numbers not reused.
7. **Lean process** (D37): every feature and correctness decision kept; process scaffolding dropped.
8. **Packaging: five files in `src/`** (the user allowed up to about six): `tehsmtp.php` (entry + core), `Message.php`, `Dkim.php`, `Protocol.php`, `Mailer.php` (§2.1). Wherever this document says "the shipped file", read "the five files in `src/`": DoubleIncludeTest includes the entry point and copies the whole folder; SyntaxFloorTest and the forbidden-call review cover every file in `src/`.

Each entry: the decision, why, and (where not obvious) what was rejected. Entries marked *Deviation* depart from a research item on purpose.

- **D1** The simplicity proposal's API as the base, the robust proposal's security model grafted on, the layered proposal's fakes and oracles: the easiest API, the most attack surface closed, the strongest test tooling. *Rejected:* the robust proposal as the base (~110 declarations, facade last); the layered one (truncated, `fgets` defect).
- **D2** A flat `Mailer` with named arguments: a 4-line happy path, options discoverable in the IDE. *Rejected:* a `Config::with*()` builder; a 19-field options object.
- **D3** Two sibling runtime exceptions plus Reason, Outcome and Scope enums: few classes, and a generic retry catch can't re-send Unknown (§2.3). *Rejected:* deep trees that put Unknown or TlsVerify under Transport.
- **D4** Return iff ≥ 1 Success and 0 Unknown, so Unknown can't be ignored, even in multi-chunk sends (§8.1).
- **D5** Built messages 7-bit-safe except raw UTF-8 local parts, rendered and signed once before connecting (S1): server-independent, DKIM-safe, SIZE known early.
- **D6** DATA never pipelined: removes the 354-after-all-rejected case and allOrNothing special cases, at the cost of one round trip.
- **D7** `fread` into an own buffer with an absolute monotonic deadline, because `fgets` re-arms its timeout (§3.6).
- **D8** A `ByteStream` seam below `Wire`, so scripted tests exercise the real caps and deadlines.
- **D9** A string argument = one mailbox; blocks recipient smuggling from web forms (§6.2).
- **D10** `Secret`, scrub-then-validate and non-throwing I/O primitives, because 8.1 traces otherwise leak credentials and `#[\SensitiveParameter]` is a no-op there (§8.4; V2, V3).
- **D11** `host` verified, `connectAddress` dialled, no `peer_name` override (§4.3; research item 88). *Deviation:* DNS is not bounded by the connect timeout (P44); `connectAddress` is the workaround. *Rejected:* a `peerName` knob; `dangerouslyVerifyAs`.
- **D12** Opportunistic = RFC 7435 unauthenticated encryption with credentials refused (§4.1): a self-signed port-25 relay shouldn't be less reachable than a plaintext one, and passwords must never depend on a strippable mode.
- **D13** `PlaintextAuth` enum with loopback judged from the peer IP (§5.1), since names such as `localhost` can resolve anywhere.
- **D14** Port/mode check with `allowUnusualPort` (§4.2): catches 5-minute hangs without blocking unusual deployments.
- **D15** No SASLprep and no NFC: the same bytes on every host; the caller normalises if needed (§5.2). *Deviation* from the SASLprep advice. *Rejected:* conditional, intl-dependent NFC.
- **D18** allOrNothing never chunks, and a limit reply fails the whole send: atomicity exists only within one transaction (§3.5, §3.8).
- **D19** One SMTP server per `Mailer`, no failover; a caller who wants another server creates another `Mailer` (Resolved decision 4). Keeps "no automatic retries" simple.
- **D20** One reconnect per send, only before this transaction's MAIL got 250 (§3.8): nothing can have been committed, and a batch must not keep hitting a spent session (research item 204). *Rejected:* broader stale retries; the per-connection 4yz as an ordinary Transient.
- **D21** The terminator is written separately and a failure there is Unknown: it is unclear whether the "." left the machine (§3.7).
- **D22** Handshake budget = `Timeouts->connect`, with a synchronous connect (G2; K3 checks STARTTLS); async connect is unreliable on Windows, and it is one knob fewer. *Deviation* from research item 82 (a separate handshake timeout). *v1.x candidate:* a non-blocking handshake in a `stream_select` loop with its own `Timeouts->handshake`.
- **D23** Pins checked by the library after the handshake, allowing several pins and SPKI pins for rotation (§4.3).
- **D24** Warnings are strings `code: message`: machine-readable without a large enum.
- **D25** CIDs `@cid.invalid` from the Message's own RandomSource, regenerated and rewritten on clone (§6.2): no ordering dependency on `from()`, reproducible (I10); the Mailer's RNG does not exist at `embed()` time.
- **D26** Every declaration inside one `if (!\class_exists(SmtpException::class, false)) { … }` block, with no early `return` (§2.1; V1, V4). *Rejected:* an early-return guard (fatal under opcache on re-include).
- **D27** UTF-8-only input API: no mbstring or iconv dependency; deterministic (Resolved decision 5).
- **D28** DSN not offered → drop the parameters with a warning, as RFC 3461 relays do; `strictDsn` fails instead (§3.4).
- **D29** HELO fallback only on EHLO 500/502, in every epoch; HELO carries the connection's identity, even an address literal (§3.3): one testable rule; a post-TLS 503/530/554 is a real rejection; a literal avoids leaking or inventing a name, and most servers accept it. *Deviation:* HELO grammar forbids literals. *Rejected:* any post-TLS 5yz except 421 (research item 80 permits it).
- **D30** `verifyPeer` is refuse-only (§4.3): the MTA-STS/DANE hook without weakening the AUTH gate (research item 222).
- **D31** `Secret` storage in a closure over an anonymous holder, placeholder serialisation, poisoned unserialisation, extended to every trace-argument class (§8.4; V5, V7). *Rejected:* `__debugInfo` only; a bare closure (leaks through the cast); a throwing `__serialize`; a `php://memory` resource.
- **D32** A refcounted `Spool` shared by `withPrepended`, closed explicitly in `finally` (§6.8): the unsigned `Rendered` must not delete the signed one's body. *Rejected:* a destructor on `Rendered`; an owner flag.
- **D33** A `scope` enum and a redacted `command` on both runtime exceptions (§8.3; research item 214).
- **D34** `authInitialResponse: 'auto' | 'always' | 'never'` (§5.3; research item 122). *Deviation:* `'always'` beyond 512 octets leaves RFC 4954 §4, as an explicit, warned opt-in.
- **D35** `Guard` captures deprecations separately, and the test sink is the one static property (§8.5; Y13): application handlers never run inside a frame holding revealed bytes, yet our own deprecations still fail the suite.
- **D37** Lean process: the §2.1 conventions with one convention check (SyntaxFloorTest) besides the invariant tests (the R6 release added the forbidden-call and Guard-frame scans and the README check, §2.1); no requirement gate or waiver file (deviations are marked here); tests on any installed PHP ≥ 8.1, with 8.1 recommended before release; a minimal runner; README-only docs. 8.2+ syntax and 8.2+ symbols are the slips a suite on a newer PHP cannot see. *Rejected:* a lint for every rule; a per-requirement release gate; a dual-version matrix; per-topic docs.

---

## Open questions

None. Every earlier question is settled (Resolved decisions, above), and the rewrite surfaced no new product decision.
