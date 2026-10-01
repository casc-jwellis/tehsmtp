# tehsmtp

A pure-PHP SMTP client. One folder, five files, no dependencies, PHP 8.1 or newer.

It builds the message (MIME, UTF-8 subjects and names, inline images, attachments streamed from disk),
signs it with DKIM if you ask, and sends it over a connection it manages for you: STARTTLS or implicit
TLS with the certificate and the host name verified, AUTH (PLAIN, LOGIN, XOAUTH2), pipelining, the
`LIMITS` extension, reconnects. Every recipient gets a result of its own, and a message that may have
been delivered is never reported as a plain failure, so a retry loop cannot send it twice.

- [Install](#install)
- [Quick start](#quick-start)
- [Options](#options)
- [send(): the contract](#send-the-contract)
- [Building messages](#building-messages)
- [PHP extensions](#php-extensions)
- [Runtime notes](#runtime-notes)
- [TLS](#tls) · [AUTH](#auth) · [International names](#international-names) · [DKIM](#dkim)
- [Logging, warnings and server text](#logging-warnings-and-server-text)
- [Tests and examples](#tests-and-examples)
- [Security](#security)

## Install

There is no package to install. Copy the `src/` folder into your project and load the entry point:

```php
require_once 'src/tehsmtp.php';
```

The entry point loads the other four files from its own folder. Loading it a second time, through
another path or from a second copy of the folder, does nothing, so a library that bundles its own copy
cannot break yours. If two different versions are bundled, the first one loaded wins; `Mailer::VERSION`
tells you which. Keep a single copy.

Requirements: PHP 8.1 or newer, and `ext-openssl` for anything but plaintext (see
[PHP extensions](#php-extensions)). Nothing else is needed, at runtime or to run the tests.

## Quick start

Each section below is adapted from a program in [`examples/`](examples/) (without the few lines that let
the test suite point it at a fake server). The suite runs every one of them against that server and checks
the messages it receives, so they stay true. Run them with `php examples/01-simple.php` and so on; they
expect the credentials in the environment, as the first lines of each file say.

### A simple text email (`01-simple.php`)

```php
require_once __DIR__ . '/src/tehsmtp.php';
use Tehsmtp\{Mailer, Message};

$mailer = new Mailer('smtp.example.com', username: 'me@example.com', password: getenv('SMTP_PASSWORD') ?: null);
$result = $mailer->send((new Message)
    ->from('Me <me@example.com>')
    ->to('you@example.org')                 // a string is exactly ONE mailbox
    ->subject('Hello')
    ->text("Hi!\nBye."));                   // LF is fine; normalised to CRLF when rendered
echo $result->messageId;
```

Defaults: port 587 with STARTTLS, which is **required** (if the server does not offer it, nothing is
sent); the certificate chain and the name `smtp.example.com` are verified; AUTH is automatic (PLAIN,
else LOGIN) and only happens over verified TLS; one connection, opened when needed, closed by `close()`
or, at the latest, when the `Mailer` is destroyed.

### A local development relay (`06-local-dev-relay.php`)

For Mailpit, MailHog or smtp4dev:

```php
use Tehsmtp\{Mailer, Tls};

$mailer = new Mailer('127.0.0.1', port: 1025, tls: Tls::None);
```

If the relay wants AUTH, add `plaintextAuth: PlaintextAuth::LoopbackOnly`. Credentials then go out in
plaintext only when the **connected peer address** is `127.0.0.0/8` or `::1`. It is judged by the IP the
connection really has, never by the host name (a name like `localhost` can resolve anywhere).

### HTML, attachments and an inline image (`02-html-attachments.php`)

```php
use Tehsmtp\{Mailer, Message, Address};

$msg = (new Message)                                       // new Message(random: $rng) for reproducible CIDs
    ->from('Shop <orders@shop.example>')
    ->to('Ann Lee <ann@example.org>', 'bob@example.net')   // variadic; each string = one mailbox
    ->cc(...Address::parseList($trustedHeaderValue))       // lists ONLY through the explicit parser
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
foreach ($result->warnings as $w)   { error_log($w); }     // e.g. "cid-unreferenced: ..."
```

### XOAUTH2 through Gmail (`03-gmail-xoauth2.php`)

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

Setting `oauthToken` selects XOAUTH2. The library never contacts an OAuth server: it calls your closure at
every AUTH with `false`, and once more with `true` after the server answers with a JSON status 401. If the
closure throws, the send fails with `Reason::Auth` and nothing was sent. `authInitialResponse` is `'auto'`
(one step while `AUTH XOAUTH2 <token>` fits in 512 octets, else two, as Microsoft-size tokens need),
`'never'` or `'always'`.

### DKIM-signed (`04-dkim.php`)

```php
use Tehsmtp\{Mailer, Dkim};

$rsa = Dkim::rsa('example.com', 's2026', 'file:///etc/dkim/s2026.pem');           // rsa-sha256, relaxed/relaxed
$ed  = Dkim::ed25519('example.com', 'ed2026', getenv('DKIM_ED25519_SEED_B64'));   // needs ext-sodium
$mailer = new Mailer('smtp.example.com', username: 'me@example.com', password: $pw, dkim: [$ed, $rsa]);
$mailer->send($msg);                    // render, encode, sign, self-verify, SIZE, dot-stuff, send

echo $rsa->dnsRecord();                 // s2026._domainkey.example.com. IN TXT ( "v=DKIM1; k=rsa; p=MIIB..." "..." )
```

### Several messages on one connection (`05-batch.php`)

```php
use Tehsmtp\{Mailer, Message, SmtpException, DeliveryUnknownException};

$mailer   = new Mailer('smtp.example.com', username: 'news@example.com', password: $pw,
                       logger: fn (string $line) => error_log($line));   // already redacted and sanitised
$mailer->connect();                                                       // optional: fail fast on TLS or AUTH
$template = (new Message)->from('News <news@example.com>')->subject('September news');

foreach ($subscribers as $s) {
    $msg = (clone $template)->to($s['email'])->html(page($s))->text(plain($s));  // new Date, Message-ID, CIDs
    try {
        $r = $mailer->send($msg);                     // reused session: probe, RSET after idle, reconnect
        markSent($s, $r->messageId);
    } catch (DeliveryUnknownException $e) {           // timeout or EOF after "." - POSSIBLY delivered
        markNeedsReview($s, $e->result);              // never re-send automatically
    } catch (SmtpException $e) {                      // can never be Unknown
        $e->isTransient() ? requeueLater($s) : markBounced($s, (string) $e->reply);
    }
}
$mailer->close();                                     // QUIT, then 221; never throws
```

## Options

`new Mailer($host, ...)` takes a flat list of named arguments, all validated when the object is built: a
bad setting is a `ConfigException` at construction, never a surprise in the middle of a send.

| Option | Default | Meaning |
|---|---|---|
| **Connection** | | |
| `host` | (required) | The server name. It is **verified against the certificate** and dialled, unless `connectAddress` is given. A name, or an IPv4 or IPv6 address (brackets optional). |
| `port` | `null` | `null` takes the mode's port: 587 (`StartTls`), 465 (`Implicit`), 25 (`None`, `Opportunistic`). |
| `tls` | `null` | `Tls::StartTls`, `Tls::Implicit`, `Tls::Opportunistic` or `Tls::None`. `null` means `Implicit` on port 465 and `StartTls` otherwise. The mode is never guessed from how the server behaves. |
| `connectAddress` | `null` | Dial this IP or name instead, still verifying `host`. The workaround for tunnels, for DNS you do not trust, and for DNS that blocks (see [Runtime notes](#runtime-notes)). |
| `bindTo` | `null` | The local source address, `"192.0.2.10:0"` or `"[2001:db8::10]:0"`. |
| `allowUnusualPort` | `false` | Overrides the port and mode check: `StartTls`, `None` or `Opportunistic` on 465, or `Implicit` on 25 or 587, are refused because they hang until a timeout. |
| `helo` | `null` | The EHLO identity. Default: this machine's host name if it is a dotted name, else an address literal of the local IP. Never `localhost`. |
| **TLS** | | |
| `caFile`, `caPath` | `null` | Trusted CAs. They **replace** the platform store; see [TLS](#tls). |
| `pins` | `[]` | Accepted server certificates: 64 hex digits (SHA-256 of the certificate) or `"sha256/<base64>"` (SHA-256 of the public key). Several may be listed, for rotation. |
| `verifyPeer` | `null` | `fn (array $chainPem, string $host, array $tlsInfo): bool`, called after the handshake; it can only refuse. The place for a DANE or MTA-STS check. |
| `tlsMin` | `'1.2'` | `'1.2'`, `'1.3'`, or `'1.1'` and `'1.0'` (legacy opt-in, warns). |
| `sslOptions` | `[]` | Allowlist only: `security_level`, `verify_depth`, `ciphers`, `capture_peer_cert_chain`, `local_cert`, `local_pk`. Anything else is a `ConfigException`. |
| `insecureSkipVerify` | `false` | Turn certificate verification off. Loud on purpose; AUTH stays blocked unless the next option is set too. |
| `insecureAuthOverUnverifiedTls` | `false` | Allow AUTH on a TLS session that was not verified. |
| **AUTH** | | |
| `username` | `null` | Required with a credential. |
| `password` | `null` | A string or a `Secret`. PLAIN, else LOGIN. |
| `oauthToken` | `null` | A string, a `Secret`, or `fn (bool $forceRefresh): string`. Selects XOAUTH2. |
| `authMethod` | `null` | Force `AuthMethod::Plain`, `Login` or `XOAuth2`. `null` picks XOAUTH2 > PLAIN > LOGIN among what the server offers. |
| `authInitialResponse` | `'auto'` | `'auto'`, `'always'` or `'never'`: whether the credential rides on the `AUTH` line. |
| `plaintextAuth` | `PlaintextAuth::Never` | `LoopbackOnly` (credentials in plaintext to a connected loopback peer) or `DangerouslyAllowAny`. |
| **Messages** | | |
| `dkim` | `[]` | One `Dkim` signer or a list; the first ends up on top. |
| `utcDates` | `false` | Write `Date` in `+0000`, which hides the server's time zone. |
| `idDomain` | `null` | The right-hand side of `Message-ID`. Default: the From domain. |
| `spoolDir`, `spoolMemory` | `null`, `2097152` | Where the rendered message waits while it is signed and sent: memory up to `spoolMemory` bytes, then a file in `spoolDir` (default: the system temp directory). See [Runtime notes](#runtime-notes). |
| **Delivery** | | |
| `timeouts` | `new Timeouts()` | Per-stage limits in seconds; see [Runtime notes](#runtime-notes). `Timeouts::interactive()` for a web request. |
| `maxRecipients` | `100` | Recipients per transaction. More are sent in further transactions on the same connection. |
| `pipelining` | `true` | Send MAIL and RCPT in groups when the server allows it. The outcome never depends on it. |
| `allOrNothing` | `false` | One transaction, and a refused recipient fails the whole send. It never splits a message into chunks: more recipients than `maxRecipients` (or than the server's `RCPTMAX`) is an error. |
| `strictDsn` | `false` | Fail, instead of dropping the parameters with a warning, when you ask for DSN and the server does not offer it. |
| **Observability and seams** | | |
| `logger` | `null` | `fn (string $line): void`, receiving the protocol lines, already redacted and sanitised. |
| `clock`, `random`, `connector` | system | Injected for deterministic tests: `Clock`, `RandomSource` and `Connector` interfaces. |

Methods: `send()`, `connect()` (open, TLS and AUTH now, to fail fast; returns `info()`), `ping()` (NOOP),
`close()` (QUIT; idempotent; never throws), `info()` (host, port, mode, server, capabilities, TLS, AUTH
mechanism, local address).

## send(): the contract

```text
send(Message $message, string|Address|null $from = null, ?array $to = null,
     array $notify = [], ?string $ret = null, ?string $envid = null): Result
```

`$from` overrides the reverse path (`'<>'` is the null sender); `$to` overrides the envelope recipients
(each entry is one mailbox); `$notify`, `$ret` and `$envid` are DSN parameters (RFC 3461), used only if
the server offers DSN.

`send()` either returns or throws. There is no boolean:

| Situation | What happens |
|---|---|
| Invalid input or configuration: no From, no recipients, a bad address | `MessageException` or `ConfigException`, before any I/O |
| Misuse: a fork, a call back into the `Mailer` from inside the logger, the `oauthToken` provider or `verifyPeer`, a cloned or unserialized `Mailer` | `UsageException` |
| **Any recipient is Unknown**: the connection died or timed out after the message's final `.` | **`DeliveryUnknownException`**, with the full `Result` |
| At least one recipient succeeded, none is Unknown | returns the `Result`; check `rejected()` and `deferred()` |
| Otherwise | `SmtpException`, with `result` attached once RCPT was reached |

`DeliveryUnknownException` is a **sibling** of `SmtpException`, not a subclass, so `catch (SmtpException)`
can never catch it by accident and a generic retry loop cannot send the message twice. Retry Transient
failures later; fix the configuration or the data for Permanent ones; decide about Unknown ones by hand.

The `Result` has one `RecipientResult` per envelope recipient (`address`, `outcome`: Success, Transient,
Permanent or Unknown; the deciding `reply`; the `transaction` index), the final reply of each
transaction (often holding the queue ID), `warnings`, `tls`, the `size` that was declared, and the
`messageId`. `ok()`, `accepted()`, `rejected()`, `deferred()`, `unknown()` and `for($address)` slice it.

An `SmtpException` tells what happened in data, not in the message text: `reason` (`Connect`, `Timeout`,
`ConnectionLost`, `Tls`, `TlsVerify`, `Injection`, `Protocol`, `Rejected`, `Recipients`, `Auth`,
`Capability`, `TooLarge`, `Local`), `outcome`, `stage`, `scope`, the redacted `command`, the `reply`,
`retrySafe` (Transient and nothing was committed), `details` and the last 50 redacted `transcript` lines.

What the library retries by itself, and nothing else: one new connection per `send()`, only before
anything was committed (the server hung up or said 421 before MAIL got 250, or the per-connection limit);
the 452 carry-over of recipients onto the next transaction; one XOAUTH2 token refresh after a 401; and
the HELO fallback. A message that got a negative answer is never re-sent, and there is no second server.

## Building messages

- **A string is exactly one mailbox.** `to("a@x, b@y")` is an error, not two recipients, which keeps a
  form field from smuggling recipients. Lists of mailboxes come only from `Address::parseList()`.
- **Everything is UTF-8 and built 7-bit-safe.** Text is quoted-printable or base64, headers use RFC 2047,
  file names RFC 2231, domains are Punycode. The one exception is a non-ASCII local part, which RFC 6532
  allows only as raw UTF-8: the server must offer SMTPUTF8 and 8BITMIME, or the send fails before MAIL.
  The message is rendered, signed and sized once, before connecting, so `SIZE` is exact and DKIM survives.
- **Headers** you add with `header()` are unstructured and validated (no CR, LF or NUL; a header name
  is one field name and cannot smuggle another); `rawHeader()` takes a pre-folded ASCII value.
  `listUnsubscribe(['mailto:...', 'https://...'], oneClick: true)` adds RFC 2369 and RFC 8058 headers.
  `Bcc` never appears in the message; `Date` and `Message-ID` are stamped when it is sent.
- **Files** given to `attach()` and `embed()` are read while rendering, in chunks, and never held whole:
  memory stays near the largest text part plus the spool threshold, however big the attachment.
- **Cloning** a `Message` gives the copy a new Date, Message-ID and Content-IDs, and rewrites the HTML to
  match, so a template can be reused per recipient. `toString()` renders a `.eml` without sending.
- There is no API for pre-built bytes and none for forwarding other messages. An `.eml` file given to
  `attach()` travels as an ordinary base64 attachment.

## PHP extensions

| Extension | Status |
|---|---|
| core, standard, pcre, hash, json, date, SPL, `random_bytes` | always present |
| openssl | TLS modes, `rsa-sha256`, pins, `verifyPeer`. Without it only `Tls::None` works, and `Dkim::rsa` throws |
| sodium | `ed25519-sha256`; `sodium_memzero` in `Secret::wipe()` (else the value is overwritten) |
| intl | UTS #46 IDNA. Without it: a Punycode fallback (see [International names](#international-names)) |
| fileinfo | MIME type detection for `attach()` paths; the extension map is the fallback |
| Zend OPcache | not needed; supported |
| mbstring, iconv, ctype, filter | never required |

## Runtime notes

- **Timeouts.** Every reply has an absolute deadline: a server that trickles a byte at a time cannot
  stretch it. `new Timeouts(connect: 30, greeting: 300, command: 300, data: 120, block: 180, final: 600,
  quit: 10, bodyTotal: null, idleProbe: 30, maxIdle: 240)`, all in seconds: `connect` bounds the TCP
  connection **and** each TLS handshake (so connect plus handshake can take up to twice that), `greeting`
  the server's greeting, `command` each reply to EHLO, AUTH, MAIL, RCPT and the rest, `data` the `354`
  after DATA, `block` each 16 KiB slice of the body (progress-based, as RFC 5321 asks), `final` the reply
  after the closing `.`, `quit` the 221, `bodyTotal` an optional limit on the whole body transfer. The long
  defaults follow RFC 5321; for a web request use `Timeouts::interactive()` (10, 30, 30, 30, 60, 120, 5),
  and remember that a short `final` means more messages reported Unknown.
- **The Unknown outcome.** A timeout, EOF or protocol error after the final `.` leaves it unknowable whether
  the server kept the message. The library never re-sends it. In a web request, a client that disconnects
  between the `.` and the final reply can abort the script at exactly that point; the library does not
  call `ignore_user_abort()` or `set_time_limit()` (it never changes global state), so set those yourself
  if it matters.
- **Windows.** PHP's `max_execution_time` is wall-clock time there and keeps counting during network
  waits; raise it for long sends. `localhost` is tried as `::1` first, which can cost about two seconds:
  use `127.0.0.1`.
- **DNS is not bounded.** PHP resolves host names inside `stream_socket_client()`, outside the connect
  timeout. If that matters, resolve the name yourself (or cache it) and pass the address as
  `connectAddress`: the certificate is still verified against `host`.
- **Forks.** Call `$mailer->close()` before `pcntl_fork()`, or create `Mailer`s after forking. A child
  that uses its parent's connection gets a `UsageException`, but a child that merely frees an inherited
  TLS resource can still disturb the shared socket.
- **One server per `Mailer`**, and no failover. Create another `Mailer` for another server.
- **Temporary files.** The rendered message waits in memory while it is signed, counted and sent; once it
  is larger than `spoolMemory` (2 MiB) the rest goes to a temporary file. Without `spoolDir` that is
  PHP's own temporary file area, the system temp directory (`sys_temp_dir` in `php.ini`, or what the
  platform provides); with `spoolDir` it is a file in that directory. On a host where the temp
  directory is not writable, set `sys_temp_dir` or give a writable `spoolDir`, or large messages fail
  with `Reason::Local`. The file is removed after every send, successful or not.
- **Pipelining** groups MAIL and the RCPTs in writes of at most 4000 bytes; DATA is never pipelined.
  Set `pipelining: false` for a server that pipelines badly. The outcome is the same either way.
- **Limits** the server announces (`SIZE`, and `LIMITS` RCPTMAX and MAILMAX from RFC 9422) are obeyed: a
  message over the size limit fails before MAIL with `Reason::TooLarge`, recipients are chunked, and a
  new connection is opened after MAILMAX transactions.
- **Reuse.** A connection idle longer than `maxIdle` (240 s) is closed and replaced; one idle longer than
  `idleProbe` (30 s) must answer RSET before it is reused. A `Mailer` must not be used from two places
  at once: a `send()` from inside the logger is a `UsageException`.

## TLS

- **Modes.** `StartTls` (the default) requires STARTTLS and fails closed if it is not offered, so a
  man in the middle cannot strip it. `Implicit` starts TLS before the greeting (port 465).
  `Opportunistic` is for port-25 relaying: it encrypts when STARTTLS is offered and **does not verify
  the certificate**, so it protects against passive eavesdroppers only, never against an attacker in
  the middle; it never sends credentials. `None` is plaintext.
- **Verification.** The chain and the name are checked against the platform trust store, with the name
  always `host`. SNI is sent for names and never for IP literals.
- **`caFile` and `caPath` replace the platform store**: the server chain must lead to a CA in them. On
  Windows PHP uses the system store when neither is set; elsewhere OpenSSL's compiled-in paths. A stale
  `openssl.cafile` in `php.ini`, a container without `ca-certificates`, or an intercepting proxy or
  antivirus that re-signs certificates all surface as a failed verification. On `Reason::TlsVerify`,
  `$e->details['tlsDiagnostics']` lists the CA file and path in use, the `php.ini` values, OpenSSL's
  default file and whether it exists, with hints. The library never falls back to `verify_peer=false`.
- **Relaxing for development**, in order of preference: (1) `caFile: 'dev-ca.pem'`: still verified, AUTH
  allowed; (2) `connectAddress: '10.0.0.5'` with `host: 'mail.internal'`, for tunnels and IP addresses;
  (3) `pins` on top of either; (4) `insecureSkipVerify: true`, plus `insecureAuthOverUnverifiedTls: true`
  if AUTH is needed, both loud (`tls-unauthenticated` on every `Result`); (5) `Tls::None` with
  `plaintextAuth: PlaintextAuth::LoopbackOnly` for a local relay.
- **Pins and `verifyPeer`** are checked right after the handshake, before the EHLO that follows it (under
  implicit TLS: before the greeting is read), so nothing further is said to a server that fails them. A
  pin or `verifyPeer` refusal is `Reason::TlsVerify`, Permanent, and never retried with weaker settings.
  `verifyPeer` only refuses: a hook that returns `true` does not make an unverified session trusted and
  never opens the AUTH gate. A hook that calls back into the `Mailer` is misuse, not a verdict on the
  certificate: it gets a `UsageException`, after the connection is closed.
- **STARTTLS injection.** Bytes that arrive between the server's `220 Ready to start TLS` and the
  handshake (CVE-2011-0411) are refused with `Reason::Injection` before any handshake; nothing received
  in plaintext is ever read as if it came over TLS.

## AUTH

- Mechanisms are tried in the order XOAUTH2 > PLAIN > LOGIN among those the server offers after TLS.
  A `535` is final: the same credentials are never tried again with another mechanism (lockout risk).
  A `504` or `534` moves to the next mechanism.
- **Credentials are sent as the bytes you give.** There is no SASLprep and no Unicode normalisation, so
  the same password works the same on every host; normalise it yourself if your server needs NFC.
- Credentials are sent only over TLS that was verified; in plaintext only to a connected loopback peer
  with `PlaintextAuth::LoopbackOnly`; or with the explicit `DangerouslyAllowAny` (logged, and a warning on
  every `Result`). A `Mailer` with credentials that cannot meet one of these conditions sends nothing.
- Passwords and tokens live in a `Secret`, which prints as `[redacted N bytes]` in every dump, cast and
  `var_export`, serialises to a placeholder, and is wiped after use. Pass `Secret::of($password)` if you
  want that from the first line.

## International names

Domains are converted to Punycode (RFC 3492). With `ext-intl` the conversion follows UTS #46, including
case mapping and normalisation. Without it a built-in fallback converts lower-case, NFC input and refuses
what it cannot convert exactly (upper-case non-ASCII, symbols, joiners), so **supply NFC, lower-case input
when `intl` is missing**; a decomposed input is converted as given and warns `idn-not-normalized`. A
non-ASCII local part needs SMTPUTF8 and 8BITMIME on the server (RFC 6531); it is never downgraded.

## DKIM

`Dkim::rsa()` and `Dkim::ed25519()` take a key (PEM, `file://...`, DER, a key object; for Ed25519 a seed, a
64-byte key, base64 or PKCS#8) and validate it. The signature is made over the exact bytes that are sent,
with the `h=` list chosen bottom-up and absent fields oversigned, and checked against the public key before
the message leaves. `dnsRecord()` prints the TXT record to publish.

- Relays that rewrite `Message-ID` or `Sender`, re-encode the body or append a footer break signatures.
- A `List-Unsubscribe-Post` (one-click, RFC 8058) under a signer that does not sign both List fields is
  a `ConfigException` before anything is sent.
- `dkim-misaligned`, `envelope-misaligned`, `dkim-weak-key` and `dkim-short-expiry` warn about setups that
  will not pass DMARC or are weak; RSA keys under 1024 bits are refused.

## Logging, warnings and server text

- `logger` receives lines like `C: MAIL FROM:<a@x> SIZE=1834`, `S: 250 2.1.0 Ok`,
  `C: AUTH PLAIN [redacted]`, `C: [body 1834 octets]` and `*  TLS TLSv1.3 ... verified`. Message bodies
  are never logged. Each exception also carries its own last 50 lines as `transcript`.
- `Result::$warnings` are strings `"<code>: <message>"` with stable codes: `envelope-misaligned`,
  `dkim-misaligned`, `dkim-weak-key`, `dkim-short-expiry`, `display-name-at-sign`, `idn-not-normalized`,
  `legacy-tls`, `long-plain-credential`, `auth-long-initial-response`, `helo-fallback`, `plaintext-session`,
  `tls-unauthenticated`, `dsn-dropped`, `per-connection-limit`, `cid-dangling`, `cid-unreferenced`,
  `bare-lf-from-server`, `enhanced-code-mismatch`, `enhanced-code-inconsistent`, `php-deprecation`.
- **HTML-escape any server text you display.** Reply texts in `Reply::$lines`, exceptions, the transcript
  and the log are sanitised (control characters, ESC and invalid UTF-8 become `\xHH`, lines are capped),
  but a server can still send `<script>`.
- The library never changes the error handler for longer than one internal call, never calls the
  application's handler inside its own frames, and never uses `@`. A deprecation raised inside one of
  its I/O frames is collected into `php-deprecation` instead of reaching a handler that throws.

## Tests and examples

```
php tests/run.php                     # the whole suite
php tests/run.php tests/integration   # only real sockets and TLS
php tests/run.php --filter='Tls'      # by name or path
php -d extension=sodium -d extension=intl tests/run.php   # with the optional extensions
```

The runner is a small script of its own (there is no PHPUnit or any other dependency); warnings, notices
and deprecations fail a test. The suite has unit tests per class, vectors from the RFCs, scripted protocol
flows, and integration tests that run the real `Mailer` over TCP and TLS against a fake server in a child
process, with certificates generated on the fly. Tests of a live Gmail, Microsoft 365 or a local Postfix are
in `tests/live/` and skip unless `TEHSMTP_LIVE_*` variables are set (each file's header lists them).
`TEHSMTP_TEST_LAN=1` also runs the one test that binds a non-loopback address. The examples in
`examples/` read `TEHSMTP_EXAMPLE_HOST`, `_PORT`, `_TLS`, `_CAFILE`, `_USER`, `_PASSWORD` and `_TOKEN` so the
suite can point them at the fake server; in real use leave those unset.

## Security

**Threat model.** An active attacker on the network (STARTTLS stripping, forged replies, plaintext injected
before TLS, a substituted certificate); a hostile or buggy server (unbounded or trickled replies, mixed reply
codes, capabilities that lie); hostile data reaching the API (CR, LF, NUL, a comma smuggling a recipient, a
header name smuggling a field, `../` in file names); people who read logs, traces and dumps; a careless
caller (insecure configuration, retry loops that duplicate mail, a connection shared across a fork);
and the PHP runtime itself (error handlers that turn warnings into exceptions, opcache, old PHP versions).
Not goals: direct MX delivery, MTA-STS or DANE enforcement (only the hooks `verifyPeer`, `pins` and
`connectAddress`), queueing, obtaining OAuth tokens, failover, and a compromised local host.

**Guarantees**, each checked by a test that fails when it breaks:

- A credential is sent only over verified TLS, to a connected loopback peer with `LoopbackOnly`, or with an
  explicit "dangerously" opt-in. Nothing but EHLO, STARTTLS and QUIT is sent before TLS.
- Command lines and header bytes are built only from validated parts; there is no raw-command API, and a
  string that names a mailbox means exactly one mailbox.
- The bytes that are signed, counted for `SIZE` and sent are the same bytes. The end of data is the library's
  own `CRLF.CRLF` in a write of its own, and never follows a failure in the middle of the body.
- Every read has an absolute deadline and byte and line caps. Every outcome is Success, Transient, Permanent
  or Unknown, and Unknown is never retried.
- No global state is left behind: no ini changes, no persistent sockets, no `set_time_limit()`, a scoped
  error handler, and one static property (a test hook, `null` in production).
- No frame that can throw holds a credential as an argument, so exception traces, `var_dump()`,
  `var_export()` and `serialize()` of a `Mailer`, `Secret`, `Dkim` or exception show none. Every exception
  the library throws can be `serialize()`d.

**Insecure opt-ins**, each deliberately loud in its name: `insecureSkipVerify`,
`insecureAuthOverUnverifiedTls`, `PlaintextAuth::DangerouslyAllowAny`, `tlsMin: '1.1'` or `'1.0'`,
`allowUnusualPort`, and `Tls::Opportunistic` (encryption without authentication).

**PHP 8.1 and traces.** PHP 8.1 has no `#[\SensitiveParameter]`. A wrong type for another argument of the
same constructor call makes the engine throw while binding, and the exception trace then holds the raw
password. On 8.1 pass `Secret::of($password)` (its single argument cannot fail on a neighbour), or run with
`zend.exception_ignore_args=On`, the production default of `php.ini-production`. 8.2 and later honour the
attribute.

**Reporting.** Please report a suspected vulnerability privately to the maintainer of this repository (for
example through the repository's private security advisory form) rather than in a public issue, with the
PHP and OpenSSL versions and, if you can, a script that shows it.
