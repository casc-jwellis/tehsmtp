# tehsmtp: PHP runtime realities report (PHP 8.1+, zero dependencies)

**How to read the tags**
- **[V]**: I ran it on this machine. PHP 8.3.3 NTS x64, Windows 11, OpenSSL 3.0.13, libiconv 1.16, against a fake SMTP/TLS server I wrote for the test.
- **[K]**: from PHP source, the manual or RFC knowledge. Not run here.
- **[?]**: uncertain. Check before relying on it.

---

## 0. Facts about this dev box that affect the design

- **Only PHP 8.3.3 is installed [V].** Code that uses 8.2+ features will pass local tests and then fail on the 8.1 floor. The features to watch:
  - readonly classes, DNF types, standalone `true`/`null`/`false` types, constants in traits, `Random\Randomizer` (all 8.2)
  - reading an enum case's `->value` inside a constant expression (8.2)
  - typed class constants, `#[\Override]`, `json_validate()`, `mb_str_pad()` (8.3)
  - A PHP 8.1 binary (Windows zip) is needed in the test matrix. The test runner should accept a `--php=path` option.
- **sodium and intl are not enabled [V].** `php_sodium.dll` and `php_intl.dll` sit in the ext dir but are not loaded. This confirms that "optional" is real. ext/sockets is also absent, which doesn't matter because we use streams.
- **Line endings will change on checkout [V].** `.gitattributes` is `* text=auto` and `core.autocrlf=true` is set. Every .php file and fixture gets CRLF on a Windows checkout and LF on Linux, so heredoc/nowdoc protocol text in tests changes bytes by platform.
  - Recommend `*.php text eol=lf` and `tests/fixtures/** -text`.
  - Always build wire text with explicit `"\r\n"`. Never use `PHP_EOL` for protocol data; it is `"\r\n"` on Windows and `"\n"` elsewhere.
- **`gethostname()` returns `jwe-i7`, which is not an FQDN [V].** A default EHLO name built from it will be rejected by strict servers (e.g. Postfix `reject_non_fqdn_helo_hostname`). See §1.

---

## 1. Sockets

### 1.1 Opening a connection

Recommended call: `stream_socket_client("tcp://{$h}:{$p}", $errno, $errstr, $connectTimeout, STREAM_CLIENT_CONNECT, $ctx)`

- **Flags.** Use `STREAM_CLIENT_CONNECT` only.
  - Not `PERSISTENT`: FPM reuses the connection across requests with unknown SMTP and TLS state.
  - Not `ASYNC_CONNECT`: it needs a select loop and gives a synchronous client nothing.
- **`tcp://` streams are served by ext/openssl's transport.** `stream_get_meta_data()['stream_type']` is `"tcp_socket/ssl"` [V]. That is why `stream_socket_enable_crypto()` works on a plain tcp:// stream.
- **The timeout argument.**
  - It is a float and fractional values work: a 0.5 s timeout against a blackhole IP returned in 0.51 s; 2 s returned in 2.01 s [V].
  - It covers the TCP connect and also the later TLS handshake (§2.1).
  - It does not cover DNS: `getaddrinfo` blocks with the system resolver's timeouts [K].
  - PHP tries each resolved address in turn [K]. Whether the timeout is per address or total is unknown [?].
- **How failure is reported.** The call returns false, raises an `E_WARNING` ("Unable to connect to tcp://… (reason)"), and fills `$errno`/`$errstr` [V].
  - DNS failure gives `errno=0` and errstr "php_network_getaddresses: getaddrinfo for X failed: No such host is known." [V]
  - In general, `errno=0` means the failure happened before `connect()`.
- **Windows specifics.**
  - errno values are WinSock codes: 10061 refused, 10060 timed out, 10053 aborted, 10054 reset, 10035 would-block. errstr is localized FormatMessage text [V]. Linux uses 111/110/32/104 [K].
  - Classify coarsely, keep the raw errno/errstr for diagnostics, and never parse errstr.
  - A refused connection takes about 2 s per address: 2.03 s to 127.0.0.1:1, and 4.07 s to localhost:1 because ::1 and then 127.0.0.1 are both tried [V]. Tests must use 127.0.0.1 and must never poll "connect until the server is up".
- **IPv6.**
  - The URL needs brackets: `tcp://[::1]:25` works [V].
  - `stream_socket_get_name($s, false)` returns `"[::1]:57945"` or `"127.0.0.1:57921"` [V]. Use it for the EHLO address-literal fallback (`[127.0.0.1]`, `[IPv6:::1]`) when `gethostname()` has no dot.
  - Strip the brackets for `peer_name` (§2.3).
- **Socket context options worth exposing:** `bindto` (source IP, "ip:port" with port 0) and `tcp_nodelay` (PHP 7.1+) [K]. Neither is needed by default, because we write a whole command group per fwrite.

### 1.2 Timeouts

- **Read timeout.** Set with `stream_set_timeout($s, $sec, $usec)`. The default is the `default_socket_timeout` ini value (60 here) [V]. When it expires, `fgets` returns false (or partial data, see §1.3), with `timed_out=true` and `eof=false` [V].
- **Write timeout.** The same `stream_set_timeout` value also governs blocking writes.
  - Test: a peer that never reads stopped accepting after about 2 MB. `fwrite` then returned false after 2.01 s with `timed_out=true` [V].
  - It raised an `E_NOTICE`: "fwrite(): Send of 1048576 bytes failed with errno=10035 A non-blocking socket operation could not be completed immediately" [V]. That text is misleading, so classify using `timed_out`, not the message.
- **TLS handshake timeout.** This is the connect timeout, not `stream_set_timeout` (§2.1) [V].
- **Per-phase values.** Set a timeout before each read, following RFC 5321 §4.5.3.2: greeting 5 min, MAIL 5, RCPT 5, DATA 2, each data block 3, final "." 10 min. Make them configurable.
- **After any timeout** the SMTP state is unknown. Mark the connection dead and close it; never reuse it.
- **Windows execution time.** On Windows, `max_execution_time` counts wall-clock time including socket waits. On Linux it does not count time spent in stream operations [K, per the manual]. A web request on Windows can therefore be killed mid-DATA.

### 1.3 Reading lines: use `fgets` with a cap, not `stream_get_line`

What the tests showed:

| Situation | `fgets($s, $len)` | `stream_get_line($s, $len, "\r\n")` |
|---|---|---|
| Normal line | Returns the line including `"\r\n"` [V] | Returns the line without the delimiter [V] |
| CRLF split across TCP segments (`"250-A\r"`, 500 ms pause, `"\n"`) | Correct line [V] | Correct line [V] |
| Timeout with partial data | Returns `"250 partial"` (no CRLF), `timed_out=true` [V] | Returns false [V] (whether the partial stays buffered is [?]) |
| EOF with partial data | Returns the partial, feof true [V] | Returns the partial, feof true [V] |
| Line longer than the cap | Returns `$len-1` bytes: a 20000-byte line with `fgets(…, 1001)` gave 1000 bytes and 7192 bytes stayed in PHP's buffer [V] | Returns `$len` bytes with no indication of truncation [V] |

- `fgets` without a length reads an unbounded line [K]. A malicious or buggy server can exhaust memory, so always pass a cap.
- `stream_get_line` strips the delimiter. That makes "complete line", "truncated", and "EOF fragment" impossible to tell apart.

Recommended read pattern:

```
$line = fgets($s, MAX_LINE + 1);           // MAX_LINE 4096..8192
if ($line === false)              -> timed_out ? Timeout : (feof ? Closed : IoError)
if (!str_ends_with($line, "\n"))  -> timed_out ? Timeout : (feof ? Closed : LineTooLong)
$line = rtrim($line, "\r\n");             // accept a bare LF from servers; be strict in what we send
```

- RFC 5321 limits a reply line to 512 octets, but real servers exceed that. Cap generously.
- Multi-line replies: `ddd-` continues; `ddd ` or a bare `ddd` ends the reply. Enforce the same code on every line and cap the number of lines.

### 1.4 Writing

- **PHP already retries short writes on blocking streams.** A userland wrapper that accepted only 3 bytes per `stream_write` still made `fwrite()` report 18 of 18 bytes [V]. For sockets, the same loop polls on EAGAIN and honours the timeout [K].
  - So a short count or false reaches your code only on error, timeout, or in non-blocking mode.
  - Since PHP 7.4, `fwrite` returns false on failure and 0 means EAGAIN on a non-blocking stream [K].
  - Keep the socket blocking at all times; the TLS handshake requires it too.
- **Still write a cheap defensive loop**, in slices of about 64 KiB:

  ```
  for ($off = 0; $off < $len; $off += $n) {
      $n = fwrite($s, substr($buf, $off, 65536));
      if ($n === false || $n === 0) -> meta.timed_out ? WriteTimeout : ConnectionLost
  }
  ```

- **The first write after the peer closes succeeds** (it returned 6: the kernel buffered it) [V]. A later write then fails with an **`E_NOTICE`, not a warning**: "fwrite(): Send of 6 bytes failed with errno=10053 …" [V]. A successful write proves nothing; always confirm through the reply.
- **SIGPIPE** is ignored by CLI and FPM [K], so a broken pipe shows up as that notice plus false.
- **TLS reads warn too.** A TLS-stream `fgets` raised "E_WARNING fgets(): SSL: An existing connection was forcibly closed by the remote host" (seen in the fake server's log) [V]. Wrap reads in the error handler as well, not just connect and write.

### 1.5 EOF and detecting a disconnected server

- **When `feof()` returns true.**
  - Immediately after the read that consumed the last data before FIN. After reading "421 bye\r\n", feof was already true [V].
  - On an idle socket whose peer has closed, through a zero-timeout liveness probe. It returned true instantly, with no read [V].
- **When `feof()` returns false.**
  - While unread data is still pending, even if the peer has already closed [V].
  - On a live idle socket, instantly (0.00 s); it does not block [V].
  - The manual's warning that "feof hangs" is really about `while(!feof) fgets` loops blocking inside fgets. Never write that loop; drive reads by the reply grammar.
- **Reusing a connection for batch sends.**
  1. Check `feof()`.
  2. Run `stream_select([$s], null, null, 0)`. If the socket is readable when nothing is expected, an unsolicited 421 or an EOF is waiting. Read it and classify it.
  3. Send RSET and require 250.
- **Always send QUIT and read the 221 before `fclose()`.** Closing with unread data makes Windows send an RST, which the peer reports as "forcibly closed" [V, observed].

---

## 2. TLS

### 2.1 `ssl://` wrappers versus `stream_socket_enable_crypto`

- **`ssl://` and `tls://` do connect plus handshake inside `stream_socket_client`.** When TLS fails, `errno=0`, `errstr=""`, and the only diagnostics are warnings [V].
- **Recommendation: one code path for both modes.** Open `tcp://`, then call `stream_socket_enable_crypto($s, true, $method)`.
  - For SMTPS, call it right after connect. For STARTTLS, call it after the 220 reply.
  - A TCP failure and a TLS failure become separate steps, and both use the same context and the same error capture.
- **The handshake timeout is the connect timeout.** A client given a 2 s connect timeout and a 6 s `stream_set_timeout` failed with "SSL: Handshake timed out" after 2.01 s [V]. There is no separate setting, so document the connect timeout as the budget for connect plus handshake.
- **Context options are read when crypto is enabled.** You can change them first with `stream_context_set_option($s, 'ssl', …)` [K].
  - If the `$crypto_method` argument is omitted or null, the context's `crypto_method` is used. A context set to TLSv1_2 negotiated TLSv1.2 [V].
- **Non-blocking streams** make it return 0, meaning "call again" [K]. Stay blocking.
- **After success,** `stream_get_meta_data($s)['crypto']` holds `{protocol, cipher_name, cipher_bits, cipher_version}` [V]. Expose it in the connection info and logs.

### 2.2 Crypto method constants (values on 8.3 [V])

| Constant | Value | Covers |
|---|---|---|
| `TLSv1_0_CLIENT` | 9 | TLS 1.0 |
| `TLSv1_1_CLIENT` | 17 | TLS 1.1 |
| `TLSv1_2_CLIENT` | 33 | TLS 1.2 |
| `TLSv1_3_CLIENT` | 65 | TLS 1.3 |
| `TLS_CLIENT` = `TLS_ANY_CLIENT` | 121 | TLS 1.0 to 1.3 |
| `SSLv23_CLIENT` | 57 | TLS 1.0 to 1.2 (no 1.3) |
| `ANY_CLIENT` | 127 | Everything, including the SSLv2/v3 bits |

**Use `TLSv1_2_CLIENT | TLSv1_3_CLIENT` (= 97).** Locally it negotiated TLSv1.3 with TLS_AES_256_GCM_SHA384, and a TLS 1.2-only setting also worked [V].

Why `TLS_CLIENT` on its own is wrong:
1. It enables TLS 1.0 and 1.1, which RFC 8996 deprecates. Whether they actually connect depends on the linked OpenSSL and the OS crypto policy.
   - On this OpenSSL 3.0 build, forcing 1.0|1.1 failed with "tlsv1 alert internal error" [V].
   - OpenSSL 1.1.1 builds, common for PHP 8.1 on older distributions, may still allow them [K]. The result is different security on different hosts.
2. In PHP 5.6.7 to 7.1, `TLS_CLIENT` meant TLS 1.0 only. That is why a lot of copy-pasted code ORs in the 1_1 and 1_2 bits [K]. It is obsolete on 8.1; don't copy it.
3. `SSLv23_CLIENT` (57) leaves out TLS 1.3. Someone may pick it thinking it means "negotiate the highest version".

Also expose a configurable minimum TLS version (default 1.2, with an explicit opt-in for 1.0/1.1 to reach legacy relays). Whether OR-ing the 1_3 bit is harmless on a PHP 8.1 build linked against OpenSSL 1.0.2 is [?].

### 2.3 Context options: recommended defaults and what testing showed

```
'ssl' => [
  'verify_peer' => true, 'verify_peer_name' => true,   // already default since 5.6; set explicitly anyway
  'peer_name' => $hostNoBrackets,
  'SNI_enabled' => !$hostIsIpLiteral,
  'allow_self_signed' => false,
  'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
  // only when the user configures them: cafile, capath, peer_fingerprint, security_level, capture_peer_cert
]
```

- **`peer_name` defaults to the host part of the URL, even for tcp:// streams upgraded by STARTTLS.** Connecting to tcp://127.0.0.1 produced "Peer certificate CN=\`localhost' did not match expected CN=\`127.0.0.1'" [V]. For IPv6 the default keeps the brackets (`[::1]`) and fails; `peer_name => '::1'` matched the IP SAN [V]. **Always set `peer_name` explicitly.**
- **IP SAN matching** works for both IPv4 and IPv6 on 8.3 [V]. IPv6 SAN matching on 8.1/8.2 is [?].
- **CN fallback.** PHP accepts a CN match even when the certificate has SAN DNS entries [V], which RFC 6125 says it shouldn't. This is lenient, but it means a test certificate with only CN=localhost works.
- **SNI.** PHP sends SNI even when the host is an IP literal: "127.0.0.1" appeared in the captured ClientHello [V]. RFC 6066 forbids that. `peer_name` also sets the SNI name, and `SNI_enabled=false` removes it [V].
- **`allow_self_signed`** with `verify_peer=true` and no cafile accepted a self-signed certificate (name still checked) [V]. That is too broad for a default. Offer `peer_fingerprint` pinning instead for internal relays.
- **`peer_fingerprint => ['sha256' => hex]`** works; a mismatch gives "peer_fingerprint match failure" [V]. Compute it with `openssl_x509_fingerprint($pem, 'sha256')`.
- **`security_level`** works (PHP 7.2+ with OpenSSL 1.1.0+ [K]). Level 5 rejected a 2048-bit RSA certificate [V]. Expose it as an advanced override only.
- **`capture_peer_cert => true`** makes `stream_context_get_options($s)['ssl']['peer_certificate']` an `OpenSSLCertificate` object that `openssl_x509_parse` accepts [V].
- **Leave `ciphers` unset.** It only affects TLS 1.2 and below; PHP streams cannot configure TLS 1.3 cipher suites [K].
- **Old servers.** OpenSSL 3 refuses servers that lack RFC 5746 secure renegotiation ("unsafe legacy renegotiation disabled"). I know of no PHP stream option to allow it [K/?]. Document it as a known incompatibility.

### 2.4 Default CA behaviour: the Windows premise needs correcting

- **Unix:** with no cafile/capath (in the context or in `openssl.cafile`/`openssl.capath` ini), OpenSSL uses its compiled-in default paths, which `openssl_get_cert_locations()` shows [K].
- **Windows: PHP streams check the Windows system certificate store.**
  - `ssl://smtp.gmail.com:465` verified with no CA bundle at all [V].
  - This worked even though `openssl_get_cert_locations()` points at the nonexistent `C:\Program Files\Common Files\SSL/cert.pem` [V].
  - The well-known "missing CA bundle on Windows" problem mostly belongs to cURL (`curl.cainfo`), not to streams.
- **A configured cafile replaces the store completely.** A wrong cafile broke the gmail verification with no fallback to the store [V]. So a stale `openssl.cafile` ini entry is a real failure mode.
- **Where streams really fail:** Linux containers without ca-certificates, custom or static builds with a wrong OPENSSLDIR, stale ini cafile values, and corporate TLS-intercepting proxies.
- **On a verification failure,** put these in the exception: whether cafile/capath were set, the ini values, and `openssl_get_cert_locations()['default_cert_file']` with whether it exists.
- **Never quietly fall back to `verify_peer=false`.** If insecure mode is offered, give it a loud name.

### 2.5 How TLS failures surface

- The call returns false with `errno=0` and `errstr=""`, and **`openssl_error_string()` is empty afterwards**, because PHP already moved the errors into the warning [V].
- The cause appears only in the first warning. Observed warnings [V]:
  - "SSL operation failed with code 1. OpenSSL Error messages:\nerror:0A000086:SSL routines::certificate verify failed" (the message spans two lines)
  - "Peer certificate CN=\`localhost' did not match expected CN=\`127.0.0.1'"
  - "peer_fingerprint match failure"
  - "SSL: Handshake timed out"
- These are always followed by "Failed to enable crypto" and, for ssl:// URLs, "Unable to connect to ssl://h:p (Unknown error)".
- `error_get_last()` would return only that last, useless message. Capture every warning.
- Map message substrings to exception subclasses only as a best effort. The wording is not a stable API, so always keep a generic fallback.

### 2.6 STARTTLS buffer drain: the injection attack is real

- **Test [V]:**
  - The fake server answered STARTTLS with `"220 go\r\n250 INJECTED\r\n"` in a single write, then started TLS.
  - The client read "220 go". At that point `stream_get_meta_data()['unread_bytes']` was 14.
  - `enable_crypto` succeeded, and the next `fgets` returned **"250 INJECTED"**: plaintext that arrived before TLS was delivered as if it came over TLS.
  - This is the CVE-2011-0411 class of bug.
- **Rules:**
  1. STARTTLS must be sent alone, or last in a pipelined group.
  2. After reading its 220 reply, if `unread_bytes > 0`, abort with a ProtocolException. Do not discard the bytes and carry on; something is injecting data.
  3. After TLS, forget all EHLO capabilities and send EHLO again (RFC 3207 §4.2).
  4. "STARTTLS required" plus "not advertised" or a 454 reply means fail, never continue in plaintext. The modes should be: none / opportunistic (no plaintext AUTH unless explicitly allowed) / required / implicit.

---

## 3. Error handling

- **What stream functions raise.** `E_WARNING` for connect, TLS and SSL read errors, and `E_NOTICE` for send failures [V]. PHP 8 throws TypeError for a closed resource and ValueError for bad arguments [K]. Those are bugs in our code; let them propagate.
- **Why not the `@` operator.**
  - In PHP 8, `@` does not stop a user error handler from running. The handler runs with `error_reporting()` returning 4437 [V].
  - Application handlers that ignore that value will turn our suppressed warning into their own exception.
  - `error_get_last()` keeps only the last message [V], which loses the TLS cause.
- **Recommended: a scoped handler that collects messages and never throws:**

  ```
  private static function guarded(callable $fn): array {   // returns [result, list<string> $warnings]
      $w = [];
      set_error_handler(static function (int $no, string $msg) use (&$w): bool { $w[] = $msg; return true; },
                        E_WARNING | E_NOTICE);
      try { $r = $fn(); } finally { restore_error_handler(); }
      return [$r, $w];
  }
  ```

  - Collect instead of throwing because TLS emits about three warnings. Collecting lets the internal function return false cleanly and keeps the whole chain.
  - Wrap: `stream_socket_client`, `stream_socket_enable_crypto`, `fgets`, `fwrite`, `fclose`, `openssl_pkey_get_private`, `openssl_sign`, and `fopen` of attachments.
  - For a large DATA transfer, wrap the whole chunk loop rather than each `fwrite`.
- **OpenSSL error queue.** Drain `openssl_error_string()` before every `openssl_*` call, and read it only when the call failed. Successful calls leave stale entries: on Windows, `openssl_pkey_new` and `openssl_csr_new` succeeded yet queued "no such file" and "Cannot open file" errors [V].

### Exception hierarchy considerations

- **One namespace.** Everything goes in `Tehsmtp`, because the file has one namespace (§7). Add a marker interface, `interface TehsmtpException extends \Throwable`, so users can catch everything from the library. Concrete classes should extend SPL classes so generic catches still work.
- **Caller mistakes** (InvalidArgumentException family):
  - InvalidAddressException
  - HeaderInjectionException (CR, LF or NUL in any header or SMTP argument)
  - MessageBuildException
- **Setup problems** (LogicException family): MissingExtensionException, ConfigurationException.
- **Runtime failures** (RuntimeException family):
  - TransportException is the base. It carries `connectionUsable`, `phase`, and the collected `phpWarnings`. Subclasses:
    - ConnectionException (errno, errstr)
    - TimeoutException (phase: connect, handshake, read or write)
    - TlsException
    - ConnectionClosedException
  - ProtocolException: bad reply, overlong line, STARTTLS injection, pipelining desync.
  - ResponseException: command, code, enhanced status, lines.
  - CapabilityException: STARTTLS required but missing, SMTPUTF8 needed, SIZE exceeded, DSN not supported.
  - DkimException.
- **Keep class trees shallow.** PHP has single inheritance, so "transient" and "authentication" can't both be parent classes. Classify with `isTransient()` (4xx) and `isPermanent()` (5xx) methods, or an enum, rather than deep subclassing.
- **Partial recipient failure is a result, not an exception.** Return a SendResult with accepted and rejected recipients. Throw only when zero recipients were accepted, or when the caller asks for strict mode.
- **Never put credentials or tokens in exception messages.** The transcript logger must redact AUTH payloads, because base64 of "\0user\0pass" is trivially reversible.
- **Declare the hierarchy base-first.** In one file, order matters (§7).

---

## 4. Encoding helpers: verdicts

| Helper | Availability | Verdict |
|---|---|---|
| `base64_encode` | core | Use. |
| `chunk_split($b64, 76, "\r\n")` | core | Fine for small parts. It always appends a trailing CRLF, and `chunk_split('')` returns `"\r\n"` [V], so an empty attachment gets a stray blank line. |
| `convert.base64-encode` filter with `['line-length'=>76,'line-break-chars'=>"\r\n"]` | core | **Use for streaming.** Output matches chunk_split exactly, minus the final CRLF. Correct with odd-sized (7-byte) writes and as a read-side filter on a file handle [V]. |
| `quoted_printable_encode` | core | Usable for bodies after CRLF normalisation (details below). Not usable for RFC 2047 "Q". |
| `convert.quoted-printable-encode` filter | core | **Use for streaming QP, with parameters** (details below). |
| `mb_encode_mimeheader` | mbstring (optional) | **Don't use** (details below). |
| `iconv_mime_encode` | iconv (optional; behaviour depends on glibc vs libiconv) | **Don't use** (details below). |
| RFC 2231 (`filename*=`) | nothing in PHP | Implement it. |
| `idn_to_ascii` | intl (optional; absent here) | Use when present; otherwise own Punycode (details below). |
| UTF-8 validation | `preg_match('//u', $s) === 1`; PCRE is always present [V] | Use instead of `mb_check_encoding`. |

**`quoted_printable_encode` details.** It is mostly correct once input has been normalised to CRLF:
- Lines are at most 76 characters, including the soft "=" [V].
- Trailing space or tab before a CRLF is encoded as `=20`/`=09` [V].
- UTF-8 escape sequences are kept together at soft breaks [V].

It deviates in three ways:
- A bare LF or CR is encoded as `=0A`/`=0D` [V], so un-normalised text collapses into one long logical line.
- **Trailing whitespace at the very end of the input is not encoded:** `"abc "` stays `"abc "` [V]. The last line of the part then ends in whitespace that MTAs may strip.
- It does not dot-stuff, which is correct; that is the transport's job.

**`convert.quoted-printable-encode` filter details.** The defaults are useless: no line wrapping, and CRLF comes out as `=0D=0A` [V]. With `['line-length'=>76,'line-break-chars'=>"\r\n"]` it streams correctly [V]:
- a CRLF split across two chunks is handled;
- trailing whitespace is encoded both before a CRLF and at EOF;
- wrapping continues across chunk boundaries.

**`mb_encode_mimeheader` details.** Don't use it:
- It is not aware of header structure. `'Dupont, "Jéan"'` became `Dupont, =?UTF-8?Q?=22J=C3=A9an=22?=` with the comma left raw [V], which breaks address lists.
- Invalid UTF-8 silently becomes "?" [V].
- CR/LF are base64-encoded inside the encoded word instead of being rejected [V].
- A 120-character ASCII word was not folded [V].
- Its output depends on `mb_language` and `mb_internal_encoding`.
- The 8.3 mbstring rewrite changed its output compared with 8.1/8.2 [K/?; not testable here], so golden tests would not be stable across versions.

**`iconv_mime_encode` details.** Don't use it:
- It always encodes, even pure ASCII [V].
- It emits the "Name: " header prefix itself.
- In Q mode it leaves `"`, `(`, `)` and `:` raw [V]. That is illegal in display-name (phrase) context under RFC 2047 §5(3).
- It returns false with a warning on invalid UTF-8 [V].

**`idn_to_ascii` fallback.** When intl is loaded, call it with `IDNA_NONTRANSITIONAL_TO_ASCII` and `INTL_IDNA_VARIANT_UTS46`. Without intl, use our own RFC 3492 Punycode encoder per label plus ASCII lowercasing.
- There is no UTS#46 mapping or NFC normalisation without intl, because `Normalizer` is also intl. Document that the caller must supply an NFC domain.
- Alternatively, send the UTF-8 domain as-is when the server advertises SMTPUTF8.

**Character iteration without mbstring:** `preg_split('//u', …, PREG_SPLIT_NO_EMPTY)`, or our own UTF-8 lead-byte scanner. The scanner is needed anyway to split encoded words on character boundaries.

**Must reimplement:**
- RFC 2047 encoder: B, and Q with separate text, phrase and comment rules.
- RFC 5322 phrase quoting (quoted-string with escaping).
- Header folding: 78 recommended, 998 hard limit.
- RFC 2231 parameters with continuations.
- Address parser and formatter.
- Punycode fallback.
- CRLF normaliser.
- Dot-stuffer.
- DKIM canonicalisers.

**Reuse from core:** `base64_encode`, the base64 and QP stream filters, `quoted_printable_encode` (only after normalisation and a fix for trailing whitespace), `hash`, `openssl`.

---

## 5. Crypto

**RSA (rsa-sha256)**
- `openssl_pkey_get_private()` accepts a PEM string or `"file://C:\path\key.pem"`; the file:// form works on Windows [V]. It returns an `OpenSSLAsymmetricKey` or false.
- Validate the key with `openssl_pkey_get_details()`: type must be RSA and bits at least 1024. RFC 8301 requires 1024 and recommends 2048 [K].
- `openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256)` is RSASSA-PKCS1-v1_5 over SHA-256, which is exactly rsa-sha256. Pass it the canonicalised header block, not a hash you computed yourself.
- **Always pass the algorithm.** The default is SHA-1: a signature made with no algorithm equalled the SHA-1 signature [V]. RFC 8301 forbids rsa-sha1.

**Ed25519 through ext/openssl on 8.1 to 8.3: not possible.**
- `OPENSSL_KEYTYPE_ED25519` is not defined.
- An Ed25519 PKCS#8 PEM loads (type -1), but `openssl_sign` fails: "Unknown digest algorithm" with algo 0, and "operation not supported for this keytype" with SHA256 [V].
- PHP 8.4 may add EdDSA support [?]; that doesn't help the 8.1 floor.

**Ed25519 through sodium**
- `sodium_crypto_sign_detached($msg, $sk64)`. The secret key is 64 bytes (seed plus public key).
- From a 32-byte seed: `sodium_crypto_sign_secretkey(sodium_crypto_sign_seed_keypair($seed))`.
- An OpenSSL-generated Ed25519 PKCS#8 key needs no ASN.1 parser: its DER is always 48 bytes, with the fixed prefix `302e020100300506032b657004220420` followed by the 32-byte seed [V].
- **RFC 8463 gotchas:**
  - Ed25519 signs `hash('sha256', $canonHeaderData, true)`, the 32-byte digest, not the header data itself.
  - DNS `p=` is the base64 of the raw 32-byte public key, not SPKI.
- **Sodium is optional (off on this box [V]).** Check `function_exists('sodium_crypto_sign_detached')` when the signer is constructed and throw MissingExtensionException if it's missing.
  - Support dual signatures (rsa plus ed25519), because many verifiers still don't do ed25519.
  - Call `sodium_memzero()` on secret buffers when done (best effort).

**Hashing**
- `hash('sha256', $x, true)` gives raw output for `bh=`.
- Incremental hashing works: `hash_init`, `hash_update`, `hash_update_stream($ctx, $fp)`, `hash_final($ctx, true)` [V]. ext/hash has always been compiled in since 7.4 [K].

**Randomness**
- `random_bytes` is always available.
- Boundary: `"=_" . bin2hex(random_bytes(12))`. The sequence "=_" cannot occur in QP or base64 output.
- Message-ID: `"<" . bin2hex(random_bytes(16)) . "@" . $domain . ">"`.
- It throws `\Random\RandomException` on 8.2+ (a subclass of `\Exception`; the class exists here [V]) and plain `\Exception` on 8.1. Catch `\Exception`.
- Never use `uniqid()` or `mt_rand()`.

---

## 6. Memory and performance

- **The naive approach is expensive.** `file_get_contents` + `base64_encode` + `chunk_split` peaks at about 3.7× the file size (1 + 1.33 + 1.37). A 25 MB attachment needs about 90 MB against a common 128 MB `memory_limit`.
- **Streaming base64:** either
  - attach the read-side filter to the attachment handle, `stream_filter_append($fh, 'convert.base64-encode', STREAM_FILTER_READ, [...])` [V]; or
  - read in multiples of 57 bytes (57 bytes is exactly one 76-character line), e.g. 57×1024, and keep a carry buffer.
  - The carry buffer is needed because `fread` on streams that are not plain files (sockets, `php://input`, user wrappers) can return fewer bytes than requested (at most one chunk, 8192) [K]. Plain files returned the full amount [V].
- **What DKIM forces.** The DKIM-Signature header carries `bh=`, and headers go on the wire before the body. So the body hash must be finished before the first byte of DATA. SIZE= (RFC 1870) also needs the octet count at MAIL FROM time: including CRLFs, excluding dot-stuffing and the final dot [K].

**Design options**
1. **Spool (recommended default).**
   - Render the body once into `php://temp/maxmemory:2M`, which spills to `sys_get_temp_dir()` (stream_type is TEMP [V]).
   - Tee each chunk into the DKIM canonicaliser, then `hash_update`, then a byte counter.
   - Sign the headers, send them, then rewind the spool and stream it through the dot-stuffer to the socket.
   - Pros: sources are read once, SIZE is exact, and retries or fallback hosts don't need re-rendering.
   - Cons: temp disk I/O and space, and the temp directory may be unwritable or blocked by open_basedir. Offer a configurable directory via `fopen(tempnam($dir, …))`.
2. **Two-pass deterministic render.** Pass 1 only hashes and counts; pass 2 sends.
   - Requires fixing boundaries, Message-ID and Date before pass 1, rewindable sources, and a check that files didn't change between passes (size/mtime).
   - No disk use, but twice the encoding CPU, and it can't handle one-shot streams.
3. **In-memory** below a size threshold. This is the same code path via php://temp.

**Architectural consequence:** the MIME renderer should be a generator (`iterable<string>` via `yield`) that feeds several sinks: canonicaliser→hash, counter, spool, and dot-stuffer→transport.

**Streaming state machines**
- DKIM "simple" body: hold back runs of CRLF until non-empty data follows, because trailing empty lines are removed. An empty body hashes as `"\r\n"` under simple and `""` under relaxed [K].
- DKIM "relaxed" body: also hold back trailing whitespace at each chunk boundary.
- Dot-stuffer: if the renderer already guarantees CRLF, the stuffer needs only "previous chunk ended with CRLF" plus a possible held-back `"\r"`, then `str_replace("\r\n.", "\r\n..", …)`.

**Other rules**
- **Never emit a bare CR or LF on the wire.** After the SMTP smuggling CVEs (2023-51764/65/66), Postfix, Exim and others reject or rewrite bare LF [K].
- **Write in 32 to 64 KiB batches.** Writing a 30 MB body line by line is about 400k syscalls.
- **PIPELINING can deadlock with blocking I/O.** A huge RCPT batch plus the server's replies filling our receive buffer can block both sides until timeout (RFC 2920). Cap each group, for example at 100 commands or 16 KiB, then read the replies.

---

## 7. Single-file drop-in

- **Layout.** `<?php`, then `declare(strict_types=1);` as the very first statement, then `namespace Tehsmtp;` (one unbraced namespace for the whole file). Nothing but declarations at file scope. Classes only; avoid namespaced functions and constants.
- **`strict_types` only applies inside this file.** A non-strict caller passing `"5"` to our `f(int)` got `int(5)` [V]. The public API must still validate its inputs; our internal calls are strict.
- **Declaration order matters.**
  - A class whose parents are all internal or already declared is hoisted. So `E2 extends E1` placed before `E1 extends \RuntimeException` worked [V].
  - A chain of two userland levels fails: `C extends B` placed before `B extends A` gave the fatal error `Class "T\B" not found` [V].
  - Order everything topologically: interfaces → enums → exceptions (base first) → value objects → encoders → MIME → DKIM → transport → client.
- **Include guard.** `if (\class_exists(Client::class, false)) { return; }` placed right after the namespace line prevented "Cannot declare class" when the file was required from two different paths [V; 8.3 CLI without opcache]. Behaviour under opcache is [?]. Also document `require_once`.
- **Testing internals.**
  - Keep collaborators (encoders, canonicalisers, reply and address parsers) as separate final classes with public methods tagged `@internal`. Tests require the same shipped file.
  - For true private members, use `Closure::bind(fn() => $this->x, $obj, $obj::class)()` or Reflection; `setAccessible()` has been a no-op since 8.1 [K].
- **Author the single file directly.** No concatenation build step, so what you test is what you ship.

---

## 8. Homemade test runner

**Runner**
- `tests/run.php` requires `../tehsmtp.php`, globs `tests/*Test.php`, and each file registers cases with `test('name', fn)`.
- Each case runs in `try/catch(\Throwable)`. Print ok/FAIL with the message and file:line, accept a name filter, and `exit(1)` on any failure.
- **Assertions** throw our own `AssertionFailed`. Byte-string diffs should be shown via `json_encode` so CR and LF are visible.
- **Don't use `assert()`.** With `zend.assertions=-1` (the production ini value) assertions are compiled out, and that can't be switched back on at runtime [K]. It is 1 on this box [V], which would hide the difference.
- **Treat any warning, notice or deprecation during a test as a failure,** by installing an error handler in the runner. This catches, for example, the 8.1 deprecation for passing null to non-nullable internal parameters.
- **No per-test watchdog is possible** on Windows (no pcntl). Bound every network test with socket timeouts.

**(a) Scripted in-memory transport**
- Interface: `write(string)`, `readLine(float $timeout): string`, `startTls(TlsOptions)`, `close()`, `info()`.
- A ScriptedTransport replays expect/reply/timeout/EOF steps.
- **Pros:** microseconds per test, deterministic, cross-platform. It covers the state machine, pipelining groups, reply parsing, AUTH flows, 421 mid-session, error mapping, and the STARTTLS injection flag (simulated).
- **Cons:** it never touches the real fgets/fwrite/feof/timeout/TLS code, and the scripts encode our assumptions about servers. Keep the real StreamTransport thin.

**(a') `stream_socket_pair` in-process (works on Windows with STREAM_PF_INET [V])**
- Pre-load the server replies into one end and give the other end to the real StreamTransport. Close the server end to test EOF.
- This tests real line and EOF handling with no child process.
- **Limits:**
  - Replies can't react to client input.
  - The kernel buffer (about 64 KiB) bounds the transcript.
  - No TLS.
  - Pre-queued data is a natural negative test for the `unread_bytes` guard.

**(a'') Userland stream wrapper: skip.**
- `fgets` and `fwrite` work on it, but `stream_set_timeout` returns false and `enable_crypto` fails ("does not support SSL/crypto") [V].
- PHP's internal write loop hides short writes from the caller [V].

**(b) Fake SMTP server as a child process via `proc_open`**
- **Spawn:** `proc_open([PHP_BINARY, 'fakeserver.php', $scenario], …)`. The array form avoids the shell and handles Windows quoting correctly [V].
- **Port handshake:** the child binds `tcp://127.0.0.1:0` and prints "PORT n" after it starts listening. The parent does a blocking `fgets` on that pipe. There is no startup race and no retry loop, which matters because each retry costs 2 s on Windows [V].
- **Pipes on Windows:**
  - Send stderr to a file, not a pipe.
  - `stream_select` on a proc_open pipe reported "readable" immediately while the child was still sleeping, and `stream_set_blocking(pipe, false)` returned false [V].
  - PHP 8.0+ `['socket']` descriptors do work on Windows and are selectable [V].
- **Teardown:** `proc_terminate` plus `proc_close` in `finally`. The child should also exit by itself after its scenario or on an accept timeout.
- **Scenarios:** use one generic JSON scenario server for all tests. Spawn cost is [?]; reuse the process across scenarios if it turns out to be slow.
- **What it covers:** real stalls, partial lines, disconnects, write backpressure, and IPv6 (`[::1]` works [V]).

**(c) TLS with a certificate generated at test time**
- **Windows needs a config file.** `openssl_pkey_new`, `openssl_csr_new` and `openssl_csr_sign` fail without an openssl.cnf ("configuration file routines::no such file") [V].
  - Fix: write `"[req]\ndistinguished_name=dn\n[dn]\n"` to a temp file and pass `['config' => $path]` to all three calls and to `openssl_pkey_export` [V].
  - Drain the stale errors they leave in the queue.
- **CN=localhost is enough** because PHP falls back to CN [V]. SAN or IP SAN entries need a config section plus `'x509_extensions' => 'v3'` [V].
- **Server side:** `local_cert` and `local_pk` must be file paths [K].
- **Key generation** for RSA-2048 takes about 0.25 s [V]. Generate once per run and cache it.
- **Client side:** use `cafile => <the self-signed cert>` with `verify_peer` true and `peer_name 'localhost'`, so the real verification path is exercised.
- **Scenarios I confirmed work here:** implicit TLS, STARTTLS, verify failure without cafile, CN mismatch, fingerprint pin pass and fail, TLS 1.2 only, STARTTLS injection, handshake-stall timeout, IPv6 SAN.

**Recommended split:** about 90% (a); a handful of (a') for StreamTransport semantics; 10 to 20 tests of (b)+(c); and an opt-in live-server test driven by environment variables, off by default.

---

## 9. Extension matrix and how to degrade

- **Always present in 8.1+:** Core, standard (streams, base64, QP, filters), pcre, hash, json, SPL, date, random_bytes [K].
- **openssl (optional):** needed for TLS, rsa DKIM and fingerprint pinning.
  - Without it, allow plaintext only.
  - Refuse AUTH over plaintext unless the caller explicitly allows it.
  - Throw MissingExtensionException when DKIM rsa is configured.
- **sodium (optional):** ed25519 DKIM only.
- **intl (optional):** IDNA and NFC; fall back to Punycode without it.
- **mbstring / iconv:** not needed if the API is UTF-8 only.
- **Avoid ctype and filter.** `FILTER_VALIDATE_EMAIL` rejects valid RFC 5321/6531 addresses.

---

## 10. Gotchas

**TLS**
1. Plaintext buffered before `enable_crypto` is returned after TLS. Check `unread_bytes === 0` after the STARTTLS reply [V].
2. The TLS handshake timeout is the connect timeout, not `stream_set_timeout` [V].
3. With tcp:// plus STARTTLS, the certificate is checked against the URL host. Connecting by IP fails, and the IPv6 default keeps its brackets and fails. Always set `peer_name` [V].
4. PHP sends SNI for IP-literal hosts. Disable it for IP literals [V].
5. TLS failures give `errno=0`, `errstr=""` and an empty `openssl_error_string()`. The cause is only in the first of about three warnings [V].
6. `SSLv23_CLIENT` excludes TLS 1.3, and `TLS_CLIENT` includes 1.0/1.1 [V].
7. On Windows the system certificate store is used only when no cafile/capath is set. A stale `openssl.cafile` breaks verification [V].

**Sockets, errors and I/O**
8. Send failures are `E_NOTICE`, not `E_WARNING`. The scoped handler must include `E_NOTICE` [V].
9. TLS reads raise `E_WARNING` on a reset. Wrap reads too [V].
10. `@` doesn't bypass application error handlers in PHP 8, and `error_get_last()` keeps only the last message [V].
11. The first write after the peer closes succeeds [V].
12. `fgets` returns a partial line without CRLF on timeout, while `stream_get_line` returns false. Always check for the terminator and `timed_out` [V].
13. `fgets` without a length reads an unbounded line [K].
14. Write timeouts are reported with the misleading errno 10035 "would block" text [V].
15. `feof` is false while data is pending even though the peer has closed. Never write `while(!feof)` [V].
16. On Windows a refused connection takes about 2 s per address, and localhost means ::1 and then 127.0.0.1 [V].
17. Windows errno values are WinSock codes and errstr is localized [V].
18. DNS resolution is not covered by the connect timeout [K].
19. `fread` can return short reads on non-file streams [K].
20. On Windows, `max_execution_time` counts socket waits [K].
21. `stream_select` is unusable on proc_open pipes on Windows [V].
22. Closing with unread data sends an RST on Windows [V].
23. Large pipelined groups can deadlock [K].
24. Bare LF on the wire is rejected by modern MTAs [K].

**Crypto**
25. `openssl_sign` defaults to SHA-1 [V].
26. ext/openssl can load Ed25519 keys but cannot sign with them on 8.1 to 8.3. Use sodium, and sign SHA-256 of the header data [V].
27. On Windows, `openssl_pkey_new`, `openssl_csr_new` and `openssl_csr_sign` need `'config'`, and they leave stale errors in the queue even on success [V].
28. `random_bytes` throws a different exception class on 8.1 than on 8.2+ [K/V].

**Encoding**
29. `quoted_printable_encode` doesn't encode trailing whitespace at the end of input, and it encodes a bare LF as `=0A` [V].
30. The QP filter's defaults don't wrap lines [V].
31. `chunk_split` always appends the end string, and `chunk_split('')` returns `"\r\n"` [V].
32. `mb_encode_mimeheader` leaves structural specials raw and replaces invalid UTF-8 with "?" [V].
33. `iconv_mime_encode`'s Q mode leaves `"()` raw [V].

**Packaging and environment**
34. A two-level forward class chain in one file is fatal [V].
35. `strict_types` doesn't apply to callers [V].
36. `text=auto` plus `autocrlf` rewrites fixtures on checkout. Never use `PHP_EOL` for wire data [V].
37. `gethostname()` is not an FQDN. Fall back to an address literal for EHLO [V].
38. The dev box is 8.3 only, so 8.2+ features can slip in unnoticed [V].
39. `assert()` may be compiled out [K].
40. The php://temp spool directory may be unwritable [K].

---

## 11. Unverified; check before relying on it

- **Other PHP versions:** every [V] was on 8.3.3 only. On 8.1/8.2, check `mb_encode_mimeheader` output, IPv6 SAN matching, and the bracketed format from `stream_socket_get_name`.
- **Linux error strings and codes** (EPIPE 32, ECONNRESET 104, ETIMEDOUT 110).
- **Stream internals:**
  - whether the connect timeout is per address or total when a host resolves to several addresses;
  - whether the include guard works under opcache;
  - how `feof`'s liveness probe behaves on TLS streams;
  - whether `stream_get_line` keeps partial data buffered after a timeout.
- **OpenSSL:** whether there is any way to allow legacy renegotiation for old servers, and how the TLSv1_3 bit behaves with OpenSSL 1.0.2 builds.
- **Test cost:** how long spawning a `proc_open` child takes on Windows.

---

The experiment scripts can seed the test harness (fake server scenarios, proc_open launcher, certificate generation with a minimal config). They are in `C:\Users\Jerry\AppData\Local\Temp\claude\C--Users-Jerry-Documents-GitHub-tehsmtp\529c9912-2150-46db-9756-39369e838b5d\scratchpad\`:
- `server.php`
- `lib.php`
- `gencert.php`
- `sock.php`
- `tls.php`
- `tls2.php`
- `misc.php`
- `qp.php`
- `qp2.php`
- `hdr.php`
- `partial.php`
- `order.php`
- `chain.php`