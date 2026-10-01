# tehsmtp: SMTP protocol requirements checklist (client side)

**Legend**
- MUST / SHOULD / MAY / MUST NOT / SHOULD NOT: the RFC's own requirement level for a client. "(interop)" marks behaviour that real servers need even though no RFC requires it.
- **MUST\*** / **SHOULD\***: a tehsmtp design decision that is stricter than the RFC, or that fills a gap where the RFC says nothing. An audit should confirm the design adopts it. Dropping one needs a written reason.
- Terms used below:
  - **Session**: one TCP connection.
  - **TLS epoch**: the part of a session before or after STARTTLS.
  - **Transaction**: everything from MAIL through the final reply to end-of-data, or until RSET or a new EHLO.
- "5321 §x" means RFC 5321 section x. Other RFCs are cited by number.

---

## A. Transport and connection modes

1. **MUST\*** Offer these as explicit, mutually exclusive connection modes: `none` (plaintext), `starttls` (required), `implicit` (SMTPS). Opportunistic STARTTLS may exist only as its own named mode (`starttls-opportunistic`) and is never the default. Never pick the mode from how the server behaves. (3207; 8314 §3.3, §5.2)
2. SHOULD: default ports are 465 for implicit TLS, 587 for submission with required STARTTLS, and 25 for relay. (8314 §3.3/§7.3; RFC 6409)
3. **SHOULD\*** Detect the common port/mode mix-ups:
   - STARTTLS mode against an implicit-TLS port: the client waits for a 220 while the server waits for a ClientHello, so it hangs until the 5-minute greeting timeout.
   - Implicit mode against a plaintext port: OpenSSL fails with "wrong version number" because it received "220 …".
   - Map both to clear, specific errors.
4. MUST: the TCP connect timeout is configurable. The RFC doesn't set one, and it is separate from the 5321 §4.5.3.2 command timeouts. DNS resolution inside `stream_socket_client` is **not** limited by that timeout; see pitfall P44.
5. SHOULD: support IPv4, IPv6 and the bracketed IPv6 form in the URI (`tcp://[2001:db8::1]:587`). Optionally allow a local bind address (`socket.bindto`).
6. MAY: fail over across a list of hosts on connect failure or timeout, a 421 or 4xx greeting, or a network-level TLS failure. Do **not** fail over on recipient or message 5yz replies, or on certificate-verification failures unless explicitly configured. (5321 §5.1 intent, §4.5.4.1)
7. Out of scope (awareness only): direct delivery to MX hosts (5321 §5.1, §5.2; RFC 7505 null MX; RFC 7504 codes 521/556). If this is ever added:
   - sort MX records by preference and randomise equal ones;
   - fall back to A/AAAA only when no MX record exists;
   - treat a null MX (".") as a permanent failure;
   - an MX hostname comes from unauthenticated DNS, so it is not a valid TLS reference identity without MTA-STS or DANE.

## B. Greeting

8. MUST: read the whole greeting, which may span several lines (`220-…`), before sending anything. (5321 §3.1; §4.3.2 "CONNECTION ESTABLISHMENT S: 220 E: 554") Servers penalise clients that talk first (pregreet / early-talker checks).
9. MUST: on 220, proceed. Don't read capabilities from the banner text: a client acts on the code only (5321 §4.2). "ESMTP" in the banner is not a signal; always try EHLO.
10. SHOULD: on a 554 greeting, send QUIT, wait briefly for 221, then close. Treat it as permanent for that host. (5321 §3.1: the server MUST wait for QUIT)
11. MUST: on a 421 greeting, close without sending further commands. Treat it as temporary. (5321 §3.8, §4.2.2)
12. SHOULD: on a 521 greeting ("host does not accept mail", RFC 7504), treat it as permanent and close.
13. MUST: any other code, or a malformed greeting, is a protocol error; close the connection.
14. MUST: the greeting timeout is configurable and defaults to at least 5 minutes. (5321 §4.5.3.2.1)
15. MUST: in implicit TLS, read the greeting only after the TLS handshake and certificate verification have succeeded. (8314 §3.3)

## C. EHLO, HELO and client identity

16. SHOULD: open every session with EHLO (5321 §3.2, §4.1.4; App. F.3). MUST: send EHLO or HELO before any mail transaction. (5321 §4.1.1.1)
17. MUST: `ehlo = "EHLO" SP (Domain / address-literal) CRLF`, and `helo = "HELO" SP Domain CRLF`. The HELO grammar does **not** allow an address literal (5321 §4.1.1.1). If only a literal is available, the design must decide what HELO fallback sends; most servers accept a literal anyway.
18. MUST: the EHLO argument is the host's primary name, a fully qualified domain name, when one exists (5321 §2.3.5, §4.1.4). Otherwise SHOULD use an address literal such as `[192.0.2.1]` or `[IPv6:2001:db8::1]` (§4.1.3, §4.1.4). Local nicknames and unqualified names MUST NOT be used. (§2.3.5)
19. **SHOULD\*** Choose the name in this order:
   1. the configured name;
   2. `gethostname()`, only if it contains a dot, is valid letters-digits-hyphens syntax, and is not `localhost` or `localhost.localdomain`;
   3. a literal of the local socket address from `stream_socket_get_name($s, false)`, turning IPv4-mapped IPv6 into an IPv4 literal.

   **MUST NOT\*** take the name from HTTP request data (`HTTP_HOST`, and `SERVER_NAME` when it can be influenced by the client).
20. MUST: the EHLO domain is ASCII only (letters-digits-hyphens or an A-label), even when SMTPUTF8 will be used (6531 §3.7.1). Keep it to 255 octets or less (5321 §4.5.3.1.2), and reject SP, CR, LF and control characters.
21. MUST\*: use the same identity for every EHLO/HELO on a connection, both before and after TLS.
22. SHOULD: fall back to HELO on the same connection when EHLO gets 500 or 502 ("command not recognized", 5321 §3.2). The server must stay in its prior state (5321 §4.1.4). Otherwise:
   - 550 on EHLO is a permanent policy rejection.
   - 501 means the identity was rejected; fail, or optionally retry once with an address literal.
   - 421 or other 4yz is temporary; close.
23. **MUST\*** Refuse to fall back to HELO whenever the configuration or the message needs any extension: STARTTLS, AUTH, 8BITMIME for 8-bit content, SMTPUTF8, or DSN when marked required. This stops an attacker from forcing a downgrade by forging an EHLO error.
24. MAY (interop): if the server drops the connection after rejecting EHLO, reconnect once and send HELO directly.
25. MUST: after HELO the capability set is empty, so no extension commands or parameters may be used.
26. MUST: parse the 250 reply to EHLO as follows (ABNF in 5321 §4.1.1.1):
   - Line 1 is `Domain [SP ehlo-greet]` and is **not** a keyword.
   - Every later line is `ehlo-keyword *(SP ehlo-param)`.
   - A single-line `250 domain` means the server offers no extensions.
   - The domain on line 1 must never be used for TLS identity checks.
27. MUST: keywords are case-insensitive (5321 §2.4); normalise them to upper case. Ignore unknown keywords; they are never fatal.
28. SHOULD (interop): accept the legacy `AUTH=MECH1 MECH2` line and merge it with `AUTH …` lines. Merge duplicate lines, and treat mechanism names as case-insensitive.
29. MUST: parse SIZE as `[1*20DIGIT]` (RFC 1870 §3(3)):
   - 0 means "no fixed limit".
   - A missing value means "unknown".
   - A value above `PHP_INT_MAX` means unlimited (don't overflow).
   - A non-numeric value is ignored.
30. MUST: capabilities belong to one connection and one TLS epoch. Never cache them across connections or across STARTTLS. (3207 §4.2)
31. **MUST\*** Cap the number of lines and bytes accepted in an EHLO reply, since the server may be hostile.
32. MUST NOT: send EHLO in the middle of a transaction you intend to continue. A new EHLO resets the transaction exactly as RSET does. (5321 §4.1.4)
33. SHOULD: rely on what the server advertises. Servers MUST NOT advertise a feature and then answer 500/502 to it (5321 §4.2.4). If one does, report a server error; don't silently retry without the extension unless configured to.

## D. Reply parsing

34. MUST: `Reply-line = *(Reply-code "-" [textstring] CRLF) Reply-code [SP textstring] CRLF`, where `Reply-code = %x32-35 %x30-35 %x30-39`: first digit 2–5, second digit 0–5. (5321 §4.2)
35. MUST: "-" after the code means more lines follow. SP, or CRLF directly after the code, marks the last line. The last line may have no SP and no text (`250\r\n`), and clients MUST accept that. (5321 §4.2)
36. **MUST\*** Every line of a reply must carry the same 3-digit code (5321 §4.2 speaks of "the reply code"). A mismatch is a ProtocolException and the connection is closed, because it signals desync or injection.
37. MUST: reply lines end in CRLF. MAY (interop) accept a bare LF at the end of a *server* line, but never send one. A bare CR is never a line end.
38. MUST: reassemble the stream properly:
   - one reply may span several reads;
   - one read may contain several replies (pipelining) or part of the next reply.
   - Keep the leftover bytes in a buffer attached to the connection.
39. MUST\*: RFC 5321 limits server reply lines to 512 octets (§4.5.3.1.5), but the client SHOULD accept longer lines (interop), up to hard limits:
   - per line: at least about 12.3 KB, because 334 challenges carry SASL data (RFC 4954 §4 on maximum encoded size; 12288 octets is mentioned there);
   - lines per reply (e.g. 256) and bytes per reply.
   - Exceeding a limit raises ProtocolException.
40. MUST: EOF before or during a reply means the connection was lost. For the transaction, treat that as a 451 (5321 §3.8), except after end-of-data (see 51 and 181).
41. MUST: reply text is untrusted bytes. `textstring` is HT plus 32–126; UTF-8 may appear when SMTPUTF8 is in use (6531 §3.7.4). Sanitise it before it goes into logs, exceptions or HTML.
42. MUST: a code whose first digit isn't 2–5 (or whose second digit is above 5) is a fatal protocol error; end the transaction. (5321 §4.2)
43. MUST: base every decision on the code, never on the text. The exceptions are the address in the text of 251/551, and, where needed, 220, 221 and 421. (5321 §4.2) The text MAY be passed to the caller.
44. MUST: for a well-formed code the library doesn't recognise, act on its first digit. (5321 §4.2.1)
45. MUST: the only valid intermediate (3yz) replies are 354 (after DATA) and 334 (during AUTH). A 3yz anywhere else is a protocol error.
46. **MUST\*** Before sending a command, no unread reply bytes may be waiting other than replies still owed to pipelined commands. Unsolicited data that parses as a 421 is handled as a 421 (see section V); anything else is a protocol error (desync). This check is essential at STARTTLS; see 72.

## E. Reply code meaning and error classification

47. MUST: 2yz = done; 3yz = intermediate; 4yz = temporary failure; 5yz = permanent failure. (5321 §4.2.1) The second digit (x0z syntax, x1z information, x2z connection, x5z mail system) is informational only.
48. MUST: build the expected replies for each command from 5321 §4.3.2 and wire them into the state machine:
   - MAIL: 250 / 552, 451, 452, 550, 553, 503, 455, 555
   - RCPT: 250, 251 / 550, 551, 552, 553, 450, 451, 452, 503, 455, 555
   - DATA: 354 → 250 / 552, 554, 451, 452, 450, 550, 503
   - RSET: 250; NOOP: 250; QUIT: 221
   - Any command can also get 421 (§4.2.2) and 500/501/503.
49. **MUST\*** Classification table. Each entry records scope (session / transaction / recipient), permanence, whether it can be retried, and whether it points to a client bug. Auth codes are from 4954 §6.
   - **Success:** 220, 221, 235, 250, and 251 (on RCPT: accepted, will forward; the new path is in the text). 251/551 MUST NOT be followed automatically. (5321 §3.4, §7.4)
   - **421:** session, temporary; close the connection.
   - **432** (4.7.12): password change needed; authentication, temporary, user action required.
   - **450:** mailbox busy, or greylisting; recipient/transaction, temporary.
   - **451:** server-side error; temporary.
   - **452:** out of storage, or too many recipients; temporary. On RCPT it means stop and chunk; see 165. (1870 §6.2, §6.4)
   - **454:** TLS unavailable (3207 §4) or temporary auth failure (4.7.0).
   - **455:** server can't accommodate the parameters; temporary. (5321 §4.2.3)
   - **500, 501, 502, 503, 504** (and 500 5.5.6 "auth line too long"): permanent for that command, flagged **client bug / unsupported**; never counted as a recipient or policy failure.
   - **521 / 556:** host / domain does not accept mail (RFC 7504); permanent.
   - **530** (5.7.0): authentication or STARTTLS required; configuration error.
   - **534** (5.7.9), **535** (5.7.8), **538** (5.7.11): permanent configuration errors.
   - **550, 551, 553:** permanent; per recipient on RCPT, whole transaction on MAIL.
   - **552:** permanent for the message at MAIL or after DATA (1870 §6.2: declare the message undeliverable). **On RCPT it is ambiguous:** 5321 §4.5.3.1.10 says SHOULD treat it as temporary (the legacy "too many recipients" code), while 1870 §6.4 says a per-recipient size rejection is permanent. Resolve with the enhanced code: X.3.4 is permanent; otherwise treat it like 452.
   - **554:** permanent. At the greeting it means session rejected; on DATA or after "." it means "no valid recipients" or a policy rejection.
   - **555:** unrecognised MAIL/RCPT parameter; permanent and a **client bug**, because the library sent a parameter the server didn't advertise.
   - **Unknown 4yz/5yz:** classify by first digit.
50. MUST: classify transport failures. Refused, timed-out or reset connections, DNS failure and unexpected EOF are temporary ("as if 451", 5321 §3.8). A TLS failure caused by the network is temporary. A **certificate-verification failure is a permanent configuration error**, and the library must never retry it with weaker settings. A protocol violation gets its own category.
51. MUST: have a separate **UNKNOWN / possibly delivered** outcome for a timeout or lost connection after the final ".CRLF" was fully sent but before its reply arrived. Never retry it automatically by default. (5321 §4.5.3.2.6, §6.1; RFC 1047 on duplicate messages)
52. MUST: no automatic retry loops. Any built-in retry is opt-in, delayed, bounded, and only for attempts known not to have been delivered (5321 §4.5.4.1: MUST delay before retrying a destination). The library doesn't queue mail; queueing and retry policy belong to the caller.
53. MUST: when an earlier failure causes later ones (for example, MAIL fails and the pipelined RCPT/DATA then get 503), report the root cause. Don't report them as recipient-level permanent failures. (2920 §3.1)

## F. Enhanced status codes (RFC 2034, RFC 3463)

54. MUST: recognise the `ENHANCEDSTATUSCODES` EHLO keyword. (2034)
55. MUST: syntax is `class "." subject "." detail`, with class 2, 4 or 5, and subject and detail each `1*3digit` with **no leading zeros** (3463 §2). The code is at the start of the text and is followed by SP or the end of the line.
56. SHOULD: expect one on every 2xx/4xx/5xx line except the greeting and the replies to HELO/EHLO; never on 3xx (2034). Don't try to parse one out of the greeting, EHLO, 334 or 354 replies.
57. **MUST\*** Its class must match the first digit of the reply code (2034). On a mismatch or bad syntax, ignore the enhanced code (keep the raw text) and act on the basic code. (5321 §4.2)
58. SHOULD: every line of a multi-line reply carries the same enhanced code (2034). Use the first line's code and flag any mismatch.
59. MAY: parse enhanced codes even when the server didn't advertise them (many servers send them anyway), and mark them as unadvertised.
60. SHOULD: for an unknown detail, report the general meaning of its subject, X.Y.0 (3463). The subjects are X.0 other, X.1 addressing, X.2 mailbox, X.3 mail system, X.4 network/routing, X.5 protocol, X.6 content/media, X.7 security/policy.
61. SHOULD: use the enhanced code to refine a classification, never to override the basic code. Examples:
   - 5.1.1 bad mailbox; 5.1.10 null MX; 5.2.2 mailbox full; 5.3.4 message too big
   - 4.4.x network; 5.5.x protocol
   - 5.6.7 non-ASCII address not permitted (6531)
   - 4.7.x / 5.7.x policy
   - 5.7.8 bad credentials; 5.7.9 weak mechanism; 5.7.11 encryption required; 4.7.12 password change
   - vendor codes such as 5.7.139
   - The registry is RFC 5248.

## G. State machine and command order

62. MUST: use an explicit state machine with these states: DISCONNECTED, CONNECTING, TLS_HANDSHAKE, AWAIT_GREETING, GREETED, READY (capabilities known), STARTTLS_SENT, NEED_EHLO (after TLS, capabilities discarded), AUTH_IN_PROGRESS, IN_TRANSACTION (reverse path set, n recipients accepted), AWAIT_354, BODY_STREAMING, AWAIT_FINAL, QUIT_SENT, CLOSED, and **BROKEN**. "Authenticated" and "TLS active" are separate flags.
63. MUST: BROKEN is final. Enter it on any I/O error, timeout, protocol violation, 421, TLS failure, or aborted DATA. Close the socket and send nothing more. Recover only through an explicit reconnect.
64. MUST: order commands correctly:
   - MAIL only in READY with no open transaction, after EHLO/HELO, and after AUTH if AUTH is configured. (5321 §4.1.4)
   - RCPT only after a successful MAIL (or pipelined after it).
   - DATA only after at least one RCPT was accepted, unless pipelined. (2920 §3.1)
   - **Never send message data without a 354** (5321 §3.3).
   - A transaction ends at the final reply to end-of-data, or at RSET or a new EHLO. (5321 §4.1.4)
   - STARTTLS: only in READY, outside a transaction, at most once, before AUTH, and never under implicit TLS.
   - AUTH: outside a transaction and never after a successful AUTH (4954 §4, where the server answers 503); after TLS whenever TLS is configured.
   - QUIT is the last command of a session. (5321 §4.1.4)
65. **MUST\*** Catch API misuse locally with a LogicException instead of sending commands out of order. That way a 503 from the server always means a server problem or desync, never a library bug.
66. MUST: send RSET after any aborted or failed transaction before the next MAIL. A transaction with a failed RCPT phase is still open, and MAIL MUST NOT be sent while one is open. (5321 §4.1.4)
67. **MUST\*** If something fails inside the library while the body is being sent (for example, an attachment stream error), close the connection **without** sending the final "." and enter BROKEN. The message is not delivered. DATA has no in-band abort: a QUIT or RSET would just become part of the message, and sending "." would commit a truncated message.

## H. STARTTLS (RFC 3207)

68. MUST: send STARTTLS only if the current EHLO advertised it. In `starttls` (required) mode, a missing STARTTLS means QUIT and fail with "STARTTLS unavailable: possible stripping" (3207 §6). In opportunistic mode, continue in plaintext, mark the session insecure, and block AUTH (see 100).
69. MUST: send exactly `STARTTLS\r\n`, with no parameters. (3207 §4; the server answers 501 to parameters)
70. MUST: STARTTLS must be the last command of a pipelined group (3207 §4). The design never pipelines it at all.
71. MUST: handle the replies (3207 §4):
   - 220: continue.
   - 454, and any other 4yz/5yz: a local policy decision. Required mode sends QUIT and fails (temporary); opportunistic mode continues in plaintext.
   - 501: protocol error / client bug.
   - 421: close.
72. **MUST\*** Defend against response injection. After reading the 220 reply, and before the handshake:
   - the library's own read buffer must be empty, **and**
   - `stream_get_meta_data($s)['unread_bytes']` must be 0.

   If either fails, abort without a handshake. This is the CVE-2011-0411 class of attack; CVE-2021-38371 is the client-side case (Exim as sender), and the 2021 "NO STARTTLS" study found it in many clients. Read unbuffered (`stream_set_read_buffer($s, 0)`) or through the library's own buffer so that nothing is left in PHP's stream buffer.
73. MUST: after a 220, start the TLS handshake before sending any other SMTP command. (3207 §4)
74. MUST: if the handshake fails, close the socket immediately; the connection state is undefined, so don't send QUIT in plaintext. Never continue in plaintext on the same socket. A new plaintext connection is allowed only in opportunistic mode with an explicit `allowPlaintextFallback`, and never in required mode. (3207 §4: if TLS cannot be started the client SHOULD abort the connection)
75. MUST: verify the certificate chain and hostname before any further SMTP (3207 §4.1: decide immediately; 8314 §5.3; RFC 7817). If verification is not good enough: SHOULD send QUIT over TLS, then close. (3207 §4.1)
76. MUST: discard everything learned from the server before TLS: capabilities, the AUTH list, SIZE, PIPELINING, and any reliance on the greeting (3207 §4.2). Return to GREETED/NEED_EHLO.
77. **MUST\*** (3207 §4.2 says SHOULD) Send EHLO as the first command after TLS. **Don't wait for a new 220**: the server doesn't send one, so waiting would hang.
78. **MUST\*** Any bytes that arrive after the handshake and before the post-TLS EHLO is sent are a protocol error (injection or desync).
79. MUST: if STARTTLS is advertised again after TLS, ignore it (the server MUST NOT advertise it, 3207 §4.2). Never send STARTTLS twice.
80. MUST: if the post-TLS EHLO fails with 5yz, the client MAY fall back to HELO, but then AUTH and every other extension are impossible. Never go back to the pre-TLS capabilities.
81. SHOULD: require TLS 1.2 or later (8314 §4.1/§5; RFC 8996 forbids 1.0/1.1) and prefer TLS 1.3 (RFC 9325). In PHP use `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT`. Don't use the `TLS_CLIENT` / `SSLv23` aliases, whose meaning changed between PHP versions.
82. MUST: the TLS handshake has its own configurable timeout.
83. SHOULD: give the caller the negotiated protocol, cipher and peer certificate (`capture_peer_cert`).

## I. Implicit TLS and certificate checking (RFC 8314, 7817, 6125/9525)

84. MUST: in implicit TLS, start the handshake immediately after TCP connect, before reading anything, with SNI set to the configured host. (8314 §3.3)
85. MUST NOT: send STARTTLS on an implicit-TLS connection. Ignore the capability if the server advertises it.
86. MUST: check the certificate against the hostname exactly as the caller configured it. Not the resolved IP, not reverse DNS, not a CNAME target, not an MX-derived name. (4954 §14; 7817 §3; 6125, now RFC 9525)
87. MUST: set the PHP TLS context to `verify_peer=true`, `verify_peer_name=true`, `peer_name=<host>`, `allow_self_signed=false`, `SNI_enabled=true`. Make `cafile`/`capath` configurable, with the system store or `openssl.cafile` as default. Keep compression disabled.
88. **MUST\*** Insecure settings (verification off, self-signed allowed, a `peer_name` override) are available only as an explicit opt-in with a clearly insecure name. Even then, **AUTH stays blocked** unless a second, separate opt-in is given. (4954 §14: MUST NOT authenticate with PLAIN when certificate verification fails)
89. MAY: support pinning by SPKI or certificate fingerprint as an *extra* check. A pin that replaces normal certificate-chain validation falls under the insecure settings in item 88. (8314 §5.4)
90. MUST: when connecting to an IP address, verification needs either an IP subjectAltName in the certificate or an explicit `peer_name`.
91. SHOULD: never fall back to cleartext silently. A session that requires TLS must enforce it from start to finish. (8314 §5.2)

## J. AUTH in general (RFC 4954)

92. **MUST\*** Use only mechanisms listed in the **post-TLS** EHLO AUTH line (4954 §3). If credentials are configured and no acceptable mechanism is offered, fail. Never fall back to sending unauthenticated.
93. MUST: `AUTH SP mechanism [SP initial-response]`. The initial response is RFC 4648 base64 with no line breaks, and a zero-length initial response is sent as `=`. (4954 §4)
94. MUST: if including the initial response would make the AUTH line longer than 512 octets, don't include it. Send `AUTH mech`, wait for an empty `334 `, then send the response on its own line. (4954 §4)
95. MUST: a challenge is `334 SP base64`, with nothing but base64 in the text (4954 §4). Both `334 ` and a bare `334` mean an empty challenge. Decode strictly (`base64_decode($t, true)`), and cancel with `*` if decoding fails.
96. MUST: send one base64 line per challenge. Response lines are **not** bound by the 512-octet command limit, and the library must handle each mechanism's maximum encoded size. (4954 §4)
97. MUST: to cancel, send a line containing only `*`; expect 501. (4954 §4)
98. MUST: never send AUTH inside a transaction, and never after a successful AUTH; both get 503 (4954 §4). After a failed AUTH, the client MAY try again with other credentials or another mechanism (4954 §4), a bounded number of times.
99. MUST: 235 means authenticated; 334 means the next step. For failures:
   - 432 and 454: temporary.
   - 534, 535, 538: permanent configuration errors.
   - 530: TLS or authentication required.
   - 504: unsupported mechanism.
   - 500 5.5.6: auth line too long.
   - 501: cancelled or undecodable.
100. **MUST\*** Send passwords (PLAIN, LOGIN) and bearer tokens (XOAUTH2) only over TLS with a verified certificate and hostname (4954 §14; 4616: PLAIN "should not be used without adequate data security protection"). Plaintext AUTH needs an explicit `allowInsecureAuth`, for example for a relay on localhost.
101. MUST: PLAIN, LOGIN and XOAUTH2 negotiate no SASL security layer, so no new EHLO is needed after AUTH. If a future mechanism does add a layer, discard capabilities and send EHLO again. (4954 §4)
102. SHOULD: prefer mechanisms in this order: XOAUTH2 (when a token provider is configured), then PLAIN, then LOGIN. The caller can restrict the list. CRAM-MD5, DIGEST-MD5 and similar are out of scope.
103. SHOULD NOT: move on to another mechanism with the same credentials after a 535, because repeated failures risk an account lockout. MAY do so after 504 or 534.
104. MAY (4954 §4 allows pipelining AUTH PLAIN with an initial response). **SHOULD NOT\*** do it in tehsmtp: keep AUTH as a point where the client waits for the reply.
105. MAY: add the MAIL FROM `AUTH=` parameter (4954 §5): an xtext-encoded mailbox, or `<>`, and only if AUTH was advertised. Off by default.
106. MUST: redact the AUTH line and every response line up to the final reply in logs, transcripts and exceptions.

## K. PLAIN (RFC 4616)

107. MUST: the message is `[authzid] %x00 authcid %x00 passwd` in UTF-8. NUL MUST NOT appear inside any field (4616 §2); reject input that contains one, because it would shift the field boundaries.
108. SHOULD: leave authzid empty unless the caller explicitly asks to act as another identity.
109. SHOULD: authcid and passwd must not be empty (the grammar is `1*SAFE`). Servers MUST accept up to 255 octets per field, so warn about longer values. (4616 §2)
110. SHOULD: SASLprep (RFC 4013; now PRECIS, RFC 8265) is RECOMMENDED (4616 §2). PHP core has no stringprep, so send the UTF-8 exactly as given, optionally normalised with `intl` Normalizer when that extension is present, and document this.
111. MUST: send the initial response when it fits in 512 octets; otherwise use two steps with an empty 334. A **non-empty** 334 challenge during PLAIN means cancel with `*` and raise a protocol error.
112. MUST: check that each field is valid UTF-8 (`preg_match('//u')` or mbstring).

## L. LOGIN (non-standard; draft-murchison-sasl-login)

113. SHOULD: use LOGIN only when PLAIN isn't offered, or when the caller explicitly chooses it.
114. MUST: the exchange is `AUTH LOGIN` → 334 (username prompt) → base64(user) → 334 (password prompt) → base64(pass) → 235 or an error.
115. MUST: answer by step number, not by the prompt text, which varies ("Username:", "username:", "User Name", localised versions). The prompts MAY be decoded for debugging.
116. SHOULD NOT: use the initial-response form `AUTH LOGIN <b64user>` by default; not every server supports it.
117. MUST: a third 334 challenge means cancel with `*` and fail.
118. MUST: an empty value is sent as an empty line (the `=` form is only for an initial response). SHOULD reject an empty password locally.

## M. XOAUTH2 (Google / Microsoft documentation)

119. MUST: look for `XOAUTH2` in the AUTH list; mechanism names are case-insensitive.
120. MUST: the response is `base64("user=" U "\x01" "auth=Bearer " T "\x01\x01")`. Send it as one continuous base64 line; the line breaks in the vendor docs are there only for readability.
121. MUST: check the inputs. U must be non-empty with no `\x01`, CR, LF or NUL. T must be non-empty and match the RFC 6750 §2.1 token character set `[A-Za-z0-9\-._~+/]+=*`, with no whitespace.
122. MUST: choose between one step and two:
   - If `AUTH XOAUTH2 <b64>` fits in 512 octets, the client MAY send it in one step (Google's documented form).
   - Otherwise it MUST use two steps (RFC 4954 §4): `AUTH XOAUTH2` → `334` or `334 ` → the base64 line. Microsoft documents this two-step exchange for SMTP.
   - Microsoft Entra tokens are usually over 1 KB, so two steps will be the common case.
   - Make it configurable (auto / always one step / never) for servers that get one form wrong.
123. MUST: failure path. After the server receives the credentials, it may reply `334 <base64 JSON>`. The client MUST then send an **empty line (just CRLF), not `*`**, and read the final reply (typically 535 5.7.8 or 5.7.3; possibly 454 4.7.0). A client that doesn't know about this step hangs.
124. SHOULD: decode the JSON (ext/json is always present in PHP 8) into `{status, schemes, scope}` and pass it to the caller. Status 401 means the token is invalid or expired and should be refreshed; 400 means a bad request. Failure to parse the JSON is not fatal.
125. MUST: in the two-step form, the reply after the base64 line can be 235, a 334 with JSON (answer with an empty line), or a 5yz directly. Example: Microsoft's `535 5.7.139 … SmtpClientAuthentication is disabled` is a configuration error and not retryable.
126. MUST: the library never fetches or refreshes tokens itself. SHOULD accept a token-provider callable that is called at AUTH time, so every connection and reconnect gets a fresh token. MAY, when the JSON status is 401, call the provider once with `forceRefresh` and retry AUTH in the same session (allowed after a failure, 4954 §4), at most once.
127. MUST: treat the token as a credential: the TLS and verification rules in 100 apply, it is redacted, and it never appears in exception messages.
128. Note: for Microsoft shared mailboxes, U is the shared mailbox's address. OAUTHBEARER (RFC 7628) is out of scope and could be added later.

## N. PIPELINING (RFC 2920)

129. MUST: pipeline only if the **current, post-TLS** EHLO advertised PIPELINING. (2920 §3)
130. MUST: never pipeline before both the greeting and the EHLO reply have arrived. Placement rules (2920 §3.1):
   - EHLO, DATA, VRFY, EXPN, TURN, QUIT and NOOP may only be the **last** command of a group.
   - RSET, MAIL and RCPT may appear anywhere in a group.
   - Commands from other extensions (STARTTLS, AUTH, BDAT) are last-only unless their own RFC says otherwise (3207 §4; 4954 §4).
131. SHOULD: the standard group for one message is `[RSET] MAIL RCPT×n DATA`. The message body may be the first "command" of a group (2920 §3.1), so body + "." + the next message's MAIL… is possible. That optimisation MAY be offered and is off by default.
132. MUST: match replies to commands by counting them in order. Multi-line replies MUST be handled. **Matching by code or text is expressly forbidden.** (2920 §3.1)
133. MUST: read and check **every** reply in the group, even after an early failure. (2920 §3.1)
134. MUST: never assume DATA will fail just because every RCPT did. If DATA gets 354 while no recipient was accepted (or MAIL failed), send `.\r\n` at once with no content, read that reply, then RSET. If DATA was correctly rejected (503/554), just send RSET. (2920 §3.1)
135. MUST: avoid deadlock. With blocking I/O, every group must fit in the TCP window (2920 §3.1; a safe assumption is about 4 KB). Either limit each group (for example to 4000 octets or less) and split long recipient lists across several groups, or use non-blocking writes with `stream_select`, reading replies while writing.
136. **MUST\*** If the caller wants all-or-nothing delivery, **don't pipeline DATA**. Send DATA only after checking the RCPT results, because once 354 arrives the only choices are to commit the message or drop the connection.
137. MUST: a 421 or EOF in the middle of a group belongs to the current command. Every command still waiting gets "421 / connection lost" as its result, and the connection enters BROKEN.
138. MUST: each expected reply in a group gets its own timeout (MAIL and RCPT 5 minutes each, DATA 2 minutes), not one timeout for the whole group.
139. SHOULD: a server that sends the wrong number of replies causes a ProtocolException. MAY allow pipelining to be disabled per host.
140. MUST: pipelining must never change the outcome: the per-recipient results must be identical with and without it.

## O. MAIL FROM and its parameters

141. MUST: `MAIL FROM:<reverse-path>[SP params]CRLF`, with **no space on either side of the colon**. (5321 §3.3, §4.1.1.2, §4.1.2) The verb is case-insensitive; send it in upper case.
142. MUST: the reverse path is either a Path or `<>` (the null sender; 5321 §4.5.5). The caller must be able to ask for `<>` explicitly.
143. MUST: an envelope address is the bare addr-spec in angle brackets: no display name, comments, folding whitespace, group syntax or obsolete route. Clients SHOULD NOT generate source routes (5321 §4.1.1.3, App. F.2), so reject input that contains one.
144. MUST: `esmtp-param = keyword ["=" value]`, where the value is `1*(%d33-60 / %d62-126)`: no SP, no "=", no control characters (5321 §4.1.2). A parameter may not appear twice.
145. MUST: send only the parameters of extensions the current EHLO advertised. Otherwise the server answers 555, 501 or 504. (5321 §2.2; the extension RFCs)
146. SIZE (RFC 1870):
   - SHOULD send it whenever SIZE is advertised.
   - The value is the **exact octet count after CRLF normalisation and DKIM signing, excluding added dots and the final ".CRLF"** (1870 §5).
   - **MUST\***: if the advertised limit is above 0 and the message is larger, don't start the transaction. Fail it permanently (5.3.4) locally, since the server would answer 552 (1870 §6.2).
   - SIZE may add 26 characters to the MAIL line. (1870 §3(5))
147. MUST: in reply to MAIL, 452 means send RSET or QUIT and treat it as temporary; 552 means send RSET or QUIT and declare the message undeliverable. (1870 §6.2)
148. BODY (RFC 6152):
   - **MUST** send bytes ≥ 0x80 in DATA only if 8BITMIME was advertised **and** `BODY=8BITMIME` was sent. (5321 §2.4: a client MUST NOT transmit high-bit data without the extension; 6152 §3)
   - SHOULD declare `BODY=8BITMIME` whenever the content has any 8-bit part.
   - MAY send `BODY=7BIT`.
   - Never send BINARYMIME: it requires CHUNKING/BDAT (RFC 3030), which is out of scope.
149. MUST: if the message has 8-bit content and 8BITMIME wasn't advertised, 6152 §3 allows two choices: convert to 7-bit (quoted-printable or base64), or fail permanently. **Any conversion must happen before DKIM signing.** The transport layer must never re-encode a signed message.
150. SMTPUTF8 (RFC 6531):
   - MUST send the `SMTPUTF8` parameter (it has no value) whenever an envelope address or any header field is non-ASCII (6531 §3.4), and only if it was advertised.
   - A server that offers SMTPUTF8 MUST also offer 8BITMIME (6531 §3.1(8)). Because UTF-8 headers are 8-bit, also send `BODY=8BITMIME`.
   - SMTPUTF8 may add 10 characters to the MAIL line. (6531 §3.1(5))
151. MUST: if SMTPUTF8 is needed but not offered, fail with a clear error (6531 §3.2: a submission server may choose how to handle this; other servers SHOULD reject). Addresses are never downgraded automatically (ALT-ADDRESS, RFC 5336, is obsolete).
   - MAY avoid needing SMTPUTF8 when only the domain is non-ASCII, by converting it to A-labels (6531 §3.7). That needs `intl`'s `idn_to_ascii`, which is optional, or an in-house Punycode (RFC 3492) with IDNA2008 checks.
   - A non-ASCII local part can never be downgraded.
152. DSN (RFC 3461):
   - MUST send `RET=FULL|HDRS` and `ENVID=xtext` only when DSN is advertised, each at most once (3461 §4.3).
   - ENVID is at most 100 characters (§4.4).
   - xtext (§4): characters 33–126 other than "+" and "=" pass through; every other byte becomes "+HH" with upper-case hex.
153. **SHOULD\*** If DSN is requested but not offered, the behaviour is configurable: fail, or drop the parameters. Dropping matches the rule for relays in 3461 §5.2.2(a). The default is to drop them and record a warning in the result.
154. MAY: the `AUTH=` parameter (see 105).
155. MUST: before sending, check the limits:
   - the MAIL line is at most 512 plus the allowance of each extension used (SIZE +26, SMTPUTF8 +10, DSN per 3461);
   - path at most 256 octets, local part at most 64, domain at most 255. (5321 §4.5.3.1.1–.4)
156. MUST: on 250, continue. 4yz (451, 452, 455, 421) is temporary. 5yz (550, 552, 553, 555, 501, 503, 530) is permanent or a configuration error. Without pipelining, a failed MAIL is followed by no RCPT or DATA, and by RSET before the next message.

## P. RCPT TO, its parameters, and partial failure

157. MUST: `RCPT TO:<forward-path>[SP params]CRLF`, with no space around the colon. The special address `<Postmaster>` (no domain) is allowed. (5321 §4.1.1.3)
158. MUST: send one RCPT per envelope recipient. The recipient list (To, Cc and Bcc) is passed to the transport separately from the headers. Bcc never appears in the headers. (5321 §7.2; this is enforced on the MIME side)
159. SHOULD: remove duplicate recipients: exact match on the local part, case-insensitive on the domain. **Keep the local part's case as given** (5321 §2.4).
160. NOTIFY: MUST be sent only with DSN. It is either `NEVER` alone or a comma-separated list of SUCCESS, FAILURE and DELAY with no repeats (3461 §4.1), at most once per RCPT.
161. ORCPT: MUST be sent only with DSN. Format is `addr-type ";" xtext(address)`: `rfc822` for ASCII addresses, `utf-8` (RFC 6533) for UTF-8 addresses, and only when SMTPUTF8 is in use. The whole parameter is at most 500 characters. (3461 §4.2)
162. MUST: an RCPT line is at most 512 characters plus the DSN allowance. Servers that support DSN must accept lines of at least 1036 characters. (3461 §5.4)
163. MUST: every recipient gets its own result: accepted (250/251), rejected permanently (550, 551, 553, 556, other 5yz), or deferred (450, 451, 452, other 4yz). Each result carries the code, enhanced code and text.
164. MUST: 251 counts as accepted; 551 counts as rejected. **Never resend automatically to the address given in the text** (5321 §3.4, §7.4); it MAY be passed to the caller.
165. MUST: a 452 "too many recipients" (and a 552 on RCPT, per 5321 §4.5.3.1.10) means:
   1. stop sending RCPTs in this transaction; pipelined RCPTs after it that fail are *deferred*, not rejected;
   2. finish the transaction for the recipients already accepted;
   3. send the rest in a new transaction on the same session.

   Servers MUST accept at least 100 recipients, and clients SHOULD be prepared to send in chunks of 100. (5321 §4.5.3.1.8)
166. SHOULD: the maximum recipients per transaction is configurable, default 100. MAY also respect `RCPTMAX` from RFC 9422 (LIMITS). Every chunk sends identical message bytes, so one DKIM signature covers all of them.
167. MUST: partial-failure policy:
   - Default: go ahead if at least one recipient was accepted.
   - Optional all-or-nothing: send RSET if any recipient was rejected. This requires sending DATA without pipelining (see 136).
   - With no recipients accepted, send no DATA (without pipelining), send RSET, and report that all failed.
168. MUST: the final DATA outcome applies only to the recipients that were accepted. The result object reports the envelope-level outcome and every recipient's result. It MUST NOT collapse a partial success into a plain true or false.
169. MUST: a 503 on RCPT after a failed MAIL is reported against the MAIL failure (see 53).

## Q. DATA, dot-stuffing, CRLF and line limits

170. MUST: send `DATA\r\n` and wait for 354 (2-minute timeout, 5321 §4.5.3.2.4). On any 4yz/5yz, send no content. (5321 §3.3)
171. MUST: line endings are normalised while the message is **built, before DKIM signing**. Every line ends in CRLF; each bare LF and each bare CR becomes CRLF (or, by policy, is rejected). Clients MUST NOT transmit bare CR or LF. (5321 §2.3.8)
172. MUST: the transport layer checks what it is given: no bare CR, no bare LF, no NUL (NUL is excluded from 7bit/8bit data: RFC 2045 §2.7–2.8, RFC 6152). If the check fails, throw before sending; never "repair" a message after it was signed.
173. MUST: every line is at most 1000 octets including CRLF (998 plus CRLF), **not counting the dot added for transparency** (5321 §4.5.3.1.6; RFC 5322 §2.1.1). The MIME builder keeps lines within this by encoding and folding. The transport checks and throws, and never wraps lines silently.
174. MUST: dot-stuffing: every line that starts with "." gets one more "." added in front, **including the very first line** (5321 §4.5.2). Do it as a streaming transform that remembers whether it is at the start of a line across chunk boundaries, including a CR at the end of one chunk and LF at the start of the next.
175. MUST: end the data correctly:
   - If the content doesn't end in CRLF, add one; the originating client MUST either reject the message or add the CRLF (5321 §4.1.1.4).
   - Then send `.\r\n`.
   - **MUST NOT** add an extra CRLF when the content already ends in one.
176. MUST: the only end-of-data sequence ever sent is CRLF "." CRLF. With 171–175 in place, caller content can never produce one early. This is the defence against SMTP smuggling (bare-LF variants such as `\n.\n`, `\n.\r\n`, `\r\n.\n`, `\r.\r`).
177. MUST: write the body in moderate chunks (8–64 KB), looping until every byte of each chunk is written, because `fwrite` can write only part of it. Each write is limited by the 3-minute data-block timeout. (5321 §4.5.3.2.5)
178. MUST: the timeout for the final reply is configurable and defaults to at least 10 minutes. Document that a shorter value raises the risk of duplicate delivery. (5321 §4.5.3.2.6)
179. MUST: the final reply means (5321 §4.2.5):
   - 2yz: the server has taken responsibility; success. Keep the text, which often holds the queue ID.
   - 4yz: not accepted; the client still owns the message and may retry later.
   - 5yz: not accepted; SHOULD NOT retry to the same server without changing the message or someone reviewing it.
180. MUST: if a write fails mid-body (EPIPE, reset), briefly try to read any reply the server already sent (it may explain, e.g. 552 or 554), then enter BROKEN. The outcome is *not delivered*: temporary, unless that reply was a 5yz.
181. MUST: a timeout or EOF after "." was fully sent and before the final reply gives the UNKNOWN outcome (see 51).
182. MUST: 8-bit bytes only with `BODY=8BITMIME` (see 148); UTF-8 header fields (RFC 6532) only with SMTPUTF8.
183. SHOULD: the message contains no `Return-Path` header (5321 §4.4) and no `Bcc` header (5321 §7.2). This is checked against the MIME builder's output.
184. MUST: the SIZE value is counted over exactly the bytes streamed, before dot-stuffing. If the declared and actual sizes differ, the server may answer 552. (1870 §6.3)
185. Note: servers must accept messages of at least 64 KB (5321 §4.5.3.1.7). Don't assume any larger limit unless SIZE says so.

## R. Command syntax, limits and injection

186. MUST: every command line is at most 512 octets including CRLF (5321 §4.5.3.1.4), plus the allowances of negotiated extensions (1870 +26; 6531 +10; 3461 §5.4). AUTH continuation lines are exempt. (4954 §4)
187. **MUST\*** Check every command argument the caller can influence: EHLO name, addresses, ESMTP values, and the AUTH user, password and token before encoding. None may contain CR, LF, NUL, other C0 control characters or DEL. Commands are assembled only from checked parts, and any raw or custom command API applies exactly the same checks.
188. MUST: commands end with exactly CRLF and are ASCII. The one exception is UTF-8 in addresses, allowed only in a transaction whose MAIL carried `SMTPUTF8`. (6531 §3.3)
189. MUST: write the local part as a dot-string when possible, otherwise as a quoted string using qtextSMTP / quoted-pairSMTP (5321 §4.1.2). Keep its case (§2.4). At most 64 octets.
190. MUST: a domain is letters-digits-hyphens, an A-label, or an address literal (IPv4, `IPv6:…`, or general form; 5321 §4.1.3). U-labels are allowed only with SMTPUTF8. (6531 §3.3, §3.7)
191. SHOULD NOT: implement VRFY, EXPN, HELP, TURN or ETRN (5321 §3.5, §7.3; TURN is deprecated, App. F.1). Never send SEND, SOML or SAML. (App. F.6)

## S. RSET, NOOP, QUIT and connection lifetime

192. MUST: RSET clears the transaction and expects 250 (5321 §4.1.1.5); anything else means enter BROKEN and close. Use it after an aborted transaction, optionally as a health check before reusing an idle connection, and anywhere in a pipelined group.
193. MAY: use NOOP as a keep-alive or health check; it expects 250 and must be last in a pipelined group. (5321 §4.1.1.9; 2920 §3.1)
194. MUST: QUIT is the last command. The client MUST NOT close the connection deliberately before sending QUIT, and SHOULD wait for 221 (5321 §4.1.1.10). Give QUIT a short timeout (5–30 s), ignore any error, then close.
195. MUST: skip QUIT in BROKEN (after a 421, a TLS failure, an aborted DATA or a desync); just close.
196. SHOULD: in `__destruct`, send QUIT on a best-effort basis if the connection is READY. **Never throw from a destructor**, and register no global state.

## T. Timeouts (5321 §4.5.3.2)

197. MUST: timeouts apply per command, never to the whole transaction. SHOULD be easy to reconfigure. (5321 §4.5.3.2)
198. MUST: default values:

   | Stage | Default | Source |
   |---|---|---|
   | Greeting | 5 min | §4.5.3.2.1 |
   | MAIL | 5 min | §4.5.3.2.2 |
   | RCPT | 5 min | §4.5.3.2.3 |
   | DATA reply (354) | 2 min | §4.5.3.2.4 |
   | Each body write | 3 min | §4.5.3.2.5 |
   | Final reply after "." | 10 min | §4.5.3.2.6 |
   | EHLO, HELO, STARTTLS, AUTH steps, RSET, NOOP | 5 min, configurable | not set by the RFC |
   | QUIT | short | not set by the RFC |
   | TCP connect, TLS handshake | configurable (e.g. 30 s / 60 s) | not set by the RFC |

   The server's own idle timeout is 5 minutes (§4.5.3.2.7), which limits how long a connection can sit unused before reuse.
199. SHOULD: offer an "interactive" profile with shorter timeouts, with the duplicate-delivery warning attached to the final-reply timeout.
200. MUST: a timeout moves the connection to BROKEN. Classify by stage: before "." is temporary; after "." is UNKNOWN.
201. **MUST\*** Each reply has an **absolute deadline**, not only a per-read timeout. `stream_set_timeout` restarts on every read, so a server that trickles one byte at a time would never trip it. Also:
   - check `stream_get_meta_data()['timed_out']` after reads;
   - confirm that the TLS handshake respects the stream timeout;
   - the library must never call `set_time_limit`;
   - document that on Windows `max_execution_time` counts wall-clock time, so a 10-minute wait would exceed PHP's default.

## U. Reusing a connection for several messages

202. MUST: allow several transactions per session. After the final reply to ".", the next MAIL may follow directly. After a failed or aborted transaction, send RSET first. (5321 §4.1.4)
203. MUST: before reusing an idle connection, check that the socket is alive and no unsolicited data is waiting (non-blocking read). EOF or a 421 means reconnect; any other data means BROKEN. SHOULD send RSET or NOOP after an idle period, kept well under the server's 5-minute idle timeout.
204. MUST: handle per-connection limits set by the server (for example a 421 4.7.x "too many messages", or 451/452 after N messages) by reconnecting for the remaining messages. A message that got its negative reply **before** "." was sent was not delivered, so it may be retried on the new connection (opt-in). RFC 9422's MAILMAX MAY be respected.
205. MUST: a reconnect repeats the whole setup: greeting, EHLO, STARTTLS, EHLO, AUTH. Capabilities and auth state are never carried over.
206. MUST: a session belongs to one combination of host, port, TLS mode, TLS verification settings, EHLO name and auth identity. A session authenticated as identity A is never used for identity B.
207. **SHOULD NOT\*** use PHP persistent sockets (`pfsockopen` or `STREAM_CLIENT_PERSISTENT`): their state across requests is unknown (half-finished transactions, another tenant's AUTH). If they are ever supported, the library MUST send RSET, re-check the state, and key the socket by identity.
208. MUST: document that a connection must not be shared across `pcntl_fork` children or threads.

## V. 421 and lost connections

209. MUST: a 421 can come in reply to any command, including the greeting, EHLO, AUTH, MAIL, RCPT, DATA and end-of-data, and can also arrive unprompted while idle. The server closes the connection after it. (5321 §4.2.2, §4.3.2)
210. MUST: on a 421:
   - stop sending and close; QUIT is optional and best-effort only;
   - enter BROKEN;
   - the current transaction and every pipelined command still waiting fail temporarily;
   - a 421 in reply to end-of-data means the message was not accepted (temporary). (5321 §4.2.5)
211. MUST: a close, reset or other failure the client didn't cause is treated as a 451 (5321 §3.8), except in the after-"." UNKNOWN case.
212. MUST: a 421 during AUTH is a temporary authentication failure.
213. SHOULD: a 421 at the greeting or EHLO moves on to the next host, if one is configured.

## W. Error and result model

214. MUST: exceptions and results carry structured fields: stage, command (redacted), reply code, enhanced code, reply lines, scope, classification (success / transient / permanent / unknown), a retry hint, whether any data was committed, per-recipient results, and TLS details. Suggested types:
   - `TransportException` (connect, I/O, timeout)
   - `TlsException` (handshake, verification)
   - `ProtocolException` (malformed or unexpected reply, desync, injection detected)
   - `AuthenticationException`
   - `SmtpReplyException` (negative reply)
   - `SendResult` for partial success
215. MUST: keep "client bug or unsupported" (500–504, 555) separate from policy and mailbox errors.
216. MUST: PHP stream warnings (`fwrite` EPIPE, `stream_socket_client` failures, TLS errors via `openssl_error_string()`) become typed exceptions through an error handler that is installed only around the call and then restored. Never leave a global handler in place, and never let warnings through.
217. SHOULD: offer a hook that receives the raw transcript for debugging, already redacted.

## X. Logging and redaction

218. MUST: redact the AUTH initial response, every AUTH response line up to the final reply, bearer tokens and passwords. Don't log message bodies by default.
219. MUST: strip or escape CR, LF, ESC and other control characters in server text before logging it (log and terminal injection). Document that callers must HTML-escape it before display.
220. SHOULD\*: mark credential parameters with `#[\SensitiveParameter]`. PHP 8.1 ignores the attribute, and PHP 8.2+ uses it to keep them out of stack traces.

## Y. MTA-STS, DANE and REQUIRETLS (awareness only)

221. MUST NOT: claim MTA-STS (RFC 8461) or DANE (RFC 7672) support. Both apply to delivery to MX hosts on port 25.
222. SHOULD: give callers hooks to enforce such policies themselves: required TLS, a custom verification callback or expected-name override, and a set of pins, per connection.
223. Note: DANE needs DNSSEC-validated TLSA lookups, and `dns_get_record` doesn't expose DNSSEC validation (no AD bit), so DANE can't be done here. MTA-STS (a TXT record plus an HTTPS policy fetch and cache) could be written in pure PHP but is out of scope. Plain opportunistic TLS on port 25 offers **no** protection against an attacker in the middle.
224. Note: REQUIRETLS (8689), CHUNKING/BINARYMIME (3030), DELIVERBY (2852), MT-PRIORITY (6710), FUTURERELEASE (4865) and LIMITS (9422; MAY inform chunking) are recognised and otherwise ignored.

## Z. PHP runtime notes for the protocol side

225. `openssl` is needed for both TLS modes (and for RSA DKIM). Without it only `none` is available: TLS modes fail when configured, and AUTH is blocked unless the insecure opt-in is given.
226. `json` is always present in PHP 8.0+ and decodes the XOAUTH2 error.
227. `intl` is optional: `idn_to_ascii` for IDN-to-A-label conversion and Normalizer as a rough stand-in for SASLprep. Without it, reject non-ASCII domains unless SMTPUTF8 is in use.
228. `mbstring` and `iconv` are optional; `preg_match('//u')` is the fallback for UTF-8 checks. Don't depend on `ctype`, which can be disabled; PCRE is always available.
229. Use `tcp://` with `stream_socket_enable_crypto` for **both** TLS modes, so there is one code path with an explicit context. Read through the library's own capped line buffer: `fgets` without a length has no memory limit. At STARTTLS, check `unread_bytes`. Loop `fwrite` until everything is written. If non-blocking pipelining is chosen, use `stream_select`.
230. The IPv6 format returned by `stream_socket_get_name` (used for the EHLO literal) must be parsed carefully and tested on both address families.

---

## Pitfalls and attack surface

- **P1. STARTTLS stripping.** An attacker in the middle can remove or rename the STARTTLS capability, forge a 454, or forge a 5xx to EHLO to force HELO. Required mode must fail closed (68, 23, 71). Opportunistic mode gives no protection against this attack and must never carry AUTH.
- **P2. STARTTLS response/command injection.** Plaintext sent before the handshake gets treated as if it arrived over TLS. Examples: CVE-2011-0411 (Postfix, server side); CVE-2021-38371 (Exim acting as a client); many clients in "NO STARTTLS" (USENIX Security 2021). PHP-specific: `fgets` can leave injected bytes in PHP's stream buffer, and they are returned *after* `stream_socket_enable_crypto`. Mitigation in 72 and 78.
- **P3. Trusting pre-TLS capabilities** (AUTH list, PIPELINING, SIZE) after STARTTLS: an attacker controls them. Discard them (76).
- **P4. After STARTTLS:** not sending EHLO again, or waiting for a second 220 greeting that never comes (the connection hangs).
- **P5. Continuing in plaintext after a failed TLS handshake**, on the same socket or by silently reconnecting without TLS.
- **P6. Certificate-checking mistakes:** `verify_peer_name` off; wrong `peer_name` when connecting by IP; trusting a name derived from MX or CNAME records; a missing CA bundle (Windows or containers); legacy `crypto_method` constants; `allow_self_signed`.
- **P7. Credentials over plaintext or to an unverified server.** LOGIN's base64 is encoding, not encryption.
- **P8. Credentials leaking** through logs, exception messages, debug transcripts or stack-trace arguments (220).
- **P9. CR/LF/NUL injection** in the EHLO name, envelope addresses or ESMTP parameters. It lets an attacker add commands or recipients; addresses from web forms are the classic route (187).
- **P10. SMTP smuggling** (CVE-2023-51764, 51765, 51766): bare LF or CR in the body lets servers further along read a different end-of-data. Normalise, dot-stuff, and reject NUL (171–176).
- **P11. Dot-stuffing bugs:** a dot on the first line, CRLF split across chunks, a missing final CRLF, or an extra CRLF added.
- **P12. Sending "." after an internal error mid-body** delivers a truncated message (67).
- **P13. Duplicate deliveries** caused by a short final-reply timeout or by retrying an UNKNOWN outcome automatically (51, 178).
- **P14. Pipelining deadlock:** with blocking `fwrite`, a group larger than the TCP window stalls while the server's replies fill the receive buffer (135).
- **P15. Pipelining mismatches:** matching replies by code or text; ignoring multi-line replies; a 421 in the middle of a group; not handling a 354 after every RCPT failed, which leaves the server waiting (132–137).
- **P16. Reporting the 503s caused by a failed MAIL as recipient failures** (53, 169).
- **P17. Denial of service by a hostile server:** unlimited line lengths (`fgets` without a length), endless continuation lines, huge 334 challenges, and slow trickling that resets per-read timeouts. Apply byte limits and absolute per-reply deadlines (39, 201).
- **P18. Server text injected** into logs, terminals or HTML (219).
- **P19. Lenient parsing:** accepting 1xx or 6xx codes, stray 3xx replies, or mixed codes in one reply; failing on a missing SP after the final code (35–45).
- **P20. After a HELO fallback,** sending 8-bit or UTF-8 content to a server that never agreed to it (5321 §2.4) (23, 148–151).
- **P21. Breaking DKIM:** normalising CRLF, wrapping lines, converting 8-bit to 7-bit or refolding headers *after* signing. The build order is: normalise → encode → sign → count size → stream with dot-stuffing.
- **P22. Wrong SIZE value:** counting the added dots, counting LF instead of CRLF, or counting before the DKIM-Signature header is added.
- **P23. 552 on RCPT is ambiguous** (5321 §4.5.3.1.10 vs 1870 §6.4); resolve it with the enhanced code (49).
- **P24. 452 "too many recipients":** continuing to send RCPTs, or treating it as permanent, so those recipients are silently lost (165).
- **P25. XOAUTH2:** sending `*` instead of an empty line to the 334 error JSON; not expecting that 334 at all (hang); an initial response over 512 octets; line breaks copied into the base64 from the docs; a token expiring on a long-lived or reused connection; misreading tenant-level 535 5.7.139 as a bad password.
- **P26. LOGIN clients that match on the prompt text,** which differs between servers.
- **P27. PLAIN with a NUL inside a field,** which shifts the authzid/authcid/password boundaries (107).
- **P28. Bad EHLO names:** taking the name from `HTTP_HOST` (attacker-controlled); `localhost`/unqualified names (rejection or spam scoring); leaking internal hostnames (allow an override).
- **P29. Implicit TLS vs STARTTLS port mix-ups** that hang or fail with obscure errors (3).
- **P30. Talking before the greeting,** which pregreet checks (postscreen-style) reject (8).
- **P31. Persistent or shared connections** across requests, tenants or forks (206–208).
- **P32. PHP runtime:** on Windows `max_execution_time` counts wall-clock time; `ignore_user_abort`/client aborts in web requests can stop the script between "." and its reply, leaving an UNKNOWN outcome.
- **P33. Framework error handlers** that turn warnings into exceptions can throw from inside library I/O. Keep the library's handler scoped (216).
- **P34. SIZE values of up to 20 digits** overflow PHP's int (29).
- **P35. Letting the enhanced code override the basic code,** or trusting an enhanced code whose class doesn't match (57).
- **P36. Following a 251/551 redirect automatically** (5321 §7.4).
- **P37. Cached capabilities** across reconnects, or across servers behind a load balancer with different SIZE and AUTH settings (30, 205).
- **P38. Calling opportunistic port-25 TLS "secure"** without MTA-STS or DANE (223).
- **P39. The server closes an idle connection** (5-minute idle timeout). The first command after the pause hits EOF; reconnect and retry only if nothing had been committed (203).
- **P40. Lower-casing local parts,** which corrupts addresses (5321 §2.4).
- **P41. Non-strict `base64_decode`,** which silently drops invalid characters. Use strict mode (95).
- **P42. Hiding partial success behind a boolean `send()`** (168).
- **P43. Silently skipping AUTH** when credentials are configured but the server advertises no suitable mechanism (92).
- **P44. DNS resolution inside `stream_socket_client`** isn't limited by its timeout. `getaddrinfo` can block longer, so document it, or resolve first and connect by IP with `peer_name` set.
- **P45. Sending RCPT or DATA while unread replies are still waiting** (a desynced reply stream); every later decision is then made on the wrong reply (46).
