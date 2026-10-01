# tehsmtp: message-side requirements checklist (RFC 5322 / MIME / DKIM)

Levels: **MUST / SHOULD / MAY** are tehsmtp's own requirement levels and usually match the RFC. Items marked **[lib]** are tehsmtp design decisions, not RFC rules. Section references (§) point to the RFC named in the item.

---

## 0. Architecture assumptions (the rest of the checklist depends on these)

0.1 **MUST [lib]** Keep the pipeline in this order: model (Message/Address/Part) → `Renderer(RenderPolicy)` → `RenderedMessage` (bytes + flags `needs8bit`, `needsSmtpUtf8`, `size`) → `DkimSigner`(s) → transport. The signer works on the rendered bytes and never on the model.
```php
final class RenderPolicy { public function __construct(
    public readonly bool $allow8bitBody = false,
    public readonly bool $allowUtf8Headers = false) {} }
interface Clock { public function now(): \DateTimeImmutable; }
interface RandomSource { public function bytes(int $n): string; }
```
0.2 **MUST [lib]** The default policy is 7bit-safe (QP/base64 bodies, RFC 2047 headers, A-label domains). Rendering then does not depend on server capabilities, and the DKIM output stays stable. 8bit bodies and UTF-8 headers are opt-in and only used when EHLO advertises them.
0.3 **MUST [lib]** Clock and RandomSource can be injected, so golden-file tests are deterministic.
0.4 **MUST [lib]** Date, Message-ID and Content-IDs are fixed once per Message object and survive a re-render. Boundaries may be regenerated, but must be deterministic when the RNG is injected.
0.5 **MUST** The internal line terminator is CRLF everywhere. Never use `PHP_EOL`.
0.6 **MUST** Every length limit counts octets (`strlen`), never characters.

## 1. RFC 5322 header syntax and folding

1.1 **MUST** No line may exceed 998 octets, not counting CRLF. **SHOULD** stay at or under 78 (§2.1.1).
1.2 **MUST** CR and LF only ever appear together as CRLF, in headers and body (§2.1, §2.2, §2.3; RFC 5321 §2.3.8).
1.3 **MUST** Field name = 1*ftext (%d33–57 / %d59–126). No WSP before the colon (§2.2, §3.6.8; WSP before the colon exists only in obs syntax, §4.5).
1.4 **MUST [lib]** Emit `Name: value`: the colon follows the name directly, then one SP.
1.5 **MUST** Fold only by inserting CRLF directly before WSP that is already there (§2.2.3). In unstructured fields, folding must not add or remove any character. In structured fields, new FWS may appear only where the grammar allows CFWS/FWS.
1.6 **MUST NOT** Produce a continuation line made only of WSP. The FWS grammar in §3.2.2 doesn't allow it; only obs-FWS (§4.2) does.
1.7 **SHOULD** Fold at the highest syntactic break (§3.2.2 note): after `,` in address lists, after `;` between MIME parameters, between msg-ids, between words, between encoded-words.
1.8 **MUST NOT** Fold inside an addr-spec, an encoded-word, a msg-id, a token or a parameter value. **SHOULD NOT** fold inside a quoted-string.
1.9 **MUST** The first line's length includes the `Name: ` prefix.
1.10 **MUST** If an unstructured value contains a run of non-WSP longer than (998 − prefix), encode it as RFC 2047 encoded-words, which can be split. If a structured value can't be broken under 998, throw.
1.11 **MUST** The header section ends with exactly one empty line. Emit it even when the body is empty (§2.1, §3.5).
1.12 **SHOULD [lib]** Use a fixed header order: Date, From, Sender, Reply-To, To, Cc, Subject, Message-ID, In-Reply-To, References, custom headers, MIME-Version, Content-Type, Content-Transfer-Encoding. §3.6 imposes no order apart from trace and resent blocks. Order must never change after signing.
1.13 **MUST** In quoted-strings, escape only `\` and `"` as quoted-pair (§3.2.1, §3.2.4). SP, HTAB and other printable ASCII stay literal.
1.14 **MUST NOT** Generate obsolete syntax (§4): obs-zone (`GMT`, `UT`, `EST`…), 2-digit years, obs-route, obs-local-part, unquoted periods in phrases (obs-phrase), obs-FWS.
1.15 **SHOULD NOT [lib]** Generate comments (CFWS) inside structured fields.

## 2. Header fields: presence, cardinality and content (RFC 5322 §3.6 table)

2.1 **MUST** Exactly one Date and exactly one From (§3.6).
2.2 **MUST** At most one each of Sender, Reply-To, To, Cc, Message-ID, In-Reply-To, References and Subject (§3.6). Enforce this through setters, not adders. `addHeader()` rejects these names.

**Date**
2.3 **MUST** Format `D, d M Y H:i:s O`, e.g. `Fri, 25 Sep 2026 14:03:05 -0500` (§3.3), with a numeric ±HHMM zone.
2.4 **MUST** Day and month names are English regardless of locale. Use `DateTimeInterface::format()`, never `strftime`.
2.5 **SHOULD** Date is the moment the message is complete and ready to send (§3.6.1). Fill it in at render time if the caller hasn't set it, using the Clock.
2.6 **MAY [lib]** Offer an option to always emit `+0000` so the server's time zone isn't leaked. `-0000` means "local zone unknown" (§3.3); don't use it by accident.

**From / Sender / Reply-To**
2.7 **MUST** From is a mailbox-list with no group syntax (§3.6.2). RFC 6854 allows groups only for special no-reply cases; don't support that by default.
2.8 **SHOULD [lib]** Require exactly one From mailbox, because receivers commonly reject messages with several From addresses (DMARC, RFC 7489 §6.6.1). If several are allowed, **MUST** emit a Sender with exactly one mailbox (§3.6.2).
2.9 **SHOULD NOT** Emit a Sender that equals From (§3.6.2).
2.10 Reply-To is an address-list, groups allowed, 0 or 1 occurrence (§3.6.2).

**Destinations**
2.11 To and Cc are address-lists with groups allowed. Having no destination field at all is legal (§3.6.3).
2.12 **MUST [lib]** Bcc addresses never appear in any rendered header. Use method 1 from §3.6.3 (drop Bcc entirely). They are used only for RCPT TO, and never in DKIM `z=`.
2.13 **MAY** If only Bcc recipients exist, emit `To: undisclosed-recipients:;` (§3.6.3, §3.4).
2.14 **MAY [lib]** A later mode that sends each Bcc recipient a separate transaction carrying `Bcc: <that recipient>`. Deferred.

**Identification**
2.15 **SHOULD** Always emit Message-ID (§3.6.4). **MUST [lib]** generate one automatically.
2.16 **MUST** Syntax is `"<" dot-atom-text "@" (dot-atom-text / no-fold-literal) ">"` (§3.6.4). Suggested form: `<{hex(time)}.{hex(random_bytes(16))}@{domain}>`.
2.17 **MUST** It must be globally unique (§3.6.4). Use `random_bytes`, never `uniqid()` or `mt_rand`.
2.18 **SHOULD** The right-hand side is the sending domain in A-label form (configured, otherwise From's domain). **SHOULD NOT** use `gethostname()` unless it is a real FQDN. Never use `localhost` or a Windows NetBIOS name.
2.19 **MUST** In-Reply-To and References are 1*msg-id, separated by spaces and folded between IDs. Validate caller-supplied IDs and add angle brackets if they are missing.

**Informational**
2.20 Subject is unstructured (§3.6.5). Non-ASCII goes through RFC 2047, or stays raw UTF-8 when the UTF-8-header policy is active.
2.21 **MAY** Comments and Keywords. Keywords is a phrase list, so it is structured.

**MIME-Version**
2.22 **MUST** `MIME-Version: 1.0` in the top-level header (RFC 2045 §4). [lib] Always emit it. **SHOULD NOT** repeat it in body parts.

**Trace and reserved fields**
2.23 **MUST NOT** Emit Return-Path (RFC 5321 §4.4: the originating system SHOULD NOT send one; final delivery adds it) or Received. **MUST [lib]** `addHeader()` rejects every field the typed API owns: Return-Path, Received, Bcc, DKIM-Signature, MIME-Version, Content-*, Date, From, Sender, To, Cc, Reply-To, Message-ID, In-Reply-To, References, Subject.

**Priority and other headers**
2.24 **MAY** A priority API that maps to `X-Priority: 1 (Highest)` / `3 (Normal)` / `5 (Lowest)` (de facto), `Importance: high|normal|low` (RFC 2156, registered in RFC 4021), and optionally `X-MSMail-Priority` and `Priority: urgent|normal|non-urgent` (RFC 2156). **SHOULD NOT** emit any of these by default, because spam filters penalise them and they carry no delivery meaning.
2.25 **MAY** `Auto-Submitted: auto-generated|auto-replied` (RFC 3834 §5). Use the null reverse-path `<>` only for real auto-replies and bounces.
2.26 **MAY** `List-Unsubscribe` (RFC 2369) plus `List-Unsubscribe-Post: List-Unsubscribe=One-Click` (RFC 8058). If used, **MUST** cover both with DKIM (RFC 8058 §4).
2.27 **MAY** `Disposition-Notification-To` (RFC 8098). **[lib]** `X-Mailer` is off by default and must never include the PHP version.
2.28 **MUST** Custom header names are validated per 1.3. Values are treated as unstructured (RFC 5322 §3.6.8 optional-field), so RFC 2047 applies. **[lib]** `addRawHeader(name, asciiValue)` covers pre-formatted structured values; they are still checked for CR/LF/NUL and for a valid fold.

## 3. Addresses (RFC 5322 §3.4; RFC 5321 §2.4, §4.1.2, §4.5.3.1)

**Parsing**
3.1 **MUST** Provide a typed `Address(email, name)` constructor that never parses the name.
3.2 **SHOULD** Provide `Address::parseList(string)`. It handles name-addr, bare addr-spec, quoted display names containing commas and escaped quotes, nested comments (dropped), groups `name: a, b;` and empty groups. **MAY** reject obs-route and obs-local-part with a clear error.
3.3 **MUST NOT** Rely on `filter_var(FILTER_VALIDATE_EMAIL)` alone. Validate against the grammar.

**Validation**
3.4 **MUST** local-part is a dot-atom (no leading or trailing dot, no `..`) or a quoted-string. local-part ≤ 64 octets (5321 §4.5.3.1.1), domain ≤ 255 octets (§4.5.3.1.2), each label ≤ 63 octets (RFC 1035), path ≤ 256 octets (§4.5.3.1.3).
3.5 **MUST** Domain is LDH labels (after IDN conversion) or an address literal `[IPv4]` / `[IPv6:…]` (5321 §4.1.3).
3.6 **MUST NOT** Change the case of the local-part; it is case-sensitive (5321 §2.4). **MAY** lowercase the domain.
3.7 **SHOULD** Use the least quoting possible (5321 §4.1.2). Drop quotes when the local-part is a valid dot-atom; keep them only when needed.
3.8 **MUST** A non-ASCII local-part means the message needs SMTPUTF8 (RFC 6531 §3.3). If the server doesn't offer it, fail before MAIL FROM.

**Formatting**
3.9 **MUST** With no display name, emit a bare `a@b`. With a name, emit `display <a@b>` with one SP before `<`; RFC 2047 §5 requires whitespace after an encoded-word.
3.10 **MUST** A display name made only of atext words separated by single spaces **MAY** go unquoted. Any name containing specials `()<>[]:;@\,."` or unusual spacing must be a quoted-string (§3.2.3, §3.2.4). The period is a special, so `John Q. Public` must be quoted.
3.11 **MUST** A display name with non-ASCII becomes RFC 2047 encoded-word(s) that replace the whole phrase, never inside quotes. Under the UTF-8-header policy it can be raw UTF-8 instead, still quoted if it contains specials (RFC 6532 §3.2).
3.12 **MUST** Omit empty or whitespace-only display names.
3.13 **SHOULD [lib]** Flag display names that contain `@`, a common spoofing trick. They must be quoted in any case.
3.14 **MUST** Groups are `phrase ":" [mailbox-list] ";"` (§3.4). They are not allowed in From, Sender or the envelope.
3.15 **MUST** Fold address lists only after `,`, never inside a mailbox (except between the encoded-words of a display name).

**Envelope**
3.16 **MUST** Envelope recipients = the mailboxes in To, Cc and Bcc (group names contribute nothing), unless the caller supplies an explicit list. **SHOULD** de-duplicate, comparing domains case-insensitively and local-parts exactly.
3.17 **MUST** Reverse-path precedence: explicit envelope sender, then Sender, then From[0]. It is independent of the header (5321 §3.3). `<>` is only for DSNs and auto-replies.
3.18 **SHOULD [lib]** Issue an advisory warning when neither the envelope domain nor DKIM `d=` aligns (relaxed) with the From domain (RFC 7489 §3.1).
3.19 **MUST** The envelope uses the same A-label domain form as the headers unless SMTPUTF8 is in use.

## 4. Header-injection prevention

4.1 **MUST** Throw (never strip) on CR, LF or NUL in any caller-supplied header input: names, values, display names, addresses, Subject, filenames, Content-ID, charset, MIME type strings, boundary overrides, In-Reply-To/References, DKIM `d=`/`s=`/`i=`, priority values.
4.2 **SHOULD** Also reject other C0 controls and DEL in header inputs. HTAB is allowed in unstructured values.
4.3 **MUST** MIME type, subtype and parameter names must be RFC 2045 §5.1 tokens.
4.4 **MUST** The same address validator guards MAIL FROM and RCPT TO. It blocks `>`, SP and CRLF, which could otherwise inject ESMTP parameters or commands.
4.5 **MUST** The library does its own folding. Pre-folded input is accepted only through `addRawHeader`, and every CRLF in it must be followed by WSP with no WSP-only lines.
4.6 **MUST** Text parts normalize `/\r\n|\r|\n/` → CRLF, so no bare CR or LF reaches the wire (SMTP-smuggling defence, RFC 5321 §2.3.8). Binary parts are never normalized.
4.7 **MUST** Text input must be well-formed UTF-8, checked with `preg_match('//u', $s)` (no mbstring needed). Invalid input throws, unless the caller declares a charset and iconv or mbstring is available to convert it.
4.8 **SHOULD** Clean attachment filenames: strip directory parts (`/` and `\`), reject control characters, trim, cap the length (RFC 2183 §2.3, §5).

## 5. RFC 2047 encoded-words

5.1 **MUST** Syntax is `=?charset?B|Q?text?=` with no internal whitespace (§2). [lib] The charset is always `UTF-8`.
5.2 **MUST** Each encoded-word is at most 75 characters (§2). With UTF-8 and B encoding the overhead is 12 characters, which leaves at most 63 text characters, i.e. at most 45 octets (15 base64 quanta) per word.
5.3 **MUST** A header line that contains an encoded-word is at most 76 characters (§2). Line 1 must include the `Subject: ` prefix in that count; continuation lines include their leading SP.
5.4 **MUST** Each word encodes whole characters; a UTF-8 sequence is never split across words (§5). **SHOULD** split on grapheme clusters with PCRE `\X` (works without intl), so combining marks and ZWJ emoji stay together.
5.5 **MUST** Each B word is its own complete, padded base64. Never base64 the whole string and cut the result into pieces.
5.6 **MUST** Separate words with FWS. Whitespace between two adjacent encoded-words is dropped on display (§6.2), so real spaces must be encoded inside the words.
5.7 **MUST** An encoded-word is separated by linear-white-space from any adjacent word, text or special (§5), e.g. before `<addr>`.
5.8 **MUST** Q encoding (§4.2): SP becomes `_` (or `=20`). `=`, `?`, `_` and every non-printable or non-ASCII octet become `=XX` with uppercase hex. In a phrase (§5 rule 3) only `A–Z a–z 0–9 ! * + - / = _` may appear literally. **SHOULD [lib]** use that strict set everywhere.
5.9 **SHOULD** Choose B or Q per value by whichever is shorter.
5.10 Encoded-words are allowed only in (§5): unstructured text (Subject, Comments, unstructured X- fields), comments, and as a word in a phrase (display names).
5.11 **MUST NOT** Use encoded-words in (§5): addr-spec, quoted-string, msg-id / References / In-Reply-To, Received, MIME parameter values (use RFC 2231 there), Date, field names, or any other structured position.
5.12 **SHOULD** Encode any plain word that happens to look like an encoded-word.
5.13 **SHOULD** Encode only when needed (non-ASCII, a word too long to fold, or 5.12).
5.14 **MAY** RFC 2231 §5 language tags (`=?UTF-8*en?…`). Not needed.
5.15 **SHOULD NOT [lib]** Use `mb_encode_mimeheader` or `iconv_mime_encode`. They depend on extensions, have inconsistent prefix and line-length handling across PHP versions, and depend on `mb_internal_encoding`. Write our own encoder on PCRE only.

## 6. MIME headers and structure (RFC 2045, 2046, 2387)

6.1 **MUST** Content-Type is `type/subtype` tokens, with parameters `; attr=value` where the value is a token or a quoted-string. The tspecials `()<>@,;:\"/[]?=` force quoting (RFC 2045 §5.1).
6.2 **MUST** text/* parts carry `charset=` (RFC 2046 §4.1.2). Emit `utf-8`; `us-ascii` **MAY** be used for pure ASCII.
6.3 **MAY** `format=flowed` (RFC 3676). Out of scope at first.
6.4 **MUST [lib]** Emit Content-Transfer-Encoding explicitly on every leaf part. The default is 7bit (RFC 2045 §6.1), but an explicit header is unambiguous and can be DKIM-signed.
6.5 **MUST** Boundaries are 1–70 characters from `DIGIT ALPHA ' ( ) + _ , - . / : = ?` plus SP, and must not end in SP (RFC 2046 §5.1.1). [lib] Generate a fixed-length `=_` prefix plus random hex.
6.6 **MUST [lib]** Always quote the boundary parameter: it contains `=`, which is a tspecial.
6.7 **MUST** The boundary must not appear inside any enclosed part (§5.1.1). `=_` can never appear in QP output (RFC 2045 §6.7 note) or in base64. For 7bit/8bit parts, scan for lines starting with `--boundary` and regenerate on a hit.
6.8 **MUST** Nested multiparts use different boundaries. **SHOULD** use equal-length random boundaries so none is a prefix of another.
6.9 **MUST** A delimiter is CRLF `--boundary`; the closing delimiter is CRLF `--boundary--`. The CRLF before a delimiter belongs to the delimiter, not to the part (§5.1.1). Put no padding on delimiter lines.
6.10 **MUST** Each body part is headers, a blank line, then content. A part with no headers still needs the blank line.
6.11 **MAY** Preamble `This is a multi-part message in MIME format.`. Leave the epilogue empty.
6.12 **MUST** multipart/* and message/rfc822 use only 7bit, 8bit or binary as CTE (RFC 2045 §6.4, RFC 2046 §5.2.1); never QP or base64 on a composite. **SHOULD** label a multipart `8bit` if any descendant is 8bit, otherwise `7bit`.
6.13 **SHOULD [lib]** Use this tree and drop any level that isn't needed:
```
multipart/mixed                              (only if attachments)
├─ multipart/alternative                     (only if text AND html)
│  ├─ text/plain
│  └─ multipart/related; type="text/html"    (only if inline images)
│     ├─ text/html                           (root = first part)
│     └─ image/*  Content-ID, inline
└─ attachments…
```
6.14 **MUST** In multipart/alternative, order from least to most faithful: plain first, HTML last (RFC 2046 §5.1.4). Attachments never go inside alternative.
6.15 **MUST** multipart/related has a quoted `type=` equal to the root's MIME type (RFC 2387 §3.1, required). The root is the first part unless `start=` is given (§3.2).
6.16 **MUST** In multipart/mixed, the body comes first and attachments follow (RFC 2046 §5.1.3).
6.17 **MUST** A single-part message puts Content-Type and CTE in the top-level header with no multipart wrapper.
6.18 **MAY** Generate a text alternative from HTML-only input. Off by default.
6.19 **MUST** Attach an .eml as message/rfc822 only if it is CRLF and 7bit-clean (or 8bit with 8BITMIME). Otherwise send it as base64 `application/octet-stream`, or as `message/global` under SMTPUTF8 (RFC 6532 §3.7).

## 7. Content-Transfer-Encoding (RFC 2045 §2.7–2.9, §6; RFC 6152)

7.1 When each encoding is legal:

| CTE | Data rules | Transport requirement |
|---|---|---|
| 7bit | octets 1–127, no NUL, CRLF only, lines ≤ 998 | always |
| 8bit | any octet except NUL, CRLF only, lines ≤ 998 | server advertises 8BITMIME **and** MAIL FROM carries `BODY=8BITMIME` (RFC 6152) |
| binary | anything | BINARYMIME + CHUNKING (RFC 3030): **MUST NOT**, out of scope |
| quoted-printable | anything (output is 7bit) | always |
| base64 | anything | always |

7.2 **MUST** Scan each leaf for: 8-bit octets, NUL, bare CR/LF, and maximum line length.
7.3 **MUST** For text/*: ASCII with lines ≤ 998 → 7bit. Otherwise, if `allow8bitBody`, no NUL and lines ≤ 998 → 8bit. Otherwise QP if only a small share of octets is non-ASCII (e.g. under about 1/3), else base64.
7.4 **MUST** Non-text leaves, including text files attached as files, are base64 with no line-ending normalization.
7.5 **MUST NOT** Send an 8bit body without 8BITMIME plus `BODY=8BITMIME`. **MUST NOT** send 8-bit headers without SMTPUTF8; 8BITMIME covers the body only.
7.6 **SHOULD** When DKIM signing, use 7bit-safe CTEs even if 8BITMIME is available (RFC 6376 §5.3). A relay that downgrades 8bit to QP would break `bh=`.
7.7 **MUST** `RenderedMessage` exposes `needs8bit` and `needsSmtpUtf8`, so the transport can add the MAIL FROM parameters or fail early.

**Quoted-printable (§6.7)**
7.8 **MUST** Encoded octets are `=` plus two **uppercase** hex digits (rule 1). Octets 33–60 and 62–126 may be literal (rule 2). `=` is always `=3D`.
7.9 **MUST** An encoded line never ends in SP or HTAB, whether before a hard break, a soft break or end of data. Use `=20` / `=09` (rule 3).
7.10 **MUST** Hard line breaks are CRLF (rule 4). Normalize the input to CRLF first.
7.11 **MUST** Encoded lines are at most 76 characters, **including** the trailing `=` of a soft break, so at most 75 data characters plus `=` (rule 5).
7.12 **MUST NOT** Split an `=XX` triplet across a soft break.
7.13 **SHOULD** Encode a `.` that would stand alone on a line as `=2E`, and `From ` at the start of a line as `=46rom ` (RFC 2049 §4).
7.14 **MAY** Avoid splitting UTF-8 sequences at soft breaks. This is cosmetic only.
7.15 **SHOULD [lib]** Write our own encoder rather than use `quoted_printable_encode()`. With the built-in you would have to verify trailing whitespace at end of input, it gives no control over `.` and `From `, and it can't stream.

**Base64 (§6.8)**
7.16 **MUST** Lines are at most 76 characters. [lib] Use exactly 76 plus CRLF: `chunk_split(base64_encode($x), 76, "\r\n")`.
7.17 **MUST** text/* content that is base64-encoded is converted to CRLF first (§6.8). Binary content never is.
7.18 **SHOULD** Stream large attachments from `fopen(…, 'rb')` in chunks that are a multiple of 57 bytes (e.g. 57×1024), so every line comes out at exactly 76 characters.
7.19 **MUST** An empty attachment still renders a valid empty part (check the `chunk_split('')` edge case).

## 8. Attachments: Content-Disposition, RFC 2231, cid:

8.1 **MUST** Use `attachment` for downloadable parts and `inline` for embedded images (RFC 2183 §2.1, §2.2).
8.2 **SHOULD** `filename=` is the base name only, with no path (RFC 2183 §2.3, §5).
8.3 **MAY** `size=` (octets before encoding, §2.7) and `creation-date` / `modification-date` / `read-date` as quoted RFC 5322 date-times (§2.4–2.6).
8.4 **SHOULD [lib]** Also emit a Content-Type `name=` parameter for older clients, encoded the same way as the filename.
8.5 **MUST** An ASCII filename is a token, or a quoted-string with `\` and `"` escaped (e.g. `filename="Q3 report.pdf"`).
8.6 **MUST** A non-ASCII filename uses the extended form `filename*=utf-8''%E2%82%AC%20rates.pdf` (RFC 2231 §4). Charset and language appear only in the first segment. Extended values are **never quoted**. Hex digits are uppercase. attribute-char excludes SP, CTLs, `*`, `'`, `%` and tspecials (§7). `rawurlencode()` output is compliant; `urlencode()` is not, because it emits `+`.
8.7 **MUST** Long values use continuations `filename*0*=…; filename*1*=…`, numbered from 0 with no gaps and no leading zeros (§3, §4.1). **SHOULD** keep each segment line at or under 78. **MUST NOT** split a `%XX` across segments. **SHOULD** split only at character boundaries, because some decoders decode each segment on its own.
8.8 **MAY [lib]** Emit an ASCII fallback `filename="…"` alongside `filename*`. **MAY**, as an opt-in compatibility mode, emit `name="=?UTF-8?B?…?="` for old Outlook. That breaks RFC 2047 §5; document it and keep it off by default.
8.9 **MUST NOT** Put RFC 2047 encoded-words in MIME parameters in the default mode (RFC 2047 §5).
8.10 **SHOULD** MIME type comes from the caller if given, else from finfo (fileinfo is optional), else a built-in extension map, else `application/octet-stream` (RFC 2046 §4.5.1).
8.11 **MUST** Content-ID uses msg-id syntax `<local@domain>` and must be unique worldwide (RFC 2045 §7). Generate it from `[A-Za-z0-9.]`, the RNG and the domain.
8.12 **MUST** The HTML references `cid:local@domain`: no angle brackets, and %-encoded where URL syntax requires (RFC 2392 §2). **[lib]** `embed()` returns the exact `cid:` URL.
8.13 **MUST** Inline parts sit in multipart/related together with the HTML root. **SHOULD** give them `Content-Disposition: inline` plus a filename.
8.14 **SHOULD [lib]** Warn when a `cid:` reference has no matching part, and when an embedded part is never referenced (many clients show those as attachments).
8.15 **MAY** Content-Location (RFC 2557), Content-Description (RFC 2045 §8), Content-Language (RFC 3282).

## 9. SMTPUTF8 and internationalized headers (RFC 6531, 6532)

9.1 **MUST** `needsSmtpUtf8` is true when any address has a non-ASCII local-part, when the caller insists on U-label domains, or when the UTF-8-header policy actually put raw UTF-8 in a header.
9.2 **SHOULD NOT** Request SMTPUTF8 unless it is needed. Such a message can only travel through hops that also support SMTPUTF8. Prefer RFC 2047 and A-labels.
9.3 **MUST** With raw UTF-8 headers, UTF-8 may appear only where RFC 6532 §3.2 extends the grammar (unstructured VCHAR, ctext, atext, qtext, dtext, local-part, U-labels), and it must be valid (§3.1). **SHOULD** be NFC (§3.1); that needs intl's Normalizer, so without intl pass the text through and document it.
9.4 **MUST** The 998 limit still counts octets (RFC 6532 §3.4).
9.5 **MUST [lib]** Message-ID, Content-ID, boundaries and MIME parameters stay ASCII.
9.6 **MUST** If the body is 8bit, also declare `BODY=8BITMIME`. Servers that offer SMTPUTF8 are required to offer 8BITMIME (RFC 6531 §3.1).
9.7 **MUST** If `needsSmtpUtf8` is set and the server lacks SMTPUTF8, throw a specific exception before MAIL FROM. Never rewrite a non-ASCII local-part.
9.8 **MAY** message/global for forwarded internationalized messages (RFC 6532 §3.7).

## 10. IDN domains

10.1 **MUST** Outside SMTPUTF8, non-ASCII domains become A-labels (IDNA2008, RFC 5890/5891) everywhere: headers, envelope, the Message-ID right-hand side and DKIM `d=`.
10.2 **SHOULD** When intl is loaded, call `idn_to_ascii($d, IDNA_NONTRANSITIONAL_TO_ASCII|IDNA_CHECK_BIDI|IDNA_CHECK_CONTEXTJ|IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46, $info)` and check `$info['errors']`.
10.3 **Scope decision: yes**, ship a pure-PHP RFC 3492 Punycode encoder as the fallback when intl is missing. It is about 80 lines (base 36, tmin 1, tmax 26, skew 38, damp 700, initial_bias 72, initial_n 128, delimiter `-`) and converts UTF-8 to code points with `ord`/`unpack`, so it needs no mbstring. It can be tested against the RFC 3492 §7.1 samples. **Out of scope:** UTS #46 mapping tables, NFC, and bidi/CONTEXTJ validation, all of which need Unicode data tables.
10.4 **MUST** In fallback mode:
- Lowercase ASCII with `strtr`, plus `mb_strtolower` if mbstring is present.
- Encode each label separately with the `xn--` prefix; leave all-ASCII labels untouched.
- Check each label is ≤ 63 octets, the total is ≤ 253, there is no leading or trailing hyphen, and the result is LDH only.
- Document that without intl the caller must supply NFC, lowercase U-labels.
10.5 **MUST** Labels already in A-label form pass through unchanged. This is the recommended portable input.
10.6 **MAY** Punycode decoding for display. Out of scope.

## 11. DKIM (RFC 6376, 8301, 8463)

**Algorithms and keys**
11.1 **MUST** Support `a=rsa-sha256`. **MUST NOT** sign with rsa-sha1 (RFC 8301 §3.1).
11.2 **SHOULD** Support `a=ed25519-sha256` (RFC 8463) when ext-sodium is loaded. Otherwise throw when the signer is constructed. No pure-PHP Ed25519 and no sodium_compat.
11.3 **MUST** RSA keys are at least 1024 bits; **SHOULD** warn below 2048 (RFC 8301 §3.2). Check `openssl_pkey_get_details()['bits']` and that `['type'] === OPENSSL_KEYTYPE_RSA` (reject EC and DSA).
11.4 **MUST** Accept through `openssl_pkey_get_private()`: PEM PKCS#8 `BEGIN PRIVATE KEY`, PKCS#1 `BEGIN RSA PRIVATE KEY`, encrypted PKCS#8 with a passphrase, a `file://` path, or an existing `OpenSSLAsymmetricKey`. **MAY** accept DER by wrapping it in PEM armor. **MUST** give a clear error for `BEGIN OPENSSH PRIVATE KEY`, which the OpenSSL PEM reader can't parse. Drain `openssl_error_string()` after failures.
11.5 **MUST** Accept Ed25519 keys as:
- a 32-byte seed;
- a 64-byte libsodium secret key (seed‖pk);
- base64 of either;
- PEM PKCS#8 with OID 1.3.101.112. That DER is always 48 bytes: `302e020100300506032b657004220420` followed by the 32-byte seed, so match the prefix exactly with no ASN.1 parser.

Derive keys with `sodium_crypto_sign_seed_keypair()`. **SHOULD** check that the public half of a 64-byte key matches the seed. Call `sodium_memzero` on secrets after use.
11.6 **SHOULD** Provide a DNS TXT helper:
- RSA: `v=DKIM1; k=rsa; p=<base64 SubjectPublicKeyInfo DER>` (from `openssl_pkey_get_details()['key']` with the armor removed).
- Ed25519: `v=DKIM1; k=ed25519; p=<base64 of the raw 32-byte key>` (RFC 8463 §4).

TXT strings longer than 255 characters need splitting.
11.7 **MUST** Validate `d=` and `s=` as domain syntax. IDNs **MUST** be A-labels (RFC 6376 §3.5; see RFC 8616 for context).
11.8 **SHOULD** Warn when `d=` doesn't align with the From domain (DMARC).
11.9 **MAY** Allow several signers per message, e.g. RSA plus Ed25519. Ed25519 verification is not yet universal.

**Tags**
11.10 **MUST** Emit `v=1; a=; c=; d=; s=; t=; h=; bh=; b=`. The required tags are v, a, b, bh, d, h and s (§3.5). [lib] `b=` goes last.
11.11 **SHOULD [lib]** Default to `c=relaxed/relaxed` and support all four combinations. A bare `c=relaxed` means relaxed/simple (§3.5).
11.12 **SHOULD** Emit `t=` (epoch seconds, 1–12 digits) from the injected Clock.
11.13 **MAY** Emit `x=`. It **MUST** be greater than `t=` (§3.5). If used, **SHOULD** be at least 5–7 days after `t=` so it survives retry queues (RFC 5321 §4.5.4.1 suggests giving up after 4–5 days).
11.14 **SHOULD NOT** Use `l=` (§3.4.5, §8.2): it lets anyone append content. If implemented at all, it is off by default and counts octets of the canonicalized body.
11.15 **MAY** `i=`. If present, its domain must equal `d=` or be a subdomain of it (§3.5), and it needs dkim-quoted-printable. [lib] Omit `i=`, `q=` (defaults to dns/txt) and `z=`.

**Which headers to sign**
11.16 **MUST** Sign From (§5.4).
11.17 **SHOULD** Sign these when present (§5.4.1): Reply-To, Subject, Date, To, Cc, Resent-*, In-Reply-To, References, and the List-* headers. [lib] Also Sender, Message-ID, MIME-Version, Content-Type, Content-Transfer-Encoding, Auto-Submitted and List-Unsubscribe-Post (RFC 8058).
11.18 **SHOULD NOT** Sign Return-Path, Received, Comments or Keywords (§5.4.1). **MUST NOT** list the DKIM-Signature being created in its own `h=` (§3.5). **SHOULD NOT** list other DKIM-Signature, ARC or Authentication-Results fields.
11.19 **SHOULD** Oversign, i.e. list a name once more than it occurs, which also covers fields that are absent (§5.4, §8.15). Default set: from, to, cc, subject, date, reply-to, message-id, mime-version, content-type; optionally sender, in-reply-to, references and content-transfer-encoding. An absent field contributes nothing to the hash, not even CRLF. [lib] Make this configurable. Oversigning List-* is opt-in because it breaks forwarding through mailing lists.
11.20 **MUST** For a repeated field, the k-th mention in `h=` selects the k-th instance counted from the **bottom** (§5.4.2).
11.21 **MUST** Names in `h=` are matched case-insensitively and separated by colons. FWS is allowed around each colon.

**Canonicalization (§3.4)**
11.22 **MUST** Simple header (§3.4.1): the field exactly as transmitted (name case, folding, whitespace) plus CRLF.
11.23 **MUST** Relaxed header (§3.4.2), in this order:
1. Lowercase the name, ASCII only.
2. Remove every CRLF (unfold).
3. Replace each run of SP/HTAB with one SP.
4. Delete WSP at the end of the value.
5. Delete WSP on both sides of the colon.

Output `name:value` plus CRLF.
11.24 **MUST** Simple body (§3.4.3): remove trailing zero-length lines so the body ends in exactly one CRLF. An empty body, or one without a final CRLF, gets a CRLF. The empty body therefore hashes to `bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=`.
11.25 **MUST** Relaxed body (§3.4.4). Split lines on CRLF only. On each line:
- delete trailing WSP;
- replace each internal WSP run with one SP (a leading run becomes one SP; it is **not** removed).

Then drop all trailing empty lines and add a CRLF if the body is non-empty and lacks one. An empty or all-blank body becomes `""`, which hashes to `bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`.
11.26 **MUST** Canonicalization works on bytes: no `/u` regex and no `mb_*`.
11.27 **SHOULD** The body canonicalizer can stream (`hash_init` / `hash_update`). It carries partial lines across chunk boundaries and holds back pending CRLFs (and pending WSP in relaxed mode) until it sees a non-empty line or EOF.

**Hashing and signing (§3.7, §5.5)**
11.28 **MUST** `bh = base64(sha256(canonical body))` using the raw digest (`hash(…, true)`), not hex.
11.29 **MUST** The header hash input is: each field selected by `h=`, in order, canonicalized, **with** CRLF; then the DKIM-Signature being built, canonicalized the same way, with an empty `b=` and **without** a trailing CRLF.
11.30 **MUST** RSA: `openssl_sign($input, $sig, $key, OPENSSL_ALGO_SHA256)` (PKCS#1 v1.5). OpenSSL hashes internally, so do **not** pre-hash. The default algorithm is SHA1, so always pass the constant.
11.31 **MUST** Ed25519: `sodium_crypto_sign_detached(hash('sha256', $input, true), $sk)`. Here the pre-hash **is** required (RFC 8463 §3).
11.32 **MUST** `b=` is the base64 signature. Whitespace inside `b=` and `bh=` is FWS and is ignored (§3.5).

**Emitting the signature (§5.6)**
11.33 **MUST** The emitted DKIM-Signature is byte-for-byte the template that was hashed, with only the `b=` value added. [lib] Fold the template **before** hashing (after `;`, and at `:` inside `h=`), then append the `b=` value folded with CRLF+TAB.
11.34 **MUST** Insert the new DKIM-Signature above any existing DKIM-Signature. [lib] Prepend it to the header block (§5.6).
11.35 **MUST** Sign the exact bytes that will be sent. That means after all headers exist (Date, Message-ID), after folding, after transfer encoding, with CRLF only, before dot-stuffing (RFC 5321 §4.5.2), and without the `.CRLF` terminator.
11.36 **MUST** The signer re-parses fields from the rendered bytes: split at the first CRLFCRLF, and treat lines starting with WSP as continuations. It does not re-serialize the model.
11.37 **MUST** The signer throws on a bare CR or LF. It never normalizes quietly, because the transmitted bytes would then differ from the signed ones.
11.38 **MUST** After signing, nothing may change the bytes. The transport only dot-stuffs and appends CRLF.CRLF. If the message is re-rendered, for example with a different policy for a failover server, it must be re-signed.
11.39 **SHOULD** Allow signing an arbitrary raw message (string or stream) supplied by the caller.
11.40 **MUST** The SIZE value (RFC 1870) is computed on the final signed bytes, counting CRLFs and excluding dot-stuffing and the terminator.
11.41 **MAY** In tests or debug mode, verify our own signatures with `openssl_verify` or `sodium_crypto_sign_verify_detached`.

## 12. Extensions used on the message side, and fallbacks

| Extension | Used for | If missing |
|---|---|---|
| pcre, hash, random, date, standard | UTF-8 checks, `\X`, sha256, `random_bytes`, base64 | always present in PHP 8.1 |
| openssl | rsa-sha256 DKIM, key parsing (and TLS) | the RSA signer throws when constructed |
| sodium | ed25519-sha256 | the Ed25519 signer throws; RSA still works |
| intl | UTS #46 IDNA, NFC | built-in Punycode fallback with no normalization (10.4) |
| mbstring | optional lowercasing in the IDN fallback, charset conversion | input must be UTF-8; never required |
| iconv | charset conversion of input | input must be UTF-8 |
| fileinfo | MIME type detection | extension map, then `application/octet-stream` |
| ctype | nothing | never depend on it |

## 13. Test vectors for the homemade test runner

13.1 The canonicalization example in RFC 6376 §3.4.6, for both algorithms, headers and body.
13.2 The empty-body `bh=` values in 11.24 and 11.25.
13.3 RFC 8463 Appendix A: a published message and keys with rsa-sha256 and ed25519-sha256 signatures. Both schemes are deterministic, so `b=` can be compared byte-for-byte.
13.4 The RFC 3492 §7.1 Punycode samples.
13.5 The RFC 2047 §8 examples, run as round trips through a decoder that exists only in the tests.
13.6 Golden `.eml` files rendered with a fixed Clock and RandomSource. The repo's `.gitattributes` currently contains `* text=auto`, which will rewrite CRLF fixtures. Add `tests/fixtures/** -text` (or `*.eml binary`).
13.7 Property tests:
- Random UTF-8 subjects: every line ≤ 76, every word ≤ 75, and decode(encode(x)) == x.
- QP output: lines ≤ 76 and no trailing WSP.
- Generated boundaries never appear inside any part.

---

## Pitfalls

**DKIM and canonicalization**
1. Relaxed body: removing leading whitespace. Only trailing WSP is removed; a leading run becomes one SP.
2. Assuming the two empty-body forms are the same. Relaxed gives `""`, simple gives `"\r\n"`.
3. Simple body: a trailing line of only spaces is not empty and is kept. Relaxed removes it.
4. Hashing the DKIM-Signature field with a trailing CRLF, or hashing the other fields without one.
5. Re-folding or re-spacing the DKIM-Signature after hashing. This always breaks `simple`, and breaks `relaxed` whenever whitespace between tokens is added or removed.
6. Putting `b=` in the middle of the tag list and changing the spacing around it when the value is filled in. Keep `b=` last.
7. `openssl_sign()` defaults to SHA1. Without `OPENSSL_ALGO_SHA256` the signature doesn't match `a=rsa-sha256`.
8. Pre-hashing for RSA (double hash), or forgetting the SHA-256 pre-hash for Ed25519.
9. Base64-encoding a hex digest instead of the raw digest in `bh=`.
10. Publishing an Ed25519 `p=` as SPKI DER instead of the raw 32 bytes (or getting the RSA format wrong).
11. Signing the model instead of the rendered bytes, signing before Date or Message-ID is added, or having a transport or submission server that adds or rewrites a field listed in `h=`. Some relays rewrite Message-ID or Sender, or append footers; test against the real relay.
12. LF endings at signing time converted to CRLF later, or the reverse. `PHP_EOL` is `"\n"` on Linux, and `fopen(…,'r')` in text mode on Windows translates line endings; always use `'rb'`.
13. Signing an 8bit body. A relay without 8BITMIME converts it to QP and `bh=` fails (RFC 6376 §5.3).
14. Oversigning List-* by default. Mailing lists then break the signature and DMARC fails.
15. `strtolower()` in PHP 8.1 follows the locale: under `tr_TR.ISO-8859-9`, `I` becomes 0xFD. This was fixed in 8.2, but the minimum is 8.1, so use ASCII `strtr()` for header names, domains and hex digits.
16. A `/u` regex in the canonicalizer returns `null` on non-UTF-8 bytes without any error. Canonicalize at byte level and check `preg_last_error()`.
17. Selecting repeated fields from the top down instead of the bottom up.
18. `x=` too short, `x=` ≤ `t=`, or `t=` in the future because of clock skew.
19. RSA keys under 1024 bits, or rsa-sha1. Receivers treat the message as unsigned (RFC 8301).
20. Using `l=`: it allows appended content, and some receivers distrust or ignore such signatures.
21. Relaxed header canonicalization that trims inside the value. Only WSP runs collapse; trailing WSP and WSP around the colon are removed, nothing else.

**Encoded-words**
22. Base64-encoding the whole string and slicing it into words. This splits UTF-8 characters and gives words that can't be decoded alone.
23. Forgetting that whitespace between adjacent encoded-words disappears. Words run together, or a space left outside the words is lost.
24. Putting an encoded-word inside a quoted-string (`"=?UTF-8?B?…?="`). Compliant readers won't decode it.
25. Putting encoded-words in an addr-spec, in `filename=`/`name=` (default mode), or in a Message-ID.
26. No whitespace between an encoded-word and `<addr>` or another special.
27. Q encoding that leaves `?`, `_` or `=` literal, or leaves `,` `.` `"` `(` literal in a display name. Only `!*+-/=_` and alphanumerics are allowed there.
28. Leaving the `Subject: ` prefix out of the 76-character budget. Emitting words longer than 75 characters.
29. Splitting a grapheme (a combining accent or a ZWJ emoji) across words, which some clients display broken.
30. Relying on `mb_encode_mimeheader` or `iconv_mime_encode` defaults, which vary between PHP versions and extensions.

**Addresses and headers**
31. Leaving `John Q. Public` unquoted (period is a special), or leaving a comma unquoted, which splits one recipient into two.
32. Not escaping `"` and `\` in quoted-strings.
33. Stripping CR/LF instead of rejecting them. For example, removing only `\n` still leaves `\rBcc:`, so the result is different but still dangerous.
34. Emitting a Bcc header, or letting Bcc recipients see each other.
35. Emitting a Return-Path header.
36. Building the Date with `strftime` or under a locale (localized month names), or using obsolete zones like `GMT`.
37. Message-ID from `uniqid()` (not unique across processes or hosts), or with `localhost` / a NetBIOS name on the right-hand side.
38. Folding by adding new whitespace to unstructured values (changes the content), or producing whitespace-only continuation lines.
39. Treating `filter_var` as the source of truth for addresses, or lowercasing local-parts.
40. Getting the line-ending regex order wrong: `/\n|\r\n/` breaks CRLF handling. Use `/\r\n|\r|\n/`.

**MIME and transfer encoding**
41. Sending 8bit content without 8BITMIME and `BODY=8BITMIME`, or raw UTF-8 headers without SMTPUTF8. 8BITMIME never covers headers.
42. Using QP or base64 on a multipart or on message/rfc822.
43. QP errors: unencoded trailing whitespace; 77-character lines because the `=` wasn't counted; soft breaks inside `=XX`; lowercase hex; `=` not encoded as `=3D`.
44. Base64 without wrapping. `base64_encode()` produces one line longer than 998.
45. Normalizing line endings in binary attachments (corrupts the files), or not normalizing text before base64.
46. A boundary that occurs inside a 7bit part, nested boundaries where one is a prefix of another, or an unquoted boundary containing `=`.
47. Wrong nesting: attachments inside alternative, HTML before plain text, related without `type=`, inline images in mixed instead of related (they show up as attachments), or inline parts that nothing references.
48. Treating the CRLF before a delimiter as part of the content (one extra or missing newline), or leaving out the blank line after a part's headers.
49. RFC 2231 errors: quoting extended values, `+` for spaces from `urlencode`, repeating the charset on every segment, gaps in the numbering, or splitting a `%XX`.
50. Attaching an .eml as message/rfc822 with base64 encoding.
51. Computing SIZE before the DKIM header is added, or counting dot-stuffed bytes.
52. On this Windows repo, `* text=auto` and editor line endings will silently change CRLF fixtures and heredocs. Build expected bytes with explicit `"\r\n"` and mark fixtures `-text`.
53. Requesting SMTPUTF8 when it isn't needed, which makes the message undeliverable through hops without SMTPUTF8.
54. IDN errors: Punycoding the whole domain instead of each label, encoding labels that are already ASCII, forgetting `xn--`, or skipping NFC (a different, wrong A-label).
55. `chunk_split()` edge cases: it appends a trailing CRLF, and the empty-string input needs checking.
