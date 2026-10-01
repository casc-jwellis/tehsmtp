<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * An independent MIME message parser (test oracle, §9.3), written from RFC 5322 §2-§3, RFC 2045
 * and RFC 2046 §5.1, and sharing no code with the library. Parameters go through the
 * Rfc2231Decoder oracle, quoted-printable through QpDecoder and display names through
 * EncodedWordDecoder, so a bug in the library's encoders cannot hide behind the same bug here.
 *
 * parse() is strict and throws \UnexpectedValueException for anything the §6.1 wire rules or the
 * RFCs forbid:
 *   - a CR or LF that is not part of CRLF, a NUL, or a line over 998 octets (RFC 5322 §2.1.1);
 *   - an octet above 0x7F in a body, or in a header unless $utf8Headers (RFC 6532);
 *   - a header line that neither starts a field ("name:") nor continues one, a whitespace-only
 *     continuation line, or no blank line after the header section;
 *   - an unknown Content-Transfer-Encoding, a composite type (multipart/*, message/*) with
 *     anything but 7bit, 8bit or binary (RFC 2045 §6.4), a leaf declared 7bit holding 8-bit data;
 *   - malformed quoted-printable (QpDecoder) or base64 (lines over 76 characters, characters
 *     outside the alphabet, bad padding);
 *   - a multipart without a valid boundary (1-70 bchars, not ending in SP, RFC 2046 §5.1.1), or
 *     without its close-delimiter; a body part without its blank line.
 *
 * An entity is an array: headers (list of [name, raw field, unfolded value]), type (lower-cased
 * "type/subtype"), params (Rfc2231Decoder), cte (lower-cased), body (the raw body octets), and
 * for a leaf content (the decoded octets), for a multipart preamble, parts and epilogue.
 */
final class MimeDecoder
{
    /** RFC 2046 §5.1.1 bchars. */
    private const BCHARS = '/\A[0-9A-Za-z\'()+_,\-.\/:=? ]{0,69}[0-9A-Za-z\'()+_,\-.\/:=?]\z/';

    /**
     * Parses a whole message (headers, blank line, body) into an entity tree.
     *
     * @return array<string, mixed>
     */
    public static function parse(string $message, bool $utf8Headers = false): array
    {
        if (\preg_match('/\r(?!\n)|(?<!\r)\n/', $message, $m, \PREG_OFFSET_CAPTURE) === 1) {
            throw new \UnexpectedValueException('a bare CR or LF at offset ' . $m[0][1]);
        }
        if (\str_contains($message, "\0")) {
            throw new \UnexpectedValueException('a NUL octet');
        }
        foreach (\explode("\r\n", $message) as $number => $line) {
            if (\strlen($line) > 998) {
                throw new \UnexpectedValueException('line ' . ($number + 1) . ' has ' . \strlen($line) . ' octets (998 at most)');
            }
        }
        $end = \strpos($message, "\r\n\r\n");
        $body = $end === false ? null : \substr($message, $end + 4);
        if ($body !== null && \preg_match('/[\x80-\xFF]/', $body) === 1) {
            throw new \UnexpectedValueException('an 8-bit octet in the body (built messages are 7-bit, S1)');
        }
        return self::entity($message, true, $utf8Headers);
    }

    /**
     * The fields of a header section ("Name: value CRLF"*, no blank line), unfolded.
     *
     * @return list<array{string, string, string}> [name as written, raw field with its CRLF, unfolded value]
     */
    public static function headerFields(string $section, bool $utf8 = false): array
    {
        if ($section === '') {
            return [];
        }
        if (!\str_ends_with($section, "\r\n")) {
            throw new \UnexpectedValueException('a header section ends in CRLF');
        }
        if (\preg_match('/[\x80-\xFF]/', $section) === 1 && (!$utf8 || \preg_match('//u', $section) !== 1)) {
            throw new \UnexpectedValueException('8-bit octets in a header section (RFC 6532 needs SMTPUTF8)');
        }
        $fields = [];
        foreach (\explode("\r\n", \substr($section, 0, -2)) as $number => $line) {
            if ($line !== '' && ($line[0] === ' ' || $line[0] === "\t")) {
                if ($fields === []) {
                    throw new \UnexpectedValueException('the header section starts with a continuation line');
                }
                if (\trim($line, " \t") === '') {
                    throw new \UnexpectedValueException('line ' . ($number + 1) . ' of the header is whitespace only (RFC 5322 §3.2.2)');
                }
                $fields[\count($fields) - 1][] = $line;
                continue;
            }
            if (\preg_match('/\A[\x21-\x39\x3B-\x7E]+:/', $line) !== 1) {
                throw new \UnexpectedValueException('header line ' . ($number + 1) . ' is not a field: ' . Assert::escape($line, 80));
            }
            $fields[] = [$line];
        }
        $out = [];
        foreach ($fields as $lines) {
            $raw = \implode("\r\n", $lines) . "\r\n";
            $colon = \strpos($lines[0], ':');
            $value = \substr(\implode('', $lines), $colon + 1);   // unfolding removes each CRLF (RFC 5322 §2.2.3)
            $out[] = [\substr($lines[0], 0, $colon), $raw, \str_starts_with($value, ' ') ? \substr($value, 1) : $value];
        }
        return $out;
    }

    /** The unfolded value of the one field named $name (case-insensitive), or null; two such fields throw. */
    public static function header(array $entity, string $name): ?string
    {
        $found = null;
        foreach ($entity['headers'] as [$fieldName, , $value]) {
            if (\strcasecmp($fieldName, $name) === 0) {
                if ($found !== null) {
                    throw new \UnexpectedValueException("the field {$name} occurs twice");
                }
                $found = $value;
            }
        }
        return $found;
    }

    /** The names of an entity's fields in order, as written. @return list<string> */
    public static function fieldNames(array $entity): array
    {
        return \array_map(static fn (array $f): string => $f[0], $entity['headers']);
    }

    /**
     * The leaves of an entity tree in document order.
     *
     * @return list<array<string, mixed>>
     */
    public static function leaves(array $entity): array
    {
        if (!isset($entity['parts'])) {
            return [$entity];
        }
        $out = [];
        foreach ($entity['parts'] as $part) {
            \array_push($out, ...self::leaves($part));
        }
        return $out;
    }

    /**
     * The tree's shape, e.g. "multipart/mixed(multipart/alternative(text/plain,text/html),application/pdf)".
     */
    public static function shape(array $entity): string
    {
        if (!isset($entity['parts'])) {
            return $entity['type'];
        }
        return $entity['type'] . '(' . \implode(',', \array_map([self::class, 'shape'], $entity['parts'])) . ')';
    }

    /**
     * Parses an RFC 5322 §3.4 address-list (an unfolded field value) for display: each mailbox's
     * decoded display name and addr-spec. Encoded-words in phrases are decoded (RFC 2047 §5(3)),
     * whitespace between two adjacent encoded-words is dropped, quoted-strings are unescaped,
     * comments are dropped and groups are flattened.
     *
     * @return list<array{name: string, address: string}>
     */
    public static function addresses(string $value): array
    {
        $tokens = self::addressTokens($value);
        $out = [];
        $phrase = [];
        $inAngle = false;
        $angle = '';
        $bare = '';
        foreach ($tokens as [$type, $text, $space]) {
            if ($inAngle) {
                if ($type === '>') {
                    $out[] = ['name' => self::phrase($phrase), 'address' => $angle];
                    [$phrase, $inAngle, $angle] = [[], false, ''];
                } else {
                    $angle .= $type === 'q' ? '"' . \addcslashes($text, '\\"') . '"' : $text;
                }
                continue;
            }
            switch ($type) {
                case '<':
                    $inAngle = true;
                    break;
                case ':':
                    $phrase = [];   // a group's name is discarded
                    break;
                case ',':
                case ';':
                    if ($phrase !== []) {
                        $out[] = ['name' => '', 'address' => self::bareAddress($phrase)];
                        $phrase = [];
                    }
                    break;
                default:
                    $phrase[] = [$type, $text, $space];
            }
        }
        if ($inAngle) {
            throw new \UnexpectedValueException('an unclosed "<"');
        }
        if ($phrase !== []) {
            $out[] = ['name' => '', 'address' => self::bareAddress($phrase)];
        }
        return $out;
    }

    // ---------------------------------------------------------------------------------------

    /** @return array<string, mixed> */
    private static function entity(string $bytes, bool $top, bool $utf8Headers): array
    {
        if (\str_starts_with($bytes, "\r\n")) {
            [$section, $body] = ['', \substr($bytes, 2)];   // a body part without headers (RFC 2046 §5.1.1)
        } else {
            $end = \strpos($bytes, "\r\n\r\n");
            if ($end === false) {
                throw new \UnexpectedValueException('no blank line after the header section');
            }
            [$section, $body] = [\substr($bytes, 0, $end + 2), \substr($bytes, $end + 4)];
        }
        $headers = self::headerFields($section, $top && $utf8Headers);
        $entity = ['headers' => $headers];
        $contentType = self::header($entity, 'Content-Type');
        $parsed = $contentType === null
            ? ['value' => 'text/plain', 'params' => ['charset' => 'us-ascii']]   // RFC 2045 §5.2
            : Rfc2231Decoder::parse($contentType);
        $type = \strtolower($parsed['value']);
        if (\preg_match('~\A[!#$%&\'*+\-.0-9a-z^_`{|}\~]+/[!#$%&\'*+\-.0-9a-z^_`{|}\~]+\z~', $type) !== 1) {
            throw new \UnexpectedValueException("bad content type {$type}");
        }
        $cte = \strtolower(\trim(self::header($entity, 'Content-Transfer-Encoding') ?? '7bit'));
        if (!\in_array($cte, ['7bit', '8bit', 'binary', 'quoted-printable', 'base64'], true)) {
            throw new \UnexpectedValueException("unknown Content-Transfer-Encoding {$cte}");
        }
        $composite = \str_starts_with($type, 'multipart/') || \str_starts_with($type, 'message/');
        if ($composite && !\in_array($cte, ['7bit', '8bit', 'binary'], true)) {
            throw new \UnexpectedValueException("{$type} with Content-Transfer-Encoding {$cte} (RFC 2045 §6.4)");
        }
        $entity += ['type' => $type, 'params' => $parsed['params'], 'cte' => $cte, 'body' => $body];
        if (\str_starts_with($type, 'multipart/')) {
            return $entity + self::multipart($body, $parsed['params']['boundary'] ?? null, $utf8Headers);
        }
        $entity['content'] = match ($cte) {
            'quoted-printable' => QpDecoder::decode($body),
            'base64' => self::base64($body),
            default => $body,
        };
        if ($cte === '7bit' && \preg_match('/[\x80-\xFF]/', $body) === 1) {
            throw new \UnexpectedValueException('8-bit data in a 7bit part');
        }
        return $entity;
    }

    /** @return array{preamble: string, parts: list<array<string, mixed>>, epilogue: string} */
    private static function multipart(string $body, ?string $boundary, bool $utf8Headers): array
    {
        if ($boundary === null || \preg_match(self::BCHARS, $boundary) !== 1) {
            throw new \UnexpectedValueException('a multipart needs a boundary of 1-70 bchars not ending in SP');
        }
        // Delimiter lines: "--boundary" (+ "--" for the close-delimiter), optional transport
        // padding (LWSP), at the start of the body or after a CRLF, which belongs to the delimiter.
        $pattern = '/(?:\A|\r\n)--' . \preg_quote($boundary, '/') . '(--)?[ \t]*(?:\r\n|\z)/';
        if (\preg_match_all($pattern, $body, $m, \PREG_SET_ORDER | \PREG_OFFSET_CAPTURE) < 1) {
            throw new \UnexpectedValueException("no delimiter for boundary {$boundary}");
        }
        $parts = [];
        $preamble = null;
        $epilogue = null;
        $start = 0;
        foreach ($m as $match) {
            [$text, $offset] = $match[0];
            $close = isset($match[1]) && $match[1][0] === '--';
            $chunk = \substr($body, $start, $offset - $start);
            if ($preamble === null) {
                $preamble = $chunk;
            } else {
                $parts[] = self::entity($chunk, false, $utf8Headers);
            }
            $start = $offset + \strlen($text);
            if ($close) {
                $epilogue = \substr($body, $start);
                break;
            }
        }
        if ($epilogue === null) {
            throw new \UnexpectedValueException("no close-delimiter for boundary {$boundary}");
        }
        if ($parts === []) {
            throw new \UnexpectedValueException('a multipart without body parts');
        }
        return ['preamble' => $preamble, 'parts' => $parts, 'epilogue' => $epilogue];
    }

    /** Strict base64 (RFC 2045 §6.8): lines of at most 76 alphabet characters, CRLF between them. */
    private static function base64(string $body): string
    {
        foreach (\explode("\r\n", $body) as $number => $line) {
            if (\strlen($line) > 76 || \preg_match('~\A[A-Za-z0-9+/=]*\z~', $line) !== 1) {
                throw new \UnexpectedValueException('base64 line ' . ($number + 1) . ' is malformed or over 76 characters');
            }
        }
        $joined = \str_replace("\r\n", '', $body);
        $decoded = \base64_decode($joined, true);
        if ($decoded === false || \base64_encode($decoded) !== $joined) {
            throw new \UnexpectedValueException('base64 that does not decode canonically');
        }
        return $decoded;
    }

    /**
     * Tokens of an address list: [type, text, whitespace-before], type "a" (atom or dot-atom
     * run, domain literals included), "q" (quoted-string, unescaped) or a special < > : ; , @.
     *
     * @return list<array{string, string, bool}>
     */
    private static function addressTokens(string $s): array
    {
        $tokens = [];
        $space = false;
        $n = \strlen($s);
        for ($i = 0; $i < $n;) {
            $c = $s[$i];
            if ($c === ' ' || $c === "\t") {
                [$space, $i] = [true, $i + 1];
            } elseif ($c === '(') {
                for ($depth = 0; $i < $n; $i++) {
                    if ($s[$i] === '\\') {
                        $i++;
                    } elseif ($s[$i] === '(') {
                        $depth++;
                    } elseif ($s[$i] === ')' && --$depth === 0) {
                        break;
                    }
                }
                [$space, $i] = [true, $i + 1];
            } elseif ($c === '"') {
                $text = '';
                for ($i++; $i < $n && $s[$i] !== '"'; $i++) {
                    $text .= $s[$i] === '\\' ? $s[++$i] : $s[$i];
                }
                if ($i >= $n) {
                    throw new \UnexpectedValueException('an unclosed quoted-string');
                }
                $tokens[] = ['q', $text, $space];
                [$space, $i] = [false, $i + 1];
            } elseif (\str_contains('<>:;,', $c)) {
                $tokens[] = [$c, $c, $space];
                [$space, $i] = [false, $i + 1];
            } else {
                \preg_match('/\G(?:[^\s()<>:;,"\[]|\[[^\]]*\])+/', $s, $m, 0, $i);
                if (($m[0] ?? '') === '') {
                    throw new \UnexpectedValueException('unexpected character at offset ' . $i);
                }
                $tokens[] = ['a', $m[0], $space];
                [$space, $i] = [false, $i + \strlen($m[0])];
            }
        }
        return $tokens;
    }

    /** A display name: words joined by one SP, encoded-words decoded (none shown between two of them). */
    private static function phrase(array $words): string
    {
        $out = '';
        $previousEncoded = false;
        foreach ($words as $k => [$type, $text, $space]) {
            $decoded = $type === 'a' ? EncodedWordDecoder::word($text, true) : null;
            if ($k > 0 && $space && !($decoded !== null && $previousEncoded)) {
                $out .= ' ';
            }
            $out .= $decoded ?? $text;
            $previousEncoded = $decoded !== null;
        }
        return $out;
    }

    /** A bare addr-spec: its tokens with no whitespace between them (a quoted local part re-quoted). */
    private static function bareAddress(array $words): string
    {
        $address = '';
        foreach ($words as $k => [$type, $text, $space]) {
            if ($k > 0 && $space) {
                throw new \UnexpectedValueException('whitespace inside a bare addr-spec');
            }
            $address .= $type === 'q' ? '"' . \addcslashes($text, '\\"') . '"' : $text;
        }
        if (\preg_match('/\A[^@]+@[^@]+\z|\A"[^"]*"@[^@"]+\z/', $address) !== 1) {
            throw new \UnexpectedValueException('a list element that is neither name-addr nor addr-spec: ' . Assert::escape($address, 80));
        }
        return $address;
    }
}
