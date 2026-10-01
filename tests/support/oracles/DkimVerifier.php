<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * An independent DKIM verifier for the tests (§9.3), written from the text of RFC 6376 (§3.2 tag
 * lists, §3.4 canonicalisation, §3.5 the signature field, §3.6.1 key records, §3.7 hashing,
 * §5.4.2 field selection, §6.1 verification) and RFC 8463 (ed25519-sha256).
 *
 * It shares NO code with the library: it never touches a Tehsmtp\ class. Where the library
 * streams, this works on whole strings (the body as a list of lines, each canonicalisation step
 * as its own regex, as the RFC lists them), so a bug in the library's state machine cannot hide
 * behind the same bug here.
 */
final class DkimVerifier
{
    /** FWS as the tag-list grammar uses it: WSP, and CRLF only when WSP follows (RFC 5322 §3.2.2). */
    private const FWS = '(?:[ \t]|\r\n(?=[ \t]))';

    /**
     * Verifies every DKIM-Signature field of a message, top to bottom.
     *
     * @param array<string, string> $keys the DNS: "<selector>._domainkey.<domain>" => the TXT value
     * @return list<array{ok: bool, domain: string, selector: string, algorithm: string, error: ?string}>
     */
    public static function verify(string $message, array $keys): array
    {
        [$header, $body] = self::split($message);
        $fields = self::headerFields($header);
        $results = [];
        foreach ($fields as $field) {
            if (\strtolower(self::name($field)) === 'dkim-signature') {
                $results[] = self::check($field, $fields, $body, $keys);
            }
        }
        return $results;
    }

    /** True when the message has at least one signature and every one of them verifies. */
    public static function allValid(string $message, array $keys): bool
    {
        $results = self::verify($message, $keys);
        return $results !== [] && \array_filter($results, static fn (array $r): bool => !$r['ok']) === [];
    }

    /** "simple" or "relaxed" body canonicalisation (RFC 6376 §3.4.3, §3.4.4) of a whole body. */
    public static function canonicalBody(string $body, string $algorithm): string
    {
        // The body is a sequence of lines, each ended by CRLF; a final line without CRLF still counts.
        $lines = \explode("\r\n", $body);
        if (\str_ends_with($body, "\r\n") || $body === '') {
            \array_pop($lines);   // the empty "line" after the last CRLF is not a line
        }
        if ($algorithm === 'relaxed') {
            foreach ($lines as $i => $line) {
                $line = \rtrim($line, " \t");                          // a. ignore whitespace at the end of lines
                $lines[$i] = \preg_replace('/[ \t]+/', ' ', $line);   // a. reduce WSP sequences to one SP
            }
        } elseif ($algorithm !== 'simple') {
            throw new \InvalidArgumentException("unknown body canonicalization {$algorithm}");
        }
        while ($lines !== [] && \end($lines) === '') {   // b. / §3.4.3: ignore empty lines at the end
            \array_pop($lines);
        }
        if ($lines === []) {
            return $algorithm === 'simple' ? "\r\n" : '';   // §3.4.3: an empty body is one CRLF; §3.4.4: nothing
        }
        return \implode("\r\n", $lines) . "\r\n";
    }

    /** "simple" or "relaxed" canonicalisation of one field given WITHOUT its final CRLF (RFC 6376 §3.4.1, §3.4.2). */
    public static function canonicalHeader(string $field, string $algorithm): string
    {
        if ($algorithm === 'simple') {
            return $field;
        }
        if ($algorithm !== 'relaxed') {
            throw new \InvalidArgumentException("unknown header canonicalization {$algorithm}");
        }
        $colon = \strpos($field, ':');
        $name = \substr($field, 0, $colon);
        $value = \substr($field, $colon + 1);
        $name = \strtolower($name);                                // convert the name to lower case
        $value = \preg_replace('/\r\n(?=[ \t])/', '', $value);     // unfold continuation lines
        $name = \preg_replace('/[ \t]+/', ' ', $name);             // runs of WSP become one SP
        $value = \preg_replace('/[ \t]+/', ' ', $value);
        $value = \preg_replace('/ \z/', '', $value);               // delete WSP at the end of the value
        $name = \preg_replace('/ \z/', '', $name);                 // delete WSP before the colon
        $value = \preg_replace('/\A /', '', $value);               // ... and after it
        return $name . ':' . $value;
    }

    /**
     * Parses a tag-list (RFC 6376 §3.2) strictly by its ABNF.
     *
     * @return array<string, string> tag name => value (FWS inside kept, around it removed)
     * @throws \UnexpectedValueException on a syntax error or a duplicate tag
     */
    public static function parseTags(string $list): array
    {
        $fws = self::FWS;
        $tagSpec = "/\\G{$fws}*([A-Za-z][A-Za-z0-9_]*){$fws}*={$fws}*((?:[\\x21-\\x3A\\x3C-\\x7E]+(?:{$fws}+[\\x21-\\x3A\\x3C-\\x7E]+)*)?){$fws}*(;|\\z)/";
        $tags = [];
        $offset = 0;
        $length = \strlen($list);
        while ($offset < $length) {
            if (\preg_match("/\\G{$fws}*\\z/", $list, $m, 0, $offset) === 1) {
                break;   // only FWS after a trailing ";"
            }
            if (\preg_match($tagSpec, $list, $m, 0, $offset) !== 1) {
                throw new \UnexpectedValueException('tag-list syntax error at offset ' . $offset . ': ' . \json_encode(\substr($list, $offset, 40)));
            }
            if (isset($tags[$m[1]])) {
                throw new \UnexpectedValueException("duplicate tag {$m[1]}");
            }
            $tags[$m[1]] = $m[2];
            $offset += \strlen($m[0]);
            if ($m[3] === '') {
                break;
            }
        }
        return $tags;
    }

    /**
     * The fields of a header block (each ending in CRLF), unfolding-aware: a line beginning with
     * WSP belongs to the field above it.
     *
     * @return list<string> each field without its final CRLF
     */
    public static function headerFields(string $header): array
    {
        $fields = [];
        foreach (\explode("\r\n", $header) as $line) {
            if ($line === '') {
                continue;
            }
            if (($line[0] === ' ' || $line[0] === "\t") && $fields !== []) {
                $fields[\count($fields) - 1] .= "\r\n" . $line;
            } else {
                $fields[] = $line;
            }
        }
        return $fields;
    }

    /** [header block ending in CRLF, body]: split at the first empty line. */
    private static function split(string $message): array
    {
        $at = \strpos($message, "\r\n\r\n");
        return $at === false ? [$message, ''] : [\substr($message, 0, $at + 2), \substr($message, $at + 4)];
    }

    private static function name(string $field): string
    {
        $colon = \strpos($field, ':');
        return \rtrim($colon === false ? $field : \substr($field, 0, $colon), " \t");
    }

    /** Verifies one DKIM-Signature field (RFC 6376 §6.1). */
    private static function check(string $signatureField, array $fields, string $body, array $keys): array
    {
        $result = ['ok' => false, 'domain' => '', 'selector' => '', 'algorithm' => '', 'error' => null];
        try {
            $tags = self::parseTags(\substr($signatureField, \strpos($signatureField, ':') + 1));
            foreach (['v', 'a', 'b', 'bh', 'd', 'h', 's'] as $required) {   // §6.1.1
                if (!isset($tags[$required])) {
                    throw new \UnexpectedValueException("missing required tag {$required}=");
                }
            }
            $result['domain'] = $tags['d'];
            $result['selector'] = $tags['s'];
            $result['algorithm'] = $tags['a'];
            if ($tags['v'] !== '1') {
                throw new \UnexpectedValueException('v= is not 1');
            }
            $names = \array_map(static fn (string $n): string => \strtolower(\trim($n, " \t\r\n")), \explode(':', $tags['h']));
            if (!\in_array('from', $names, true)) {
                throw new \UnexpectedValueException('h= does not include From');
            }
            if (isset($tags['i']) && !\preg_match('/@(?:.*\.)?' . \preg_quote(\strtolower($tags['d']), '/') . '\z/', \strtolower($tags['i']))) {
                throw new \UnexpectedValueException('i= is not in d= or a subdomain of it');
            }
            if (isset($tags['x'], $tags['t']) && (int) $tags['x'] <= (int) $tags['t']) {
                throw new \UnexpectedValueException('x= is not after t=');
            }
            [$headerAlg, $bodyAlg] = \array_pad(\explode('/', \strtolower($tags['c'] ?? 'simple/simple'), 2), 2, 'simple');

            // §3.7 step 1: the body hash (after l= truncation, if any).
            $canonicalBody = self::canonicalBody($body, $bodyAlg);
            if (isset($tags['l'])) {
                $canonicalBody = \substr($canonicalBody, 0, (int) $tags['l']);
            }
            $bh = \base64_encode(\hash('sha256', $canonicalBody, true));
            if ($bh !== \preg_replace('/[ \t\r\n]/', '', $tags['bh'])) {
                throw new \UnexpectedValueException('body hash mismatch');
            }

            // §3.7 step 2: the selected fields, bottom-up (§5.4.2), each with CRLF...
            $input = '';
            $used = [];
            foreach ($names as $name) {
                $used[$name] = ($used[$name] ?? 0) + 1;
                $instances = \array_values(\array_filter(\array_reverse($fields), static fn (string $f): bool => \strtolower(self::name($f)) === $name));
                if (isset($instances[$used[$name] - 1])) {
                    $input .= self::canonicalHeader($instances[$used[$name] - 1], $headerAlg) . "\r\n";
                }
            }
            // ... then this signature with its b= value (and the whitespace around it) removed, without CRLF.
            $colon = \strpos($signatureField, ':') + 1;
            $value = \preg_replace('/((?:\A|;)' . self::FWS . '*b' . self::FWS . '*=)[^;]*/', '$1', \substr($signatureField, $colon), 1, $replaced);
            if ($replaced !== 1) {
                throw new \UnexpectedValueException('b= not found in the field');
            }
            $input .= self::canonicalHeader(\substr($signatureField, 0, $colon) . $value, $headerAlg);

            $signature = \base64_decode(\preg_replace('/[ \t\r\n]/', '', $tags['b']), true);
            if ($signature === false) {
                throw new \UnexpectedValueException('b= is not base64');
            }
            $result['ok'] = self::verifySignature($tags['a'], $input, $signature, self::key($keys, $tags));
            if (!$result['ok']) {
                $result['error'] = 'signature does not verify';
            }
        } catch (\UnexpectedValueException $e) {
            $result['error'] = $e->getMessage();
        }
        return $result;
    }

    /** The key record (§3.6.1): [k=, the decoded p=]. */
    private static function key(array $keys, array $tags): array
    {
        $name = \strtolower($tags['s'] . '._domainkey.' . $tags['d']);
        $record = null;
        foreach ($keys as $dnsName => $value) {
            if (\strtolower($dnsName) === $name) {
                $record = $value;
            }
        }
        if ($record === null) {
            throw new \UnexpectedValueException("no key record for {$name}");
        }
        $key = self::parseTags($record);
        if (isset($key['v']) && $key['v'] !== 'DKIM1') {
            throw new \UnexpectedValueException('key record v= is not DKIM1');
        }
        if (isset($key['h']) && !\in_array('sha256', \array_map('trim', \explode(':', $key['h'])), true)) {
            throw new \UnexpectedValueException('key record h= excludes sha256');
        }
        $p = \preg_replace('/[ \t\r\n]/', '', $key['p'] ?? '');
        if ($p === '') {
            throw new \UnexpectedValueException('the key is revoked (empty p=)');
        }
        $decoded = \base64_decode($p, true);
        if ($decoded === false) {
            throw new \UnexpectedValueException('key record p= is not base64');
        }
        return [$key['k'] ?? 'rsa', $decoded];
    }

    private static function verifySignature(string $algorithm, string $input, string $signature, array $key): bool
    {
        [$type, $material] = $key;
        if ($algorithm === 'rsa-sha256' && $type === 'rsa') {
            $pem = "-----BEGIN PUBLIC KEY-----\n" . \wordwrap(\base64_encode($material), 64, "\n", true) . "\n-----END PUBLIC KEY-----\n";
            $ok = \openssl_verify($input, $signature, $pem, \OPENSSL_ALGO_SHA256);
            while (\openssl_error_string() !== false) {
                // drain the queue, so a failed verification leaves nothing behind for later tests
            }
            return $ok === 1;
        }
        if ($algorithm === 'ed25519-sha256' && $type === 'ed25519') {   // RFC 8463 §3: PureEdDSA over the SHA-256 of the input
            if (!\function_exists('sodium_crypto_sign_verify_detached')) {
                throw new \UnexpectedValueException('ed25519-sha256 needs ext-sodium');
            }
            return \strlen($material) === 32 && \strlen($signature) === 64
                && \sodium_crypto_sign_verify_detached($signature, \hash('sha256', $input, true), $material);
        }
        throw new \UnexpectedValueException("a={$algorithm} does not match the key type k={$type}");
    }
}
