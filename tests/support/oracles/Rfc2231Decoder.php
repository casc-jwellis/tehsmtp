<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * An independent MIME parameter parser with RFC 2231 decoding (test oracle, §9.3), written from
 * RFC 2045 §5.1 and RFC 2231 §3, §4 and §7, sharing no code with the library.
 *
 * It is strict and throws \UnexpectedValueException for: a value that is neither a token nor a
 * quoted-string; a quoted extended value; sections that do not run 0, 1, 2 ... without gaps or
 * with leading zeros; a charset'language' prefix anywhere but an extended section 0; an
 * ext-octet that is not "%" plus two UPPER-case hex digits (so a "%XX" split across sections
 * fails); a repeated parameter name; and extended UTF-8 that does not decode.
 */
final class Rfc2231Decoder
{
    private const ATTRIBUTE_CHAR = '[!#$&+\-.0-9A-Z^_`a-z{|}~]';
    private const TOKEN = '/\A[!#$%&\'*+\-.0-9A-Z^_`a-z{|}~]+/';

    /**
     * Unfolds one header field ("Name: value; params\r\n") and parses its body.
     *
     * @return array{value: string, params: array<string, string>, segments: array<string, list<string>>}
     */
    public static function field(string $field): array
    {
        if (!\str_ends_with($field, "\r\n")) {
            throw new \UnexpectedValueException('a header field ends in CRLF');
        }
        $unfolded = (string) \preg_replace('/\r\n(?=[ \t])/', '', \substr($field, 0, -2));
        if (\preg_match('/\A[\x21-\x39\x3B-\x7E]+:(.*)\z/s', $unfolded, $m) !== 1 || \preg_match('/[\r\n]/', $m[1]) === 1) {
            throw new \UnexpectedValueException('not a single header field');
        }
        return self::parse($m[1]);
    }

    /**
     * Parses "value *(; parameter)". params maps each lower-cased name to its value: "name" for
     * a plain parameter (or regular-only sections), "name*" for an extended or continued one
     * (decoded to UTF-8). segments lists the decoded octets of each section of a continued
     * parameter, keyed like params.
     *
     * @return array{value: string, params: array<string, string>, segments: array<string, list<string>>}
     */
    public static function parse(string $body): array
    {
        $s = \ltrim($body, " \t");
        if (\preg_match('/\A[^;\s]+/', $s, $m) !== 1) {
            throw new \UnexpectedValueException('no leading value');
        }
        $value = $m[0];
        $s = \ltrim(\substr($s, \strlen($m[0])), " \t");
        $raw = [];      // name => [section => [extended, text]]
        $params = [];   // unsectioned parameters, "name" or "name*" => value
        while ($s !== '') {
            if ($s[0] !== ';') {
                throw new \UnexpectedValueException('expected ";" before ' . Assert::escape($s, 40));
            }
            $s = \ltrim(\substr($s, 1), " \t");
            if (\preg_match('/\A(' . self::ATTRIBUTE_CHAR . '+)(?:\*(0|[1-9][0-9]*))?(\*)?=/', $s, $m) !== 1) {
                throw new \UnexpectedValueException('bad parameter name at ' . Assert::escape($s, 40));
            }
            $name = \strtolower($m[1]);
            $section = ($m[2] ?? '') === '' ? -1 : (int) $m[2];
            $extended = ($m[3] ?? '') === '*';
            $s = \substr($s, \strlen($m[0]));
            if ($s !== '' && $s[0] === '"') {
                if ($extended) {
                    throw new \UnexpectedValueException("extended value of {$name} must not be quoted (RFC 2231 §7)");
                }
                [$text, $s] = self::quoted($s);
            } elseif (\preg_match(self::TOKEN, $s, $t) === 1) {
                $text = $t[0];
                $s = \substr($s, \strlen($t[0]));
            } else {
                throw new \UnexpectedValueException("the value of {$name} is neither a token nor a quoted-string");
            }
            $s = \ltrim($s, " \t");
            if ($section === -1) {
                $key = $extended ? "{$name}*" : $name;
                if (isset($params[$key])) {
                    throw new \UnexpectedValueException("parameter {$key} repeated");
                }
                $params[$key] = $extended ? self::extended($text, true, $name) : $text;
                if ($extended && \preg_match('//u', $params[$key]) !== 1) {
                    throw new \UnexpectedValueException("{$key} is not valid UTF-8");
                }
                continue;
            }
            if (isset($raw[$name][$section])) {
                throw new \UnexpectedValueException("parameter {$name} section {$section} repeated");
            }
            $raw[$name][$section] = [$extended, $text];
        }
        $segments = [];
        foreach ($raw as $name => $sections) {
            \ksort($sections);
            if (\array_keys($sections) !== \range(0, \count($sections) - 1)) {
                throw new \UnexpectedValueException("sections of {$name} do not run 0, 1, 2 ... without gaps");
            }
            $anyExtended = false;
            $parts = [];
            foreach ($sections as $index => [$extended, $text]) {
                $parts[] = $extended ? self::extended($text, $index === 0, $name) : $text;
                $anyExtended = $anyExtended || $extended;
            }
            $key = $anyExtended ? "{$name}*" : $name;
            if (isset($params[$key])) {
                throw new \UnexpectedValueException("parameter {$key} given twice");
            }
            $joined = \implode('', $parts);
            if ($anyExtended && \preg_match('//u', $joined) !== 1) {
                throw new \UnexpectedValueException("{$key} is not valid UTF-8");
            }
            $params[$key] = $joined;
            $segments[$key] = $parts;
        }
        return ['value' => $value, 'params' => $params, 'segments' => $segments];
    }

    /** An RFC 2045 quoted-string at the start of $s: [unescaped text, rest]. */
    private static function quoted(string $s): array
    {
        $text = '';
        for ($i = 1, $n = \strlen($s); $i < $n; $i++) {
            if ($s[$i] === '\\') {
                $text .= $s[++$i] ?? throw new \UnexpectedValueException('dangling backslash');
            } elseif ($s[$i] === '"') {
                return [$text, \substr($s, $i + 1)];
            } elseif ($s[$i] === "\r" || $s[$i] === "\n") {
                throw new \UnexpectedValueException('CR or LF in a quoted-string');
            } else {
                $text .= $s[$i];
            }
        }
        throw new \UnexpectedValueException('unterminated quoted-string');
    }

    /** Decodes an extended value (RFC 2231 §7); $initial: it carries charset'language'. */
    private static function extended(string $text, bool $initial, string $name): string
    {
        if ($initial) {
            if (\preg_match("/\\A([^']*)'([^']*)'(.*)\\z/s", $text, $m) !== 1) {
                throw new \UnexpectedValueException("{$name}: the initial extended section needs charset'language'");
            }
            if (!\in_array(\strtolower($m[1]), ['utf-8', 'us-ascii'], true)) {
                throw new \UnexpectedValueException("{$name}: charset {$m[1]} is not supported by this oracle");
            }
            $text = $m[3];
        }
        if (\preg_match('/\A(?:' . self::ATTRIBUTE_CHAR . '|%[0-9A-F]{2})*\z/', $text) !== 1) {
            throw new \UnexpectedValueException("{$name}: extended text must be attribute-chars and %XX with upper-case hex: " . Assert::escape($text, 80));
        }
        return (string) \preg_replace_callback('/%([0-9A-F]{2})/', static fn (array $m): string => \chr((int) \hexdec($m[1])), $text);
    }
}
