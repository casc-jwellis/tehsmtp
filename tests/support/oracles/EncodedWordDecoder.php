<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * An independent RFC 2047 decoder (test oracle, §9.3), written from the RFC text and sharing no
 * code with the library, so a bug in the encoder cannot hide behind the same bug here.
 *
 * It is strict: an encoded-word must match RFC 2047 §2 exactly (charset and encoding tokens,
 * encoded-text of printable ASCII without "?" or SP, at most 75 characters); B text must be
 * padded base64 (§4.1); Q text follows §4.2 (and, with $phrase, the §5(3) character set).
 * A malformed word throws \UnexpectedValueException, it is never shown as plain text.
 *
 * Display rules (§6.2): whitespace between two adjacent encoded-words is dropped; any other
 * whitespace and every other character are kept. Charsets: UTF-8, US-ASCII, ISO-8859-1, and the
 * ASCII and Hebrew-letter parts of ISO-8859-2 and ISO-8859-8 (enough for the §8 examples).
 */
final class EncodedWordDecoder
{
    /** RFC 2047 §2 especials, which a charset or encoding token must not contain. */
    private const TOKEN = '[^\x00-\x20()<>@,;:"\/\[\]?.=\x7F-\xFF]+';

    /**
     * Decodes an unfolded field body for display (UTF-8). With $comment, "(" and ")" delimit
     * tokens as they do in a structured field's comment (§5(2)); otherwise they are text.
     */
    public static function decode(string $text, bool $comment = false, bool $phrase = false): string
    {
        $pattern = $comment ? '/([ \t]+|[()])/' : '/([ \t]+)/';
        $pieces = \preg_split($pattern, $text, -1, \PREG_SPLIT_DELIM_CAPTURE | \PREG_SPLIT_NO_EMPTY);
        $out = '';
        $pendingSpace = '';
        $afterWord = false;
        foreach ($pieces as $piece) {
            if (\preg_match('/\A[ \t]+\z/', $piece) === 1) {
                $pendingSpace .= $piece;
                continue;
            }
            $decoded = self::word($piece, $phrase);
            if ($decoded !== null) {
                $out .= ($afterWord ? '' : $pendingSpace) . $decoded;   // dropped between two encoded-words
                $afterWord = true;
            } else {
                $out .= $pendingSpace . $piece;
                $afterWord = false;
            }
            $pendingSpace = '';
        }
        return $out . $pendingSpace;
    }

    /** The encoded-words of an unfolded text, in order. @return list<string> */
    public static function words(string $text): array
    {
        $words = [];
        foreach (\preg_split('/[ \t()]+/', $text, -1, \PREG_SPLIT_NO_EMPTY) as $piece) {
            if (self::word($piece) !== null) {
                $words[] = $piece;
            }
        }
        return $words;
    }

    /**
     * Unfolds one header field ("Name: body\r\n", RFC 5322 §2.2.3) and returns [name, body]: the
     * body without the single SP that follows the colon.
     *
     * @return array{string, string}
     */
    public static function field(string $field): array
    {
        if (!\str_ends_with($field, "\r\n")) {
            throw new \UnexpectedValueException('a header field ends in CRLF');
        }
        $unfolded = (string) \preg_replace('/\r\n(?=[ \t])/', '', \substr($field, 0, -2));
        if (\preg_match('/[\r\n]/', $unfolded) === 1 || \preg_match('/\A([\x21-\x39\x3B-\x7E]+):(.*)\z/s', $unfolded, $m) !== 1) {
            throw new \UnexpectedValueException('not a single header field: ' . Assert::escape($field, 120));
        }
        return [$m[1], \str_starts_with($m[2], ' ') ? \substr($m[2], 1) : $m[2]];
    }

    /**
     * The decoded text (UTF-8) of one encoded-word, or null when $token is not shaped like one
     * ("=?" … "?="). A token shaped like one but malformed throws.
     */
    public static function word(string $token, bool $phrase = false): ?string
    {
        if (!\str_starts_with($token, '=?') || !\str_ends_with($token, '?=') || \strlen($token) < 4) {
            return null;
        }
        if (\preg_match('/\A=\?(' . self::TOKEN . ')\?(' . self::TOKEN . ')\?([\x21-\x3E\x40-\x7E]+)\?=\z/', $token, $m) !== 1) {
            if (\substr_count($token, '?') < 4) {
                return null;   // e.g. "=?x?=" is ordinary text to a decoder
            }
            throw new \UnexpectedValueException('malformed encoded-word ' . Assert::escape($token, 120));
        }
        if (\strlen($token) > 75) {
            throw new \UnexpectedValueException('encoded-word longer than 75 characters: ' . \strlen($token));
        }
        [, $charset, $encoding, $text] = $m;
        $charset = \strtoupper((string) \preg_replace('/\*.*\z/s', '', $charset));   // RFC 2231 §5 language suffix
        $bytes = match (\strtoupper($encoding)) {
            'B' => self::base64($text),
            'Q' => self::q($text, $phrase),
            default => throw new \UnexpectedValueException("unknown encoding {$encoding}"),
        };
        return self::toUtf8($bytes, $charset);
    }

    private static function base64(string $text): string
    {
        if (\strlen($text) % 4 !== 0 || \preg_match('/\A[A-Za-z0-9+\/]*(?:[A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?\z/', $text) !== 1) {
            throw new \UnexpectedValueException('B encoded-text is not padded base64: ' . $text);
        }
        return (string) \base64_decode($text, true);
    }

    private static function q(string $text, bool $phrase): string
    {
        if ($phrase && \preg_match('/\A(?:[A-Za-z0-9!*+\-\/_]|=[0-9A-F]{2})*\z/', $text) !== 1) {
            throw new \UnexpectedValueException('Q text uses characters outside the RFC 2047 §5(3) phrase set: ' . $text);
        }
        if (\preg_match('/=(?![0-9A-Fa-f]{2})/', $text) === 1) {
            throw new \UnexpectedValueException('"=" in Q text must start a hex pair: ' . $text);
        }
        $out = '';
        for ($i = 0, $n = \strlen($text); $i < $n; $i++) {
            $c = $text[$i];
            if ($c === '_') {
                $out .= ' ';
            } elseif ($c === '=') {
                $out .= \chr((int) \hexdec(\substr($text, $i + 1, 2)));
                $i += 2;
            } else {
                $out .= $c;
            }
        }
        return $out;
    }

    private static function toUtf8(string $bytes, string $charset): string
    {
        switch ($charset) {
            case 'UTF-8':
                if (\preg_match('//u', $bytes) !== 1) {
                    throw new \UnexpectedValueException('a UTF-8 encoded-word holds invalid UTF-8 (a character split across words?)');
                }
                return $bytes;
            case 'US-ASCII':
            case 'ISO-8859-2':
                if (\preg_match('/[\x80-\xFF]/', $bytes) === 1) {
                    throw new \UnexpectedValueException("8-bit octets in {$charset} are not supported by this oracle");
                }
                return $bytes;
            case 'ISO-8859-1':
            case 'ISO-8859-8':
                $out = '';
                foreach (\str_split($bytes) as $b) {
                    $o = \ord($b);
                    if ($charset === 'ISO-8859-8' && $o >= 0x80) {
                        if ($o < 0xE0 || $o > 0xFA) {
                            throw new \UnexpectedValueException(\sprintf('ISO-8859-8 octet 0x%02X is not supported by this oracle', $o));
                        }
                        $o += 0x05D0 - 0xE0;   // the Hebrew letters
                    }
                    $out .= Prop::chr($o);
                }
                return $out;
            default:
                throw new \UnexpectedValueException("charset {$charset} is not supported by this oracle");
        }
    }
}
