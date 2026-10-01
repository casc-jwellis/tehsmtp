<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * An independent quoted-printable decoder (test oracle, §9.3), written from RFC 2045 §6.7 and
 * sharing no code with the library.
 *
 * decode() is strict: it throws \UnexpectedValueException for anything the RFC's encoding
 * rules forbid, so a successful decode proves the input was well-formed QP:
 *   rule 1  "=" is followed by two UPPER-case hex digits, or ends the line (a soft break);
 *   rule 2  literal octets are 33-60 and 62-126 only;
 *   rule 3  SP and TAB are literal only when a printable character follows on the same line;
 *   rule 4  hard line breaks are CRLF; a bare CR or LF is an error;
 *   rule 5  an encoded line is at most 76 characters, the soft-break "=" included.
 */
final class QpDecoder
{
    public static function decode(string $qp): string
    {
        $out = '';
        $lines = \explode("\r\n", $qp);
        foreach ($lines as $number => $line) {
            $where = 'line ' . ($number + 1);
            if (\strlen($line) > 76) {
                throw new \UnexpectedValueException("{$where}: " . \strlen($line) . ' characters (rule 5 allows 76)');
            }
            if (\preg_match('/[\r\n]/', $line) === 1) {
                throw new \UnexpectedValueException("{$where}: bare CR or LF (rule 4)");
            }
            if (\preg_match('/[ \t]\z/', $line) === 1) {
                throw new \UnexpectedValueException("{$where}: ends in whitespace (rule 3)");
            }
            $soft = \str_ends_with($line, '=');
            if ($soft) {
                $line = \substr($line, 0, -1);
                if ($number === \count($lines) - 1) {
                    throw new \UnexpectedValueException("{$where}: a soft break at the very end of the data");
                }
            }
            for ($i = 0, $n = \strlen($line); $i < $n; $i++) {
                $c = $line[$i];
                $o = \ord($c);
                if ($c === '=') {
                    $hex = \substr($line, $i + 1, 2);
                    if (\preg_match('/\A[0-9A-F]{2}\z/', $hex) !== 1) {
                        throw new \UnexpectedValueException("{$where}: \"=\" not followed by two upper-case hex digits (rule 1)");
                    }
                    $out .= \chr((int) \hexdec($hex));
                    $i += 2;
                } elseif (($o >= 33 && $o <= 126) || $o === 32 || $o === 9) {
                    $out .= $c;
                } else {
                    throw new \UnexpectedValueException(\sprintf('%s: octet 0x%02X must be encoded (rule 2)', $where, $o));
                }
            }
            if (!$soft && $number < \count($lines) - 1) {
                $out .= "\r\n";
            }
        }
        return $out;
    }

    /**
     * The physical lines of $qp whose decoded bytes are not complete UTF-8 sequences, as
     * 1-based line numbers: a soft break that split a character (checklist 7.14).
     *
     * @return list<int>
     */
    public static function splitCharacters(string $qp): array
    {
        $bad = [];
        self::decode($qp);   // well-formed first
        foreach (\explode("\r\n", $qp) as $number => $line) {
            $body = \str_ends_with($line, '=') ? \substr($line, 0, -1) : $line;
            $bytes = (string) \preg_replace_callback('/=([0-9A-F]{2})/', static fn (array $m): string => \chr((int) \hexdec($m[1])), $body);
            if (\preg_match('//u', $bytes) !== 1) {
                $bad[] = $number + 1;
            }
        }
        return $bad;
    }
}
