<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * The "Forbidden in the shipped file" list of DESIGN §2.1, enforced by a token scan of the five files
 * in src/ (release gate R6; until then it was a review item). Comments and strings are not code, so
 * docblocks may name these functions to explain why they are not used. The I9 part (process-wide
 * state) is also in GlobalStateTest; this is the whole list in one place. A negative control runs the
 * same scanner over a snippet that breaks every rule.
 */

/** Functions that must never be called, and why. */
const FORBIDDEN_CALLS_FUNCTIONS = [
    'strtolower' => 'locale-dependent on 8.1: use Text::lower', 'strtoupper' => 'locale-dependent on 8.1: use Text::upper',
    'ucfirst' => 'locale-dependent on 8.1', 'lcfirst' => 'locale-dependent on 8.1', 'ucwords' => 'locale-dependent on 8.1',
    'mb_encode_mimeheader' => 'use Encoder::encodedWords', 'iconv_mime_encode' => 'use Encoder::encodedWords',
    'quoted_printable_encode' => 'use Encoder::qp', 'chunk_split' => 'adds a trailing CRLF and splits UTF-8',
    'fgets' => 'a trickling server re-arms its timeout (D7)', 'stream_get_line' => 'a trickling server re-arms its timeout (D7)',
    'pfsockopen' => 'no persistent sockets', 'set_time_limit' => 'no global state', 'ignore_user_abort' => 'no global state',
    'ini_set' => 'no ini changes', 'assert' => 'compiled out in production', 'uniqid' => 'predictable', 'mt_rand' => 'not a CSPRNG',
    'rand' => 'not a CSPRNG', 'error_get_last' => 'use a scoped Guard', 'filter_var' => 'not the address grammar (M39)',
];

/** Constants that must never be used (upper-case), and why. */
const FORBIDDEN_CALLS_CONSTANTS = [
    'PHP_EOL' => 'protocol bytes are explicit', 'STREAM_CLIENT_PERSISTENT' => 'no persistent sockets',
    'STREAM_CRYPTO_METHOD_TLS_CLIENT' => 'names no version (§4.3)', 'STREAM_CRYPTO_METHOD_SSLV23_CLIENT' => 'names no version (§4.3)',
    'STREAM_CRYPTO_METHOD_ANY_CLIENT' => 'allows SSLv3 and TLS 1.0 (§4.3)',
];

/**
 * The violations in $code, found as $name.
 *
 * @return list<string> "name:line what"
 */
$scan = static function (string $name, string $code): array {
    $tokens = Source::tokens($code);
    $found = [];
    foreach ($tokens as $i => $token) {
        $before = $tokens[$i - 1] ?? null;
        $call = ($tokens[$i + 1] ?? null)?->text === '(';
        // ->name(), ::name(), "function name" and "new name" are not calls of the global function.
        $member = $before?->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR, \T_DOUBLE_COLON, \T_FUNCTION, \T_NEW, \T_CONST]) ?? false;
        if ($token->text === '@') {
            $found[] = "{$name}:{$token->line} @-suppression (use Guard)";
        } elseif ($token->is(\T_VARIABLE) && $token->text === '$_SERVER') {
            $found[] = "{$name}:{$token->line} \$_SERVER is never read (§3.3)";
        } elseif ($token->is([\T_STRING, \T_NAME_FULLY_QUALIFIED]) && !$member) {
            $text = \ltrim($token->text, '\\');
            $lower = \strtolower($text);
            $upper = \strtoupper($text);
            if ($call && isset(FORBIDDEN_CALLS_FUNCTIONS[$lower])) {
                $found[] = "{$name}:{$token->line} {$lower}() " . FORBIDDEN_CALLS_FUNCTIONS[$lower];
            } elseif ($call && $lower === 'feof' && $name === 'Protocol.php') {
                $found[] = "{$name}:{$token->line} feof() on a socket (K2): classify by stream_get_meta_data";
            } elseif (isset(FORBIDDEN_CALLS_CONSTANTS[$upper])) {
                $found[] = "{$name}:{$token->line} {$text} " . FORBIDDEN_CALLS_CONSTANTS[$upper];
            } elseif (\preg_match('/\ASTREAM_CRYPTO_METHOD_SSLV23_/', $upper) === 1) {
                $found[] = "{$name}:{$token->line} {$text} (SSLv23 names no version)";
            } elseif ($call && $lower === 'base64_decode') {
                // The second argument must be the literal true (P41).
                $close = Source::matching($tokens, $i + 1);
                $depth = 0;
                $arguments = [[]];
                for ($k = $i + 2; $k < $close; $k++) {
                    $text = $tokens[$k]->text;
                    if ($depth === 0 && $text === ',') {
                        $arguments[] = [];
                        continue;
                    }
                    $depth += \in_array($text, ['(', '[', '{'], true) ? 1 : (\in_array($text, [')', ']', '}'], true) ? -1 : 0);
                    $arguments[\count($arguments) - 1][] = $text;
                }
                if (($arguments[1] ?? []) !== ['true']) {
                    $found[] = "{$name}:{$token->line} base64_decode() without strict true";
                }
            }
        }
    }
    return $found;
};

dataset('forbidden: the shipped files use none of the functions, constants or forms of §2.1 "Forbidden in the shipped file"', [
    'tehsmtp.php' => ['tehsmtp.php'], 'Message.php' => ['Message.php'], 'Dkim.php' => ['Dkim.php'],
    'Protocol.php' => ['Protocol.php'], 'Mailer.php' => ['Mailer.php'],
], function (string $name) use ($scan): void {
    Assert::same([], $scan($name, (string) \file_get_contents(Runner::libDir() . '/' . $name)));
});

test('forbidden: the scanner catches every kind of violation and only those (negative control)', function () use ($scan): void {
    $code = <<<'PHP'
        <?php
        $a = strtolower('X');
        $b = \ucfirst('x');
        $c = PHP_EOL;
        $d = @file('x');
        $e = $_SERVER['x'];
        $f = base64_decode('eA');
        $g = base64_decode('eA', false);
        $h = base64_decode('eA', true);
        $i = base64_decode(strtr($x, '-_', '+/'), true);
        $j = fgets($s);
        $k = \filter_var('a', FILTER_VALIDATE_EMAIL);
        $l = STREAM_CRYPTO_METHOD_TLS_CLIENT | \STREAM_CRYPTO_METHOD_SSLv23_SERVER;
        $m = $obj->strtolower('x') . Foo::rand() . new rand();
        function mt_rand() {}
        PHP;
    Assert::same([
        'snippet:2 strtolower() locale-dependent on 8.1: use Text::lower',
        'snippet:3 ucfirst() locale-dependent on 8.1',
        'snippet:4 PHP_EOL protocol bytes are explicit',
        'snippet:5 @-suppression (use Guard)',
        "snippet:6 \$_SERVER is never read (§3.3)",
        'snippet:7 base64_decode() without strict true',
        'snippet:8 base64_decode() without strict true',
        'snippet:11 fgets() a trickling server re-arms its timeout (D7)',
        'snippet:12 filter_var() not the address grammar (M39)',
        'snippet:13 STREAM_CRYPTO_METHOD_TLS_CLIENT names no version (§4.3)',
        'snippet:13 STREAM_CRYPTO_METHOD_SSLv23_SERVER (SSLv23 names no version)',
    ], $scan('snippet', $code));
    Assert::same(['Protocol.php:1 feof() on a socket (K2): classify by stream_get_meta_data'], $scan('Protocol.php', '<?php feof($s);'));
    Assert::same([], $scan('Message.php', '<?php feof($in);'), 'feof is only banned where sockets are read');
});
