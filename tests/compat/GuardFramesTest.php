<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * The Guard-frame convention of DESIGN §2.1 (release gate R6): every Guard::run() closure in src/ is ONE
 * call of an internal function, whose arguments are variables, literals, property reads or ->reveal(). No
 * userland code runs inside the frame, so a bug of our own (an undefined key, a wrong type) is never
 * collected as a PHP "warning" and mistaken for the operating system's (§8.4). A token scan of the five
 * shipped files; a negative control proves the scan sees a userland call.
 */

/**
 * The Guard::run() closures of $code that break the convention.
 *
 * @return list<string> "line: body"
 */
$violations = static function (string $code): array {
    $tokens = Source::tokens($code);
    $found = [];
    foreach ($tokens as $i => $token) {
        if (!($token->text === 'run' && ($tokens[$i - 1]->text ?? '') === '::' && ($tokens[$i - 2]->text ?? '') === 'Guard'
            && ($tokens[$i + 1]->text ?? '') === '(')) {
            continue;
        }
        // The closure: [static] fn (...) => expression   or   [static] function (...) use (...) { return expression; }
        $j = $i + 2;
        if ($tokens[$j]->is(\T_STATIC)) {
            $j++;
        }
        $body = [];
        if ($tokens[$j]->is(\T_FN)) {
            while ($tokens[$j]->text !== '=>') {
                $j++;
            }
            $end = static fn (int $depth, string $text): bool => $depth === 0 && ($text === ',' || $text === ')');
        } elseif ($tokens[$j]->is(\T_FUNCTION)) {
            while ($tokens[$j]->text !== '{') {
                $j++;
            }
            if (($tokens[$j + 1] ?? null)?->is(\T_RETURN) !== true) {
                $found[] = "{$token->line}: a block that does not start with return";
                continue;
            }
            $j++;
            $end = static fn (int $depth, string $text): bool => $depth === 0 && $text === ';';
        } else {
            $found[] = "{$token->line}: not a closure";
            continue;
        }
        $depth = 0;
        for ($j++, $n = \count($tokens); $j < $n; $j++) {
            $text = $tokens[$j]->text;
            if ($end($depth, $text)) {
                break;
            }
            $depth += \in_array($text, ['(', '[', '{'], true) ? 1 : (\in_array($text, [')', ']', '}'], true) ? -1 : 0);
            $body[] = $tokens[$j];
        }
        // One internal function call, and in its arguments no other function call except ->reveal().
        $texts = \array_map(static fn (\PhpToken $t): string => $t->text, $body);
        $first = \ltrim($texts[0] ?? '', '\\');
        $internal = ($texts[1] ?? '') === '(' && (\function_exists($first)
            ? (new \ReflectionFunction($first))->isInternal() : \str_starts_with($first, 'sodium_'));   // ext-sodium may be absent here
        $calls = 0;
        foreach ($body as $k => $t) {
            $isCall = ($body[$k + 1] ?? null)?->text === '(' && $t->is([\T_STRING, \T_NAME_FULLY_QUALIFIED, \T_ARRAY, \T_ISSET, \T_EMPTY]);
            if ($k > 0 && $isCall && !(($body[$k - 1] ?? null)?->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR]) && $t->text === 'reveal')) {
                $calls++;
            }
        }
        if (!$internal || $calls > 0) {
            $found[] = "{$token->line}: " . \implode(' ', $texts);
        }
    }
    return $found;
};

dataset('guard frames: every Guard::run() closure in the shipped files is a single internal call (§2.1)', [
    'tehsmtp.php' => ['tehsmtp.php'], 'Message.php' => ['Message.php'], 'Dkim.php' => ['Dkim.php'],
    'Protocol.php' => ['Protocol.php'], 'Mailer.php' => ['Mailer.php'],
], function (string $name) use ($violations): void {
    Assert::same([], $violations((string) \file_get_contents(Runner::libDir() . '/' . $name)), $name);
});

test('guard frames: the scan accepts single internal calls and rejects userland code inside a frame (negative control)', function () use ($violations): void {
    $code = <<<'PHP'
        <?php
        Guard::run(static fn () => \fopen($path, 'rb'), $w);
        Guard::run(static fn () => \openssl_pkey_get_private($k->reveal(), $p?->reveal()), $w);
        Guard::run(static function () use (&$read, &$x) { return \stream_select($read, $x, $x, 0, 0); }, $w);
        Guard::run(static fn () => self::helper($x), $w);
        Guard::run(static fn () => \strlen(self::helper($x)), $w);
        Guard::run(static fn () => $x['missing'], $w);
        Guard::run(static function () use ($a) { $b = \fopen($a, 'r'); return $b; }, $w);
        Guard::run(static fn () => \fopen(\dirname($path), 'rb'), $w);
        PHP;
    Assert::same([
        '5: self :: helper ( $x )',
        '6: \strlen ( self :: helper ( $x ) )',
        "7: \$x [ 'missing' ]",
        '8: a block that does not start with return',
        '9: \fopen ( \dirname ( $path ) , \'rb\' )',
    ], $violations($code));
});
