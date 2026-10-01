<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * The §9.5 convention check: one token pass that flags the §2.1 "Not allowed" list, the PHP 8.2+
 * syntax and symbols an 8.3 dev box cannot catch by running the suite (G38). The static-initialiser
 * rule stays a review item.
 */
final class SyntaxFloor
{
    /** 8.2+ functions and classes, lower-cased (names under Random\ are checked separately). */
    private const SYMBOLS = [
        'sensitiveparametervalue', 'ini_parse_quantity', 'memory_reset_peak_usage', 'openssl_cipher_key_length',
        'sodium_crypto_stream_xchacha20_xor_ic', 'json_validate', 'mb_str_pad', 'str_increment', 'str_decrement',
        'stream_context_set_options',
    ];

    private const NAMES = [\T_STRING, \T_NAME_QUALIFIED, \T_NAME_FULLY_QUALIFIED];
    private const MEMBER_MODIFIERS = [\T_PUBLIC, \T_PROTECTED, \T_PRIVATE, \T_VAR, \T_STATIC, \T_READONLY, \T_FINAL, \T_ABSTRACT];
    private const PARAM_MODIFIERS = [\T_PUBLIC, \T_PROTECTED, \T_PRIVATE, \T_READONLY];
    private const ASSIGNMENTS = [
        '=', \T_PLUS_EQUAL, \T_MINUS_EQUAL, \T_MUL_EQUAL, \T_DIV_EQUAL, \T_CONCAT_EQUAL, \T_MOD_EQUAL, \T_AND_EQUAL,
        \T_OR_EQUAL, \T_XOR_EQUAL, \T_SL_EQUAL, \T_SR_EQUAL, \T_POW_EQUAL, \T_COALESCE_EQUAL,
    ];

    /** @return list<string> "line N: finding" entries, in source order */
    public static function scan(string $code): array
    {
        $t = Source::tokens($code);
        $findings = [];
        $add = static function (\PhpToken $at, string $what) use (&$findings): void {
            $findings[] = [$at->line, "line {$at->line}: {$what}"];
        };

        $traitBodies = [];
        foreach ($t as $i => $token) {
            if ($token->is([\T_CLASS, \T_TRAIT, \T_ENUM, \T_INTERFACE]) && !($t[$i - 1] ?? null)?->is(\T_DOUBLE_COLON)) {
                $body = self::bodyOf($t, $i);
                if ($body !== null) {
                    if ($token->is(\T_TRAIT)) {
                        $traitBodies[] = $body;
                    }
                    self::classBody($t, $body, $add);
                }
            }
        }

        foreach ($t as $i => $token) {
            $previous = $t[$i - 1] ?? null;
            $next = $t[$i + 1] ?? null;
            if ($token->is(\T_READONLY)) {
                $j = $i + 1;
                while (isset($t[$j]) && $t[$j]->is([\T_FINAL, \T_ABSTRACT])) {
                    $j++;
                }
                if (isset($t[$j]) && $t[$j]->is(\T_CLASS)) {
                    $add($token, 'readonly class (8.2)');
                }
            }
            if ($token->is(\T_DOUBLE_COLON) && $next?->text === '{') {
                $add($token, 'dynamic class constant fetch C::{$name} (8.3)');
            }
            if ($token->is(\T_ATTRIBUTE)) {
                for ($j = $i + 1, $end = Source::matching($t, $i); $j < $end; $j++) {
                    if ($t[$j]->is(self::NAMES) && \strtolower(\ltrim($t[$j]->text, '\\')) === 'override') {
                        $add($t[$j], '#[\Override] (8.3)');
                    }
                }
            }
            if ($token->is(self::NAMES)) {
                $name = \strtolower(\ltrim($token->text, '\\'));
                if (\str_starts_with($name, 'random\\')) {
                    $add($token, "{$token->text}: the Random\\ namespace (8.2)");
                } elseif (\in_array($name, self::SYMBOLS, true)
                    && !$previous?->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR, \T_DOUBLE_COLON, \T_FUNCTION, \T_CONST])) {
                    $add($token, "{$token->text} (an 8.2+ symbol)");
                }
            }
            if ($token->is(\T_CONST) && !$previous?->is(\T_USE)) {
                self::constant($t, $i, $traitBodies, $add);
            }
            if ($token->is([\T_FUNCTION, \T_FN])) {
                self::signature($t, $i, $add);
            }
        }
        \usort($findings, static fn (array $a, array $b): int => $a[0] <=> $b[0]);
        return \array_values(\array_unique(\array_column($findings, 1)));
    }

    /** Typed constants, constants in traits, and "->" inside the initialiser. */
    private static function constant(array $t, int $i, array $traitBodies, \Closure $add): void
    {
        $j = $i + 1;
        $beforeEquals = 0;
        while (isset($t[$j]) && $t[$j]->text !== '=' && $t[$j]->text !== ';') {
            $beforeEquals++;
            $j++;
        }
        if ($beforeEquals > 1) {
            $add($t[$i], 'typed class constant (8.3)');
        }
        foreach ($traitBodies as [$open, $close]) {
            if ($i > $open && $i < $close) {
                $add($t[$i], 'constant in a trait (8.2)');
            }
        }
        for ($depth = 0; isset($t[$j]) && !($depth === 0 && $t[$j]->text === ';'); $j++) {
            $depth += self::depthChange($t[$j]);
            if ($t[$j]->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR])) {
                $add($t[$j], '-> in a constant expression, e.g. an enum\'s ->value (8.2)');
            }
        }
    }

    /** Parameter and return types of a function, method, closure or arrow function. */
    private static function signature(array $t, int $i, \Closure $add): void
    {
        $j = $i + 1;
        if (($t[$j] ?? null)?->text === '&') {
            $j++;
        }
        if (($t[$j] ?? null)?->is(\T_STRING)) {
            $j++;
        }
        if (($t[$j] ?? null)?->text !== '(') {
            return;   // "use function ..."
        }
        $close = Source::matching($t, $j);
        foreach (self::parameters($t, $j, $close) as $param) {
            $p = 0;
            while (isset($param[$p]) && $param[$p]->is(\T_ATTRIBUTE)) {
                $p = Source::matching($param, $p) + 1;
            }
            while (isset($param[$p]) && $param[$p]->is(self::PARAM_MODIFIERS)) {
                $p++;
            }
            $type = [];
            while (isset($param[$p]) && !$param[$p]->is([\T_VARIABLE, \T_ELLIPSIS, \T_AMPERSAND_FOLLOWED_BY_VAR_OR_VARARG])) {
                $type[] = $param[$p++];
            }
            self::type($type, $add);
            for (; isset($param[$p]); $p++) {
                if ($param[$p]->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR])) {
                    $add($param[$p], '-> in a parameter default, e.g. an enum\'s ->value (8.2)');
                }
            }
        }
        $k = $close + 1;
        if (($t[$k] ?? null)?->is(\T_USE)) {
            $k = Source::matching($t, $k + 1) + 1;
        }
        if (($t[$k] ?? null)?->text === ':') {
            $type = [];
            for ($k++; isset($t[$k]) && !\in_array($t[$k]->text, ['{', ';', '=>'], true); $k++) {
                $type[] = $t[$k];
            }
            self::type($type, $add);
        }
    }

    /** Property types and defaults; readonly properties re-initialised in __clone. */
    private static function classBody(array $t, array $body, \Closure $add): void
    {
        [$open, $close] = $body;
        $readonly = [];
        $clone = null;
        for ($k = $open + 1; $k < $close; ) {
            if ($t[$k]->is(\T_ATTRIBUTE)) {
                $k = Source::matching($t, $k) + 1;
                continue;
            }
            if ($t[$k]->is([\T_USE, \T_CASE])) {
                while ($t[$k]->text !== ';' && $t[$k]->text !== '{') {
                    $k++;
                }
                $k = ($t[$k]->text === '{' ? Source::matching($t, $k) : $k) + 1;
                continue;
            }
            $modifiers = [];
            while ($t[$k]->is(self::MEMBER_MODIFIERS)) {
                $modifiers[] = $t[$k++]->id;
            }
            if ($t[$k]->is(\T_CONST)) {
                while ($t[$k]->text !== ';') {
                    $k++;
                }
                $k++;
                continue;
            }
            if ($t[$k]->is(\T_FUNCTION)) {
                $n = $k + 1 + (int) ($t[$k + 1]->text === '&');
                $name = \strtolower($t[$n]->text);
                $paramsOpen = $n + 1;
                $paramsClose = Source::matching($t, $paramsOpen);
                if ($name === '__construct') {
                    foreach (self::parameters($t, $paramsOpen, $paramsClose) as $param) {
                        $isReadonly = false;
                        foreach ($param as $token) {
                            $isReadonly = $isReadonly || $token->is(\T_READONLY);
                            if ($token->is(\T_VARIABLE)) {
                                if ($isReadonly) {
                                    $readonly[] = \substr($token->text, 1);
                                }
                                break;
                            }
                        }
                    }
                }
                for ($k = $paramsClose + 1; $t[$k]->text !== '{' && $t[$k]->text !== ';'; $k++) {
                }
                if ($t[$k]->text === '{') {
                    $end = Source::matching($t, $k);
                    if ($name === '__clone') {
                        $clone = [$k, $end];
                    }
                    $k = $end;
                }
                $k++;
                continue;
            }
            if ($modifiers === []) {
                $k++;   // not a member declaration (cannot happen in valid code)
                continue;
            }
            $type = [];
            while (!$t[$k]->is(\T_VARIABLE)) {
                $type[] = $t[$k++];
            }
            self::type($type, $add);
            for ($depth = 0, $inDefault = false; !($depth === 0 && $t[$k]->text === ';'); $k++) {
                $depth += self::depthChange($t[$k]);
                if ($depth === 0 && $t[$k]->is(\T_VARIABLE) && !$inDefault && \in_array(\T_READONLY, $modifiers, true)) {
                    $readonly[] = \substr($t[$k]->text, 1);
                }
                if ($depth === 0 && ($t[$k]->text === '=' || $t[$k]->text === ',')) {
                    $inDefault = $t[$k]->text === '=';
                }
                if ($t[$k]->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR])) {
                    $add($t[$k], '-> in a property default, e.g. an enum\'s ->value (8.2)');
                }
            }
            $k++;
        }
        if ($clone !== null && $readonly !== []) {
            for ($k = $clone[0]; $k < $clone[1]; $k++) {
                if ($t[$k]->is(\T_VARIABLE) && $t[$k]->text === '$this' && $t[$k + 1]->is(\T_OBJECT_OPERATOR)
                    && \in_array($t[$k + 2]->text, $readonly, true) && $t[$k + 3]->is(self::ASSIGNMENTS)) {
                    $add($t[$k], "re-initialising readonly property \${$t[$k + 2]->text} in __clone (8.3)");
                }
            }
        }
    }

    /** Flags the 8.2+ forms of a type: DNF groups, true, and a standalone false or null. */
    private static function type(array $type, \Closure $add): void
    {
        if ($type === []) {
            return;
        }
        $names = [];
        foreach ($type as $token) {
            if ($token->text === '(' || $token->text === ')') {
                $add($token, 'DNF type (8.2)');
                return;
            }
            if ($token->text !== '?' && $token->text !== '|' && $token->text !== '&') {
                $names[] = \strtolower(\ltrim($token->text, '\\'));
            }
        }
        if (\count($names) === 1 && \in_array($names[0], ['true', 'false', 'null'], true)) {
            $add($type[0], "standalone {$names[0]} type (8.2)");
        } elseif (\in_array('true', $names, true)) {
            $add($type[0], 'true type (8.2)');
        }
    }

    /**
     * The parameter token lists between a '(' at $open and its ')' at $close.
     *
     * @return list<list<\PhpToken>>
     */
    private static function parameters(array $t, int $open, int $close): array
    {
        $params = [];
        $current = [];
        for ($i = $open + 1, $depth = 0; $i < $close; $i++) {
            if ($depth === 0 && $t[$i]->text === ',') {
                $params[] = $current;
                $current = [];
                continue;
            }
            $depth += self::depthChange($t[$i]);
            $current[] = $t[$i];
        }
        $params[] = $current;
        return \array_values(\array_filter($params, static fn (array $p): bool => $p !== []));
    }

    /** [open, close] indexes of the body of the class-like declared at $i, or null. */
    private static function bodyOf(array $t, int $i): ?array
    {
        for ($j = $i + 1; isset($t[$j]); $j++) {
            if ($t[$j]->text === '(') {
                $j = Source::matching($t, $j);   // constructor arguments of an anonymous class
            } elseif ($t[$j]->text === '{') {
                return [$j, Source::matching($t, $j)];
            } elseif ($t[$j]->text === ';') {
                return null;
            }
        }
        return null;
    }

    private static function depthChange(\PhpToken $token): int
    {
        return match ($token->text) {
            '(', '[', '{', '#[', '${' => 1,
            ')', ']', '}' => -1,
            default => 0,
        };
    }
}
