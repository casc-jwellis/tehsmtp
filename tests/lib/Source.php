<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/** Token-level helpers for the compat scans (DoubleIncludeTest, SyntaxFloorTest, GlobalStateTest). */
final class Source
{
    /** Token texts that open a bracket (T_CURLY_OPEN is "{", T_ATTRIBUTE "#["), mapped to their closers. */
    private const OPENERS = ['{' => '}', '(' => ')', '[' => ']', '#[' => ']', '${' => '}'];

    /**
     * The significant tokens of PHP source (TOKEN_PARSE, so keywords used as names are T_STRING):
     * no whitespace, comments or open/close tags; doc comments only when $keepDocComments.
     *
     * @return list<\PhpToken>
     */
    public static function tokens(string $code, bool $keepDocComments = false): array
    {
        $out = [];
        foreach (\PhpToken::tokenize($code, \TOKEN_PARSE) as $token) {
            if ($token->is([\T_WHITESPACE, \T_COMMENT, \T_OPEN_TAG, \T_OPEN_TAG_WITH_ECHO, \T_CLOSE_TAG])
                || (!$keepDocComments && $token->is(\T_DOC_COMMENT))) {
                continue;
            }
            $out[] = $token;
        }
        return $out;
    }

    /** The index of the token closing the bracket opened at $open ('{', '(', '[', '#[' or '${'). */
    public static function matching(array $tokens, int $open): int
    {
        $stack = [];
        for ($i = $open, $n = \count($tokens); $i < $n; $i++) {
            if ($tokens[$i]->is(\T_ENCAPSED_AND_WHITESPACE)) {
                continue;   // literal text inside "...{$x}..." (e.g. "Dkim {$what}["): never a bracket
            }
            $text = $tokens[$i]->text;
            if (isset(self::OPENERS[$text])) {
                $stack[] = self::OPENERS[$text];
            } elseif ($stack !== [] && $text === \end($stack)) {
                \array_pop($stack);
                if ($stack === []) {
                    return $i;
                }
            }
        }
        throw new \LogicException('unbalanced bracket at line ' . $tokens[$open]->line);
    }

    /**
     * Named class, interface, enum and trait declarations, at any depth, with namespaced names.
     *
     * @return list<array{kind: string, name: string, line: int}>
     */
    public static function declarations(string $code): array
    {
        $tokens = self::tokens($code);
        $namespace = '';
        $found = [];
        foreach ($tokens as $i => $token) {
            if ($token->is(\T_NAMESPACE) && isset($tokens[$i + 1]) && $tokens[$i + 1]->is([\T_STRING, \T_NAME_QUALIFIED])) {
                $namespace = $tokens[$i + 1]->text . '\\';
            }
            if (!$token->is([\T_CLASS, \T_INTERFACE, \T_ENUM, \T_TRAIT])) {
                continue;
            }
            $before = $tokens[$i - 1] ?? null;
            $next = $tokens[$i + 1] ?? null;
            if (($before !== null && $before->is([\T_DOUBLE_COLON, \T_NEW])) || $next === null || !$next->is(\T_STRING)) {
                continue;   // Foo::class, new class, ...
            }
            $found[] = ['kind' => \strtolower($token->text), 'name' => $namespace . $next->text, 'line' => $token->line];
        }
        return $found;
    }

    /**
     * The PHP files below $dir, sorted; tests/.tmp and tests/fixtures are never included.
     *
     * @return list<string>
     */
    public static function phpFiles(string $dir): array
    {
        $files = [];
        $items = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
            static fn (\SplFileInfo $f): bool => !($f->isDir() && \in_array($f->getFilename(), ['.tmp', 'fixtures'], true)),
        ));
        foreach ($items as $item) {
            if ($item->isFile() && \str_ends_with($item->getFilename(), '.php')) {
                $files[] = $item->getPathname();
            }
        }
        \sort($files, \SORT_STRING);
        return $files;
    }

    /** "T_NAME('text') at line N" for messages. */
    public static function describe(\PhpToken $token): string
    {
        return ($token->getTokenName() ?? $token->text) . ' "' . $token->text . '" at line ' . $token->line;
    }
}
