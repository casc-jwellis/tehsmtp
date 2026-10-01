<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * SyntaxFloorTest (§9.5, G38): no PHP 8.2+ syntax or symbol in the shipped files or the tests,
 * which must all run on the 8.1 floor although the dev box only has 8.3. The scanner itself is
 * checked first against a snippet for every rule (negative controls) and a clean 8.1 snippet.
 */

$scanFiles = static function (array $files): array {
    $findings = [];
    foreach ($files as $file) {
        foreach (SyntaxFloor::scan((string) \file_get_contents($file)) as $finding) {
            $findings[] = Runner::relative($file) . " {$finding}";
        }
    }
    return $findings;
};

test('SyntaxFloor: the five shipped files use only PHP 8.1 syntax and symbols', function () use ($scanFiles): void {
    $files = \glob(Runner::libDir() . '/*.php') ?: [];
    Assert::count(5, $files);
    Assert::same([], $scanFiles($files));
});

test('SyntaxFloor: every PHP file under tests/ uses only PHP 8.1 syntax and symbols', function () use ($scanFiles): void {
    $files = Source::phpFiles(Runner::testsDir());
    Assert::true(\count($files) > 10, 'the scan sees the test files');
    Assert::same([], $scanFiles($files));
});

dataset('SyntaxFloor negative control: each "Not allowed" item is flagged', [
    'readonly class' => ['readonly class A {}', 'readonly class (8.2)'],
    'final readonly class' => ['final readonly class A {}', 'readonly class (8.2)'],
    'readonly final class' => ['readonly final class A {}', 'readonly class (8.2)'],
    'anonymous readonly class' => ['$x = new readonly class {};', 'readonly class (8.2)'],
    'DNF parameter' => ['function f((A&B)|null $x) {}', 'DNF type (8.2)'],
    'DNF return' => ['function f(): (A&B)|C {}', 'DNF type (8.2)'],
    'DNF property' => ['class A { public (A&B)|null $p = null; }', 'DNF type (8.2)'],
    'DNF promoted' => ['class A { public function __construct(private (A&B)|null $p) {} }', 'DNF type (8.2)'],
    'DNF closure' => ['$f = function (X|(A&B) $x): void {};', 'DNF type (8.2)'],
    'standalone true' => ['function f(): true {}', 'standalone true type (8.2)'],
    'standalone false' => ['function f(): false {}', 'standalone false type (8.2)'],
    'standalone null' => ['function f(null $x) {}', 'standalone null type (8.2)'],
    'nullable false property' => ['class A { public ?false $p = null; }', 'standalone false type (8.2)'],
    'true in a union' => ['$f = fn (): int|true => 1;', 'true type (8.2)'],
    'typed constant' => ['class A { const string X = "a"; }', 'typed class constant (8.3)'],
    'typed public constant' => ['class A { public const int|string X = 1; }', 'typed class constant (8.3)'],
    'constant in a trait' => ['trait T { const X = 1; }', 'constant in a trait (8.2)'],
    'enum value in a constant' => ['enum E: string { case A = "a"; const X = self::A->value; }', '-> in a constant expression'],
    'enum name in a default' => ['function f(string $s = E::A->name) {}', '-> in a parameter default'],
    'enum value in a property default' => ['class A { public string $p = E::A->value; }', '-> in a property default'],
    'Override' => ['class A extends B { #[\Override] public function f(): void {} }', '#[\Override] (8.3)'],
    'Override unqualified' => ['class A extends B { #[Deprecated, Override] public function f(): void {} }', '#[\Override] (8.3)'],
    'dynamic constant fetch' => ['echo A::{$name};', 'dynamic class constant fetch'],
    'readonly re-init in __clone' => ['final class A { public function __construct(public readonly int $x) {} '
        . 'public function __clone() { $this->x = 2; } }', 'readonly property $x in __clone (8.3)'],
    'readonly property re-init in __clone' => ['final class A { private readonly array $a; '
        . 'public function __clone() { $this->a ??= []; } }', 'readonly property $a in __clone (8.3)'],
    'Random\Randomizer' => ['$r = new \Random\Randomizer();', 'the Random\ namespace (8.2)'],
    'catch RandomException' => ['try {} catch (\Random\RandomException $e) {}', 'the Random\ namespace (8.2)'],
    'use Random' => ['use Random\Engine\Secure;', 'the Random\ namespace (8.2)'],
    'SensitiveParameterValue' => ['$v = new \SensitiveParameterValue(1);', 'SensitiveParameterValue (an 8.2+ symbol)'],
    'ini_parse_quantity' => ['ini_parse_quantity("1M");', 'ini_parse_quantity (an 8.2+ symbol)'],
    'memory_reset_peak_usage' => ['\memory_reset_peak_usage();', 'memory_reset_peak_usage (an 8.2+ symbol)'],
    'openssl_cipher_key_length' => ['openssl_cipher_key_length("aes-128-cbc");', 'openssl_cipher_key_length'],
    'sodium_crypto_stream_xchacha20_xor_ic' => ['sodium_crypto_stream_xchacha20_xor_ic($m, $n, 0, $k);', 'sodium_crypto_stream_xchacha20_xor_ic'],
    'json_validate' => ['json_validate("{}");', 'json_validate (an 8.2+ symbol)'],
    'mb_str_pad' => ['mb_str_pad("a", 3);', 'mb_str_pad (an 8.2+ symbol)'],
    'str_increment' => ['str_increment("a");', 'str_increment (an 8.2+ symbol)'],
    'str_decrement' => ['str_decrement("b");', 'str_decrement (an 8.2+ symbol)'],
    'stream_context_set_options' => ['stream_context_set_options($c, []);', 'stream_context_set_options'],
    'case-insensitive symbol' => ['JSON_Validate("{}");', 'JSON_Validate (an 8.2+ symbol)'],
], function (string $snippet, string $expected): void {
    $findings = SyntaxFloor::scan("<?php\n{$snippet}\n");
    Assert::true($findings !== [], "not flagged: {$snippet}");
    Assert::contains($expected, \implode("\n", $findings));
});

test('SyntaxFloor: clean PHP 8.1 code produces no findings (no false positives)', function (): void {
    $clean = <<<'PHP'
        <?php
        declare(strict_types=1);
        namespace Demo;
        interface I { public function f(int|string $x, ?\Closure $c = null): static; }
        enum E: string { case A = 'a'; const B = self::A; public function label(): string { return $this->value; } }
        final class C implements I, \Countable {
            public const X = 1, Y = [1, 2];
            private static int $counter = 0;
            public function __construct(public readonly int $id, private readonly \Closure|string|null $cb = null,
                                        private E $e = E::A, private ?\ArrayObject $list = new \ArrayObject()) {}
            public function f(int|string $x, ?\Closure $c = null): static { return $this; }
            public function count(): int { return E::A->value === 'a' ? 1 : 0; }
            public function never(): never { throw new \LogicException('x'); }
            public function both(\Countable&\Traversable $x): string|false { return false; }
            public function &byRef(array &$a, string ...$rest): ?array { return $a; }
            public function __clone() { $this->list = null; $local = $this->id; }
            public function json_validate(): bool { return true; }
        }
        $flags = E_WARNING | (E_NOTICE) & ~E_DEPRECATED;
        $m = (new C(1))->json_validate();
        $f = static fn (int $x = 0): int => $x | ($x & 1);
        $g = function (bool $b = true) use (&$flags): ?bool { return match (true) { $b => null, default => false }; };
        $o = new class (1) { public function __construct(public readonly int $v) {} };
        $first = strlen(...);
        echo "{$m} {$flags}", C::class, E::A->name, $f(1), $g(), $o->v, $first('ab');
        function str_increment(string $s): string { return $s . 'a'; }
        PHP;
    Assert::same([], SyntaxFloor::scan($clean));
});
