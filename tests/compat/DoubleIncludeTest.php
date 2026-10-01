<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * DoubleIncludeTest (§9.1, §2.1; V1, V4): the five files keep the standard shape, and including
 * the entry point again, through other path spellings or from a second copy of the whole src/
 * folder, is a no-op with and without opcache. A negative control proves opcache was active.
 */

// The release gate (R6): 45 declarations, §2.1: 25 + 7 + 2 + 8 + 3 across the five files.
const EXPECTED_DECLARATIONS = 45;

/** The five shipped files and the sentinel class each one's guard tests (§2.1). */
const SHIPPED = [
    'tehsmtp.php' => 'SmtpException',
    'Message.php' => 'Address',
    'Dkim.php' => 'Dkim',
    'Protocol.php' => 'Reply',
    'Mailer.php' => 'Mailer',
];

/** The core declarations of tehsmtp.php, in the §2.1 order. */
const CORE = [
    'interface TehsmtpException', 'interface Clock', 'interface RandomSource', 'interface ByteStream', 'interface Connector',
    'enum Tls', 'enum PlaintextAuth', 'enum AuthMethod', 'enum Outcome', 'enum Reason', 'enum Stage', 'enum Scope',
    'enum IoEvent', 'enum State',
    'class SmtpException', 'class DeliveryUnknownException', 'class MessageException', 'class ConfigException',
    'class UsageException',
    'class Secret', 'class Timeouts', 'class SystemClock', 'class SystemRandom',
    'class Text', 'class Guard',
];

/**
 * Checks one file's shape and returns [problems, declarations at guard level, require_once targets].
 *
 * @return array{list<string>, list<array{kind: string, name: string}>, list<string>}
 */
$shape = static function (string $file, string $sentinel): array {
    $code = (string) \file_get_contents($file);
    $problems = [];
    if (!\str_starts_with($code, "<?php\n")) {
        $problems[] = 'must start with "<?php" and a newline (no BOM, nothing before it)';
    }
    foreach (\PhpToken::tokenize($code) as $token) {
        if ($token->is([\T_INLINE_HTML, \T_CLOSE_TAG])) {
            $problems[] = 'no inline HTML or closing tag allowed: ' . Source::describe($token);
        }
    }
    $t = Source::tokens($code, true);
    if (($t[0] ?? null)?->is(\T_DOC_COMMENT) !== true) {
        $problems[] = 'the first thing after "<?php" must be the file docblock';
    }
    $header = [];
    $open = null;
    foreach ($t as $i => $token) {
        if ($i === 0) {
            continue;
        }
        $header[] = $token->text;
        if ($token->text === '{') {
            $open = $i;
            break;
        }
    }
    $expected = "declare ( strict_types = 1 ) ; namespace Tehsmtp ; if ( ! \\class_exists ( {$sentinel} :: class , false ) ) {";
    if (\implode(' ', $header) !== $expected) {
        $problems[] = 'the header must be exactly "' . $expected . '", got "' . \implode(' ', $header) . '"';
        return [$problems, [], []];
    }
    $close = Source::matching($t, $open);
    if ($close !== \count($t) - 1) {
        $problems[] = 'nothing may follow the guard block: ' . Source::describe($t[$close + 1]);
    }
    foreach ($t as $i => $token) {
        if ($token->is(\T_TRAIT)) {
            $problems[] = 'no traits: ' . Source::describe($token);
        }
        if ($token->is(\T_USE) && $t[$i - 1]->text !== ')') {
            $problems[] = 'no use imports or trait uses (only a closure\'s use list): ' . Source::describe($token);
        }
    }
    $declarations = [];
    $requires = [];
    for ($i = $open + 1; $i < $close; $i++) {
        $token = $t[$i];
        if ($token->is([\T_DOC_COMMENT, \T_FINAL, \T_ABSTRACT, \T_READONLY])) {
            continue;
        }
        if ($token->is(\T_ATTRIBUTE)) {
            $i = Source::matching($t, $i);
            continue;
        }
        if ($token->is([\T_CLASS, \T_INTERFACE, \T_ENUM])) {
            if ($requires !== []) {
                $problems[] = 'declarations must precede the require_once lines: ' . Source::describe($token);
            }
            $declarations[] = ['kind' => \strtolower($token->text), 'name' => $t[$i + 1]->text];
            while ($t[$i]->text !== '{') {
                $i++;
            }
            $i = Source::matching($t, $i);
            continue;
        }
        if ($token->is(\T_REQUIRE_ONCE) && $t[$i + 1]->is(\T_DIR) && $t[$i + 2]->text === '.'
            && $t[$i + 3]->is(\T_CONSTANT_ENCAPSED_STRING) && $t[$i + 4]->text === ';') {
            $requires[] = \trim($t[$i + 3]->text, '\'"');
            $i += 4;
            continue;
        }
        $problems[] = 'the guard block may hold only class, interface and enum declarations: ' . Source::describe($token);
    }
    $classes = \array_values(\array_filter($declarations, static fn (array $d): bool => $d['kind'] === 'class'));
    if ($classes !== [] && $classes[0]['name'] !== $sentinel) {
        $problems[] = "the guard's sentinel must be the file's first class, {$classes[0]['name']}";
    }
    return [$problems, $declarations, $requires];
};

/** Every declaration across the shipped files, as [kind, fully qualified name]. */
$allDeclarations = static function (): array {
    $all = [];
    foreach (\array_keys(SHIPPED) as $name) {
        foreach (Source::declarations((string) \file_get_contents(Runner::libDir() . '/' . $name)) as $d) {
            $all[] = [$d['kind'], $d['name']];
        }
    }
    return $all;
};

test('DoubleInclude: src/ holds exactly the five shipped files', function (): void {
    $names = \array_map('basename', \glob(Runner::libDir() . '/*.php') ?: []);
    \sort($names);
    $expected = \array_keys(SHIPPED);
    \sort($expected);
    Assert::same($expected, $names);
});

foreach (SHIPPED as $file => $sentinel) {
    test("DoubleInclude: {$file} has the standard shape (§2.1)", function () use ($shape, $file, $sentinel): void {
        [$problems, , $requires] = $shape(Runner::libDir() . '/' . $file, $sentinel);
        Assert::same([], $problems);
        Assert::same($file === 'tehsmtp.php' ? ['/Message.php', '/Dkim.php', '/Protocol.php', '/Mailer.php'] : [], $requires,
            'only the entry point loads the other files, in this order, at the end of its guard block');
    });
}

test('DoubleInclude: tehsmtp.php declares the 25 core types in the §2.1 order', function () use ($shape): void {
    [, $declarations] = $shape(Runner::libFile(), 'SmtpException');
    Assert::same(CORE, \array_map(static fn (array $d): string => "{$d['kind']} {$d['name']}", $declarations));
});

test('DoubleInclude: every declaration is a guard-level class, interface or enum in namespace Tehsmtp', function () use ($shape, $allDeclarations): void {
    $guardLevel = [];
    foreach (SHIPPED as $file => $sentinel) {
        foreach ($shape(Runner::libDir() . '/' . $file, $sentinel)[1] as $d) {
            $guardLevel[] = [$d['kind'], 'Tehsmtp\\' . $d['name']];
        }
    }
    Assert::same($allDeclarations(), $guardLevel, 'the token scan finds nothing outside the guard blocks');
    Assert::count(EXPECTED_DECLARATIONS, $guardLevel, 'the release declaration count (R6)');
});

/** Copies the lib folder twice, runs the include sequence in a child, and returns its result. */
$includeTwice = static function (array $iniFlags, bool $opcache) use ($allDeclarations): array {
    $tmp = Runner::tempDir('double-include');
    try {
        foreach (['a', 'b'] as $copy) {
            \mkdir("{$tmp}/{$copy}/src", 0777, true);
            foreach (\array_keys(SHIPPED) as $name) {
                \copy(Runner::libDir() . '/' . $name, "{$tmp}/{$copy}/src/{$name}");
            }
        }
        $lib = Runner::libFile();
        $dir = Runner::libDir();
        $steps = [
            ['native path', $lib, null],
            ['./ path', './tehsmtp.php', $dir],
            ['forward-slash path', \str_replace('\\', '/', $dir) . '/../' . \basename($dir) . '/tehsmtp.php', null],
            ['copy A', "{$tmp}/a/src/tehsmtp.php", null],
            ['copy B', \str_replace('\\', '/', "{$tmp}/b/src/tehsmtp.php"), null],
        ];
        $script = '<?php
declare(strict_types=1);
$expected = ' . \var_export($allDeclarations(), true) . ';
$steps = ' . \var_export($steps, true) . ';
$opcache = ' . \var_export($opcache, true) . ';
if ($opcache) {
    $status = \function_exists("opcache_get_status") ? \opcache_get_status(false) : false;
    if (!\is_array($status) || empty($status["opcache_enabled"])) { echo "OPCACHE-OFF\n"; exit(3); }
}
foreach ($steps as [$label, $path, $cwd]) {
    if ($cwd !== null) { \chdir($cwd); }
    \ob_start();
    require $path;
    $output = \ob_get_clean();
    if ($output !== "") { echo "OUTPUT after ", $label, ": ", \json_encode($output), "\n"; exit(4); }
    foreach ($expected as [$kind, $name]) {
        $exists = match ($kind) {
            "class" => \class_exists($name, false),
            "interface" => \interface_exists($name, false),
            "enum" => \enum_exists($name, false),
        };
        if (!$exists) { echo "MISSING ", $kind, " ", $name, " after ", $label, "\n"; exit(5); }
    }
    echo "ok ", $label, "\n";
}
echo "declared-by ", (new \ReflectionClass(\Tehsmtp\SmtpException::class))->getFileName(), "\n";
if ($opcache) { echo "cached ", \opcache_is_script_cached(' . \var_export($lib, true) . ') ? "yes" : "no", "\n"; }
echo "DONE\n";
';
        return Child::run($script, $iniFlags);
    } finally {
        Runner::removeTree($tmp);
    }
};

$assertIncludes = static function (array $result, bool $opcache): void {
    Assert::same(0, $result['exit'], Child::describe($result));
    Assert::same('', $result['stderr'], 'no warning, notice or deprecation while including');
    foreach (['native path', './ path', 'forward-slash path', 'copy A', 'copy B'] as $label) {
        Assert::contains("ok {$label}\n", $result['stdout']);
    }
    Assert::contains("DONE\n", $result['stdout']);
    Assert::matches('/^declared-by (.+)$/m', $result['stdout']);
    \preg_match('/^declared-by (.+)$/m', $result['stdout'], $m);
    Assert::same(Runner::libFile(), \realpath(\trim($m[1])), 'the first copy loaded wins');
    if ($opcache) {
        Assert::contains("cached yes\n", $result['stdout'], 'opcache really cached the entry point');
    }
};

test('DoubleInclude: three path spellings and two copies of src/ are no-ops without opcache', function () use ($includeTwice, $assertIncludes): void {
    $assertIncludes($includeTwice(['opcache.enable_cli=0'], false), false);
});

test('DoubleInclude: three path spellings and two copies of src/ are no-ops with opcache (V4)', function () use ($includeTwice, $assertIncludes): void {
    $flags = Child::opcacheFlags() ?? skip('Zend OPcache cannot be enabled in a child process here');
    $assertIncludes($includeTwice($flags, true), true);
});

test('DoubleInclude negative control: an early-return guard with top-level declarations fatals under opcache (V4)', function (): void {
    $flags = Child::opcacheFlags() ?? skip('Zend OPcache cannot be enabled in a child process here');
    $tmp = Runner::tempDir('negative-control');
    try {
        $layout = "{$tmp}/early-return.php";
        \file_put_contents($layout, "<?php\nnamespace TehsmtpNegativeControl;\n"
            . "if (\\class_exists(Sentinel::class, false)) { return; }\n"
            . "final class Plain {}\n"
            . "final class Sentinel implements \\Countable { public function count(): int { return 0; } }\n");
        $script = '<?php require ' . \var_export($layout, true) . '; require ' . \var_export($layout, true) . '; echo "SURVIVED\n";';
        $withOpcache = Child::run($script, $flags);
        Assert::notSame(0, $withOpcache['exit'], Child::describe($withOpcache));
        Assert::contains('Cannot declare class TehsmtpNegativeControl\Plain', $withOpcache['stdout'] . $withOpcache['stderr']);
        Assert::notContains('SURVIVED', $withOpcache['stdout']);
    } finally {
        Runner::removeTree($tmp);
    }
});
