<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Mailer;

/*
 * README.md against the code (§11, release gate R6): the documentation cannot drift from the shipped
 * files. The option table lists every Mailer constructor parameter with its real default, the warning
 * list is exactly the set of codes the library emits, every PHP block parses, the examples it names
 * exist, and the sections §11 asks for are there, with no package-manager or licence text (resolved
 * decisions 1 and 2).
 */

$readme = static fn (): string => (string) \file_get_contents(Runner::rootDir() . '/README.md');

test('readme: the required sections of §11 are present, and there is no licence section and no package-manager text', function () use ($readme): void {
    $text = $readme();
    foreach (['Install', 'Quick start', 'Options', 'send(): the contract', 'Building messages', 'PHP extensions', 'Runtime notes', 'TLS', 'AUTH',
        'International names', 'DKIM', 'Logging, warnings and server text', 'Tests and examples', 'Security'] as $section) {
        Assert::matches('/^## ' . \preg_quote($section, '/') . '$/m', $text, "section {$section}");
    }
    Assert::same(0, \preg_match('/^#+\s*licen[cs]e/im', $text), 'no licence section (resolved decision 1)');
    Assert::same(0, \preg_match('/composer|packagist/i', $text), 'no package-manager text (resolved decision 2)');
    Assert::contains("require_once 'src/tehsmtp.php';", $text);
    foreach (['Mailer::VERSION', 'sys_temp_dir', 'spoolDir', 'max_execution_time', 'Opportunistic', 'SASLprep', 'HTML-escape', 'tlsDiagnostics',
        'NFC', 'pcntl_fork', 'connectAddress', 'DeliveryUnknownException', 'zend.exception_ignore_args'] as $topic) {
        Assert::contains($topic, $text, "the README covers {$topic}");
    }
});

test('readme: the option table lists every Mailer constructor parameter once, with its real default', function () use ($readme): void {
    $text = $readme();
    $start = \strpos($text, "\n## Options\n");
    $end = \strpos($text, "\n## send(): the contract\n");
    Assert::true($start !== false && $end !== false);
    $rows = [];
    foreach (\explode("\n", \substr($text, $start, $end - $start)) as $line) {
        if (\preg_match('/^\| (`[^|]+`|\(?[^|*]*) \| ([^|]*) \| /', $line, $m) === 1 && \str_contains($m[1], '`')) {
            \preg_match_all('/`([^`]+)`/', $m[1], $names);
            $rows[] = [$names[1], \trim($m[2])];
        }
    }
    $documented = [];
    foreach ($rows as [$names, $default]) {
        $defaults = \count($names) > 1 && \str_contains($default, ', ') ? \explode(', ', $default) : \array_fill(0, \count($names), $default);
        foreach ($names as $i => $name) {
            $documented[$name] = \trim($defaults[$i] ?? $default, '`');
        }
    }
    $parameters = (new \ReflectionMethod(Mailer::class, '__construct'))->getParameters();
    // The table is grouped by topic, not in the order of the signature.
    $signature = \array_map(static fn (\ReflectionParameter $p): string => $p->getName(), $parameters);
    $names = \array_keys($documented);
    \sort($signature);
    \sort($names);
    Assert::same($signature, $names, 'every parameter is documented, and nothing else');
    Assert::same(\count($signature), \count(\array_merge(...\array_column($rows, 0))), 'each one once');
    foreach ($parameters as $parameter) {
        $name = $parameter->getName();
        if (!$parameter->isDefaultValueAvailable()) {
            Assert::same('(required)', $documented[$name], $name);
            continue;
        }
        $value = $parameter->getDefaultValue();
        $expected = match (true) {
            $value === null => 'null',
            \is_bool($value) => $value ? 'true' : 'false',
            \is_int($value) => (string) $value,
            \is_string($value) => "'{$value}'",
            \is_array($value) => '[]',
            $value instanceof \UnitEnum => (new \ReflectionClass($value))->getShortName() . '::' . $value->name,
            default => null,   // an object built in the initialiser: new Timeouts()
        };
        if ($expected === null) {
            Assert::same('new Timeouts()', $documented[$name], $name);
        } elseif (!\in_array($name, ['clock', 'random', 'connector'], true)) {
            Assert::same($expected, $documented[$name], "the default of {$name}");
        }
    }
});

test('readme: the warning codes it lists are exactly the codes the library emits', function () use ($readme): void {
    $text = $readme();
    \preg_match('/`Result::\$warnings` are strings.*?codes:\s+(`[a-z-]+`(?:,\s+`[a-z-]+`)*)\./s', $text, $m);
    Assert::true(isset($m[1]), 'the warning list was found');
    \preg_match_all('/`([a-z-]+)`/', $m[1], $documented);
    $emitted = [];
    foreach (\glob(Runner::libDir() . '/*.php') ?: [] as $file) {
        \preg_match_all('/(?<=[\'"])([a-z][a-z0-9]*(?:-[a-z0-9]+)+):/', (string) \file_get_contents($file), $codes);
        \array_push($emitted, ...$codes[1]);
    }
    $emitted = \array_values(\array_unique($emitted));
    \sort($emitted);
    $listed = $documented[1];
    \sort($listed);
    Assert::same($emitted, $listed);
});

test('readme: every PHP block is valid PHP, and the examples it names exist', function () use ($readme): void {
    $text = $readme();
    \preg_match_all('/^```php\n(.*?)^```$/ms', $text, $blocks);
    Assert::true(\count($blocks[1]) >= 7, 'the install line and the six quick start blocks');
    foreach ($blocks[1] as $i => $block) {
        try {
            \PhpToken::tokenize("<?php\n" . $block, \TOKEN_PARSE);
        } catch (\ParseError $e) {
            Assert::fail("PHP block #{$i} does not parse: {$e->getMessage()} (line {$e->getLine()})\n{$block}");
        }
    }
    foreach (\glob(Runner::rootDir() . '/examples/*.php') ?: [] as $example) {
        Assert::contains(\basename($example), $text, 'the README names ' . \basename($example));
    }
    Assert::same(6, \count(\glob(Runner::rootDir() . '/examples/*.php') ?: []));
});

test('readme: the extension matrix of the README and of the file header of tehsmtp.php agree', function () use ($readme): void {
    $header = (string) \file_get_contents(Runner::libDir() . '/tehsmtp.php');
    foreach (['openssl', 'sodium', 'intl', 'fileinfo', 'Zend OPcache', 'mbstring, iconv, ctype, filter'] as $row) {
        Assert::contains($row, $readme(), "README row {$row}");
        Assert::contains($row, \substr($header, 0, (int) \strpos($header, 'declare(strict_types')), "header row {$row}");
    }
    $headerDocblock = \substr($header, 0, (int) \strpos($header, 'declare(strict_types'));
    foreach (['tehsmtp.php', 'Message.php', 'Dkim.php', 'Protocol.php', 'Mailer.php'] as $file) {
        Assert::contains($file, $headerDocblock, "the file map names {$file}");
    }
});
