<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * The homemade runner (§9.1): loads the library, discovers and registers tests, runs each one with
 * a strict error handler and the per-test global-state checks, and prints TAP-style lines.
 * tests/run.php documents the command line.
 */
final class Runner
{
    /** Tests slower than this get a "# slow" mark. */
    private const SLOW_SECONDS = 1.0;

    /** Test directories whose tests must leave ini_get_all() unchanged (I9, GlobalStateTest). */
    private const INI_CHECKED = ['tests/protocol/', 'tests/integration/'];

    /** @var list<array{name: string, fn: \Closure, file: string, line: int}> */
    private static array $tests = [];

    /** @var array{name: string, fn: \Closure, file: string, line: int}|null */
    private static ?array $current = null;

    /** Errors the runner's handler saw during the current test (or while loading). @var list<string> */
    private static array $errors = [];

    /** Deprecations handed to Guard::$deprecationSink and not yet taken. @var list<string> */
    private static array $deprecations = [];

    /** Diagnostic lines printed after the current test's result line. @var list<string> */
    private static array $notes = [];

    private static ?\Closure $sink = null;
    private static ?\Closure $handler = null;
    private static bool $bless = false;
    private static bool $finished = false;
    private static string $libFile = '';
    private static ?string $loadingFile = null;

    /** Runs the command line; returns the exit code (0 all passed, 1 a failure, 2 a usage error). */
    public static function main(array $argv): int
    {
        $filter = null;
        $paths = [];
        foreach (\array_slice($argv, 1) as $arg) {
            if ($arg === '--bless') {
                self::$bless = true;
            } elseif (\str_starts_with($arg, '--filter=')) {
                $filter = '~' . \str_replace('~', '\~', \substr($arg, 9)) . '~i';
            } elseif ($arg === '--help' || $arg === '-h') {
                echo self::usage();
                return 0;
            } elseif (\str_starts_with($arg, '-')) {
                \fwrite(\STDERR, "unknown option {$arg}\n" . self::usage());
                return 2;
            } else {
                $paths[] = $arg;
            }
        }
        if ($filter !== null && !self::validPattern($filter)) {
            \fwrite(\STDERR, "invalid --filter pattern {$filter}\n");
            return 2;
        }

        $lib = \getenv('TEHSMTP_LIB');
        $lib = ($lib === false || $lib === '') ? self::testsDir() . '/../src/tehsmtp.php' : $lib;
        $real = \realpath($lib);
        if ($real === false || !\is_file($real)) {
            \fwrite(\STDERR, "library not found: {$lib} (set TEHSMTP_LIB or keep src/tehsmtp.php next to tests/)\n");
            return 2;
        }
        self::$libFile = $real;

        \error_reporting(\E_ALL);
        self::$handler = static function (int $type, string $message, string $file = '', int $line = 0): bool {
            if ((\error_reporting() & $type) === 0) {
                return true;   // suppressed with @ in test code; the library itself never uses @ (§2.1)
            }
            self::$errors[] = self::errorName($type) . ": {$message} (" . self::relative($file) . ":{$line})";
            return true;
        };
        \set_error_handler(self::$handler);
        \register_shutdown_function(static function (): void {
            $error = \error_get_last();
            if (!self::$finished && $error !== null && \in_array($error['type'], [\E_ERROR, \E_PARSE, \E_CORE_ERROR, \E_COMPILE_ERROR], true)) {
                $where = self::$current !== null ? 'in test "' . self::$current['name'] . '"' : 'while loading';
                echo "Bail out! fatal error {$where}: {$error['message']} (" . self::relative($error['file']) . ":{$error['line']})\n";
            }
        });

        $failures = [];
        self::load(self::$libFile, 'load the library ' . self::relative(self::$libFile), $failures);
        if ($failures !== [] || !\class_exists(\Tehsmtp\Guard::class, false)) {
            echo "Bail out! the library did not load cleanly\n";
            foreach ($failures as $failure) {
                echo "#   {$failure}\n";
            }
            return 1;
        }
        require self::testsDir() . '/bootstrap.php';

        $files = self::discover($paths);
        if ($files === null) {
            return 2;
        }
        foreach ($files as $file) {
            self::load($file, 'load ' . self::relative($file), $failures);
        }

        // Tests are run by index: an exception's trace records the arguments of the runner's frames,
        // and a test array would put the test closure (and everything it captured) into every trace.
        $selected = \array_keys(\array_filter(
            self::$tests,
            static fn (array $t): bool => $filter === null || \preg_match($filter, $t['name']) === 1
                || \preg_match($filter, self::relative($t['file'])) === 1,
        ));

        $n = 0;
        $passed = $skipped = 0;
        $start = \hrtime(true);
        foreach ($failures as $failure) {   // load errors count as failed tests
            echo 'not ok ' . ++$n . " - {$failure}\n";
        }
        $failed = $failures;
        foreach ($selected as $index) {
            $test = self::$tests[$index];
            $status = self::runOne(++$n, $index);
            if ($status === 'pass') {
                $passed++;
            } elseif ($status === 'skip') {
                $skipped++;
            } else {
                $failed[] = $test['name'] . ' (' . self::relative($test['file']) . ')';
            }
        }
        self::$finished = true;
        $seconds = \sprintf('%.2f', (\hrtime(true) - $start) / 1e9);
        echo "1..{$n}\n";
        echo "# {$n} tests: {$passed} passed, " . \count($failed) . " failed, {$skipped} skipped ({$seconds} s)\n";
        foreach ($failed as $name) {
            echo "# FAILED: {$name}\n";
        }
        if ($selected === [] && $failures === []) {
            echo "# no tests found\n";
            return 1;
        }
        return $failed === [] ? 0 : 1;
    }

    /** Registers a test; called by test(). The reported location is where the closure starts. */
    public static function add(string $name, \Closure $fn): void
    {
        self::register($name, $fn, $fn);
    }

    /**
     * Registers one test per case, named "$name [key]". An array case is spread into $fn (string
     * keys become named arguments); any other case is passed as the only argument.
     */
    public static function addDataset(string $name, iterable $cases, \Closure $fn): void
    {
        foreach ($cases as $key => $case) {
            self::register("{$name} [{$key}]", static fn () => \is_array($case) ? $fn(...$case) : $fn($case), $fn);
        }
    }

    /** $origin is the closure whose file and line identify the test. */
    private static function register(string $name, \Closure $fn, \Closure $origin): void
    {
        $reflection = new \ReflectionFunction($origin);
        self::$tests[] = [
            'name' => $name,
            'fn' => $fn,
            'file' => (string) ($reflection->getFileName() ?: self::$loadingFile),
            'line' => (int) $reflection->getStartLine(),
        ];
    }

    /** The name of the running test, or null outside a test. */
    public static function currentTest(): ?string
    {
        return self::$current['name'] ?? null;
    }

    /** True when run with --bless (Golden rewrites its files). */
    public static function blessing(): bool
    {
        return self::$bless;
    }

    /** Real path of the library entry point under test (TEHSMTP_LIB or src/tehsmtp.php). */
    public static function libFile(): string
    {
        if (self::$libFile === '') {   // used outside the runner, e.g. from a Child script
            $lib = \getenv('TEHSMTP_LIB');
            self::$libFile = (string) \realpath(($lib === false || $lib === '') ? self::testsDir() . '/../src/tehsmtp.php' : $lib);
        }
        return self::$libFile;
    }

    /** Directory of the library under test: the five shipped files. */
    public static function libDir(): string
    {
        return \dirname(self::libFile());
    }

    /** Real path of tests/. */
    public static function testsDir(): string
    {
        return (string) \realpath(__DIR__ . '/..');
    }

    /** The repository root (the parent of tests/). */
    public static function rootDir(): string
    {
        return \dirname(self::testsDir());
    }

    /** tests/.tmp (git-ignored), created on demand. Use unique names inside: suites may run in parallel. */
    public static function tmpDir(): string
    {
        $dir = self::testsDir() . \DIRECTORY_SEPARATOR . '.tmp';
        if (!\is_dir($dir) && !\mkdir($dir, 0777, true) && !\is_dir($dir)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        return $dir;
    }

    /** A fresh, unique directory under tests/.tmp; remove it with removeTree(). */
    public static function tempDir(string $label): string
    {
        $dir = self::tmpDir() . \DIRECTORY_SEPARATOR . $label . '-' . \getmypid() . '-' . \bin2hex(\random_bytes(4));
        if (!\mkdir($dir, 0777, true)) {
            throw new \RuntimeException("cannot create {$dir}");
        }
        return $dir;
    }

    /** Deletes a directory tree created by a test (only below tests/.tmp). */
    public static function removeTree(string $dir): void
    {
        $real = \realpath($dir);
        if ($real === false) {
            return;
        }
        if (!\str_starts_with($real, self::tmpDir() . \DIRECTORY_SEPARATOR)) {
            throw new \LogicException("refusing to delete {$real}: not below tests/.tmp");
        }
        $items = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($items as $item) {
            $item->isDir() && !$item->isLink() ? \rmdir($item->getPathname()) : \unlink($item->getPathname());
        }
        \rmdir($real);
    }

    /** The closure bootstrap.php assigns to Guard::$deprecationSink: it only appends, never throws (§8.5). */
    public static function deprecationSink(): \Closure
    {
        return self::$sink ??= static function (string $entry): void {
            self::$deprecations[] = $entry;
        };
    }

    /**
     * Returns and clears the deprecations the sink received. A test that provokes one on purpose
     * takes them; any left over fail the test.
     *
     * @return list<string>
     */
    public static function takeDeprecations(): array
    {
        $taken = self::$deprecations;
        self::$deprecations = [];
        return $taken;
    }

    /** Adds a diagnostic line, printed as "# ..." after the current test's result. */
    public static function note(string $line): void
    {
        self::$notes[] = $line;
    }

    /** @return array<string, string|null> ini_get_all(null, false) */
    public static function iniSnapshot(): array
    {
        return \ini_get_all(null, false);
    }

    /** @return list<string> one "name: before -> after" line per changed, added or removed ini entry */
    public static function iniDiff(array $before, array $after): array
    {
        $diff = [];
        foreach ($before + $after as $name => $_) {
            $a = \array_key_exists($name, $before) ? \var_export($before[$name], true) : '(absent)';
            $b = \array_key_exists($name, $after) ? \var_export($after[$name], true) : '(absent)';
            if ($a !== $b) {
                $diff[] = "{$name}: {$a} -> {$b}";
            }
        }
        return $diff;
    }

    /**
     * The handler-leak check (I9): the runner's handler must be on top of the error-handler stack.
     * Pushes and pops a probe to look; a leaked handler is popped and reported, a missing runner
     * handler is reinstalled and reported. Returns null when the stack was intact.
     */
    public static function checkErrorHandler(): ?string
    {
        $probe = static fn (): bool => false;
        $leaked = 0;
        for ($guard = 0; $guard < 100; $guard++) {
            $top = \set_error_handler($probe);
            \restore_error_handler();
            if ($top === self::$handler) {
                return $leaked === 0 ? null : "the test left {$leaked} error handler(s) installed";
            }
            if ($top === null) {
                \set_error_handler(self::$handler);
                return 'the test removed the runner\'s error handler (one restore_error_handler() too many)';
            }
            \restore_error_handler();
            $leaked++;
        }
        return 'the error-handler stack could not be repaired';
    }

    /** @return 'pass'|'fail'|'skip' */
    private static function runOne(int $n, int $index): string
    {
        $test = self::$tests[$index];
        self::$current = $test;
        self::$errors = [];
        self::$notes = [];
        $iniBefore = self::iniChecked($test['file']) ? self::iniSnapshot() : null;
        $level = \ob_get_level();
        \ob_start();
        $start = \hrtime(true);
        $failure = null;
        $skip = null;
        try {
            ($test['fn'])();
        } catch (SkipTest $e) {
            $skip = $e->getMessage();
        } catch (\Throwable $e) {
            $failure = $e;
        }
        $seconds = (\hrtime(true) - $start) / 1e9;

        $problems = [];
        $output = '';
        $leftOpen = false;
        while (\ob_get_level() > $level + 1) {
            $output = (string) \ob_get_clean() . $output;
            $leftOpen = true;
        }
        $output = (string) \ob_get_clean() . $output;
        if ($leftOpen) {
            $problems[] = 'the test left an output buffer open';
        }
        if (($leak = self::checkErrorHandler()) !== null) {
            $problems[] = $leak;
        }
        if (\Tehsmtp\Guard::$deprecationSink !== self::$sink) {
            $problems[] = 'Guard::$deprecationSink was replaced and not restored';
            \Tehsmtp\Guard::$deprecationSink = self::$sink;
        }
        foreach (self::takeDeprecations() as $entry) {
            $problems[] = "deprecation inside a Guard frame: {$entry}";
        }
        foreach (self::$errors as $error) {
            $problems[] = $error;
        }
        if ($iniBefore !== null) {
            foreach (self::iniDiff($iniBefore, self::iniSnapshot()) as $change) {
                $problems[] = "ini changed (I9): {$change}";
            }
        }
        self::$current = null;

        $slow = $seconds > self::SLOW_SECONDS ? \sprintf(' # slow %.2f s', $seconds) : '';
        if ($failure === null && $problems === []) {
            echo "ok {$n} - {$test['name']}" . ($skip !== null ? " # SKIP {$skip}" : $slow) . "\n";
            self::printNotes($output);
            return $skip !== null ? 'skip' : 'pass';
        }

        $where = self::relative($test['file']) . ':' . $test['line'];
        $lines = [];
        if ($failure !== null) {
            $where = self::location($failure, $test);
            $lines[] = $failure instanceof AssertionFailed
                ? $failure->getMessage()
                : 'Uncaught ' . \get_class($failure) . ': ' . $failure->getMessage();
            if (!$failure instanceof AssertionFailed) {
                $lines[] = 'thrown at ' . self::relative($failure->getFile()) . ':' . $failure->getLine();
                foreach (\array_slice($failure->getTrace(), 0, 8) as $frame) {
                    if (isset($frame['file'])) {
                        $lines[] = '  from ' . self::relative($frame['file']) . ':' . ($frame['line'] ?? 0)
                            . ' ' . ($frame['class'] ?? '') . ($frame['type'] ?? '') . $frame['function'] . '()';
                    }
                }
            }
            for ($previous = $failure->getPrevious(); $previous !== null; $previous = $previous->getPrevious()) {
                $lines[] = 'previous ' . \get_class($previous) . ': ' . $previous->getMessage();
            }
        }
        foreach ($problems as $problem) {
            $lines[] = $problem;
        }
        echo "not ok {$n} - {$test['name']} ({$where}){$slow}\n";
        foreach ($lines as $line) {
            foreach (\explode("\n", $line) as $part) {
                echo "#   {$part}\n";
            }
        }
        self::printNotes($output);
        return 'fail';
    }

    private static function printNotes(string $output): void
    {
        foreach (self::$notes as $note) {
            echo "# {$note}\n";
        }
        if ($output !== '') {
            echo "# output:\n";
            foreach (\explode("\n", \rtrim($output, "\n")) as $line) {
                echo "#   | {$line}\n";
            }
        }
    }

    /** The first place in the test's own file on the failure's path, else where it was thrown. */
    private static function location(\Throwable $e, array $test): string
    {
        $frames = [['file' => $e->getFile(), 'line' => $e->getLine()]];
        foreach ($e->getTrace() as $frame) {
            if (isset($frame['file'])) {
                $frames[] = $frame;
            }
        }
        foreach ($frames as $frame) {
            if ($frame['file'] === $test['file']) {
                return self::relative($frame['file']) . ':' . $frame['line'];
            }
        }
        return self::relative($e->getFile()) . ':' . $e->getLine();
    }

    /** Requires a file; anything it throws or warns becomes a load failure. */
    private static function load(string $file, string $label, array &$failures): void
    {
        self::$loadingFile = $file;
        self::$errors = [];
        try {
            require_once $file;
        } catch (\Throwable $e) {
            self::$errors[] = \get_class($e) . ': ' . $e->getMessage() . ' (' . self::relative($e->getFile()) . ':' . $e->getLine() . ')';
        }
        foreach (self::$errors as $error) {
            $failures[] = "{$label}: {$error}";
        }
        self::$errors = [];
        self::$loadingFile = null;
    }

    /**
     * The test files: every *Test.php below the given files or directories (relative to the
     * current directory or the repository root), or below tests/ when none are given.
     * tests/.tmp and tests/fixtures are never searched. Null after printing a usage error.
     *
     * @return list<string>|null
     */
    private static function discover(array $paths): ?array
    {
        if ($paths === []) {
            $paths = [self::testsDir()];
        }
        $files = [];
        foreach ($paths as $path) {
            $real = \realpath($path);
            if ($real === false) {
                $real = \realpath(self::rootDir() . '/' . $path);
            }
            if ($real === false) {
                \fwrite(\STDERR, "no such test file or directory: {$path}\n");
                return null;
            }
            if (\is_file($real)) {
                $files[] = $real;
                continue;
            }
            $items = new \RecursiveIteratorIterator(new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($real, \FilesystemIterator::SKIP_DOTS),
                static fn (\SplFileInfo $f): bool => !($f->isDir() && \in_array($f->getFilename(), ['.tmp', 'fixtures'], true)),
            ));
            foreach ($items as $item) {
                if ($item->isFile() && \str_ends_with($item->getFilename(), 'Test.php')) {
                    $files[] = $item->getPathname();
                }
            }
        }
        $files = \array_values(\array_unique($files));
        \sort($files, \SORT_STRING);
        return $files;
    }

    private static function iniChecked(string $file): bool
    {
        $relative = self::relative($file);
        foreach (self::INI_CHECKED as $prefix) {
            if (\str_starts_with($relative, $prefix)) {
                return true;
            }
        }
        return false;
    }

    /** A path relative to the repository root, with forward slashes, when it is inside it. */
    public static function relative(string $path): string
    {
        $path = \str_replace('\\', '/', $path);
        $root = \str_replace('\\', '/', self::rootDir()) . '/';
        return \strncasecmp($path, $root, \strlen($root)) === 0 ? \substr($path, \strlen($root)) : $path;
    }

    private static function validPattern(string $pattern): bool
    {
        \set_error_handler(static fn (): bool => true);
        try {
            return \preg_match($pattern, '') !== false;
        } finally {
            \restore_error_handler();
        }
    }

    private static function errorName(int $type): string
    {
        return match ($type) {
            \E_WARNING => 'E_WARNING',
            \E_NOTICE => 'E_NOTICE',
            \E_DEPRECATED => 'E_DEPRECATED',
            \E_USER_ERROR => 'E_USER_ERROR',
            \E_USER_WARNING => 'E_USER_WARNING',
            \E_USER_NOTICE => 'E_USER_NOTICE',
            \E_USER_DEPRECATED => 'E_USER_DEPRECATED',
            \E_RECOVERABLE_ERROR => 'E_RECOVERABLE_ERROR',
            default => "E_{$type}",
        };
    }

    private static function usage(): string
    {
        return "usage: php tests/run.php [--filter=RE] [--bless] [test file or directory ...]\n";
    }
}
