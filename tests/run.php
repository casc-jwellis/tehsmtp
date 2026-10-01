<?php
/**
 * tehsmtp test runner (development only, no dependencies; DESIGN.md §9.1).
 *
 * Usage:
 *   php tests/run.php [--filter=RE] [--bless] [test file or directory ...]
 *
 *   (no paths)     run every *Test.php below tests/ (tests/.tmp and tests/fixtures are skipped)
 *   paths          run only the *Test.php files at or below these files or directories,
 *                  relative to the current directory or the repository root
 *   --filter=RE    run only tests whose name, or relative file path, matches RE: a PCRE body
 *                  without delimiters, case-insensitive (e.g. --filter='Secret|Guard')
 *   --bless        let Golden::assert() (re)write tests/fixtures/golden/* instead of comparing
 *   TEHSMTP_LIB    environment variable: the library entry point to test (default
 *                  src/tehsmtp.php next to tests/); Child::run() passes it on to child processes
 *
 * Output is TAP-like: "ok N - name", "ok N - name # SKIP reason", "not ok N - name (file:line)"
 * followed by "#   " lines explaining the failure, "# slow" marks, and a summary. The exit code
 * is 0 when everything passed, 1 on any failure (or when no test was found), 2 on a usage error.
 *
 * Every warning, notice or deprecation during a test fails it (error_reporting(E_ALL) and a
 * strict handler; an explicit @ in test code is respected). Deprecations inside library Guard
 * frames reach the runner through Guard::$deprecationSink (tests/bootstrap.php) and fail the test
 * too, unless it takes them with Runner::takeDeprecations(). After each test the runner checks
 * that its error handler is still on top, that the sink is still the bootstrap's closure, and,
 * for tests under tests/protocol and tests/integration, that ini_get_all() is unchanged (I9).
 *
 * Writing tests: a file named *Test.php registers tests with the global functions
 *   test(string $name, \Closure $fn)
 *   dataset(string $name, iterable $cases, \Closure $fn)   one test per case, "name [key]"
 *   skip(string $reason): never
 * and asserts with Tehsmtp\Tests\Assert (plus Golden, Prop and Child in tests/lib).
 */

declare(strict_types=1);

require __DIR__ . '/lib/Runner.php';

exit(\Tehsmtp\Tests\Runner::main($argv));
