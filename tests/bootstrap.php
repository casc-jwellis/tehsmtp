<?php
/**
 * Test bootstrap (§9.1, §9.2), loaded by tests/run.php right after the library:
 *   - autoloads Tehsmtp\Tests\<Name> from tests/lib, tests/support and tests/support/oracles
 *     (file name = short class name);
 *   - sets Guard::$deprecationSink, the library's one static property, to the runner's closure,
 *     which only appends to a list (§8.5, I9);
 *   - defines the global test(), dataset() and skip() functions.
 * A Child script may require it too (after the library) to use the test classes.
 */

declare(strict_types=1);

\spl_autoload_register(static function (string $class): void {
    $prefix = 'Tehsmtp\\Tests\\';
    if (!\str_starts_with($class, $prefix)) {
        return;
    }
    $short = \substr($class, \strlen($prefix));
    if ($short === '' || \str_contains($short, '\\')) {
        return;
    }
    foreach (['/lib/', '/support/', '/support/oracles/'] as $dir) {
        $file = __DIR__ . $dir . $short . '.php';
        if (\is_file($file)) {
            require $file;
            return;
        }
    }
});

\Tehsmtp\Guard::$deprecationSink = \Tehsmtp\Tests\Runner::deprecationSink();

/** Registers a test. */
function test(string $name, \Closure $fn): void
{
    \Tehsmtp\Tests\Runner::add($name, $fn);
}

/** Registers one test per case, named "$name [key]"; an array case is spread into $fn. */
function dataset(string $name, iterable $cases, \Closure $fn): void
{
    \Tehsmtp\Tests\Runner::addDataset($name, $cases, $fn);
}

/** Ends the current test as skipped. */
function skip(string $reason): never
{
    throw new \Tehsmtp\Tests\SkipTest($reason);
}
