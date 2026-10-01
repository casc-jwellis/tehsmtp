<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * Golden files under tests/fixtures/golden (§9.1). The fixtures are `-text` in .gitattributes, so
 * checkout never rewrites their line endings (M52).
 */
final class Golden
{
    /**
     * Compares $bytes with tests/fixtures/golden/$name byte for byte. With --bless the file is
     * (re)written instead and a note is printed. $name is a relative path such as "mime/alt.eml".
     */
    public static function assert(string $name, string $bytes): void
    {
        $path = self::path($name);
        if (Runner::blessing()) {
            if (!\is_file($path) || \file_get_contents($path) !== $bytes) {
                if (!\is_dir(\dirname($path)) && !\mkdir(\dirname($path), 0777, true) && !\is_dir(\dirname($path))) {
                    Assert::fail('cannot create ' . \dirname($path));
                }
                if (\file_put_contents($path, $bytes) !== \strlen($bytes)) {
                    Assert::fail("cannot write {$path}");
                }
                Runner::note("blessed tests/fixtures/golden/{$name}");
            }
            return;
        }
        if (!\is_file($path)) {
            Assert::fail("golden file tests/fixtures/golden/{$name} does not exist; run with --bless to create it");
        }
        Assert::bytes((string) \file_get_contents($path), $bytes, "golden file {$name}");
    }

    /** The absolute path of a golden file; rejects names that could leave the golden directory. */
    public static function path(string $name): string
    {
        if (\preg_match('~\A[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\z~', $name) !== 1 || \str_contains($name, '..')) {
            Assert::fail("invalid golden file name \"{$name}\"");
        }
        return Runner::testsDir() . '/fixtures/golden/' . $name;
    }
}
