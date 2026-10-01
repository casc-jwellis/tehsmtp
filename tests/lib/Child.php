<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * Runs PHP in a fresh child process (§9.1): proc_open([PHP_BINARY, ...]) without a shell. Used
 * where a test needs a clean class table or its own ini flags (DoubleIncludeTest, MemoryBoundTest,
 * ServerProcess).
 *
 * The child uses the default php.ini, or none with $noIni (flags given to the parent on the
 * command line, such as "-d extension=sodium", are NOT inherited), plus display_errors=stderr,
 * error_reporting=-1 and log_errors=0, then $iniFlags. It inherits the environment, with
 * TEHSMTP_LIB set to the library under test. stdout and stderr go to files (pipes can deadlock
 * or misbehave on Windows).
 */
final class Child
{
    /** @var list<string>|false|null the probed opcacheFlags(); false = not probed yet */
    private static array|false|null $opcache = false;

    /**
     * The ini flags that turn Zend OPcache on in a child: CLI enabled, file_update_protection=0
     * (freshly written scripts are cached and optimised at once) and zend_extension=opcache when
     * the default configuration does not load it. It also gets its own opcache.cache_id: on
     * Windows, processes with the same cache id share one opcache instance, so a child would
     * otherwise attach to the parent's (or a parallel suite's) cache, crashing when its settings
     * differ (e.g. a parent with JIT). Null when opcache cannot be enabled here. Probed once.
     *
     * @return list<string>|null
     */
    public static function opcacheFlags(): ?array
    {
        if (self::$opcache === false) {
            self::$opcache = null;
            $flags = ['opcache.enable_cli=1', 'opcache.file_update_protection=0',
                'opcache.cache_id=tehsmtp-' . \getmypid() . '-' . \bin2hex(\random_bytes(4))];
            $loaded = self::run('<?php echo \extension_loaded("Zend OPcache") ? "loaded" : "absent";');
            if (\trim($loaded['stdout']) !== 'loaded') {
                \array_unshift($flags, 'zend_extension=opcache');
            }
            $probe = self::run('<?php $s = \function_exists("opcache_get_status") ? \opcache_get_status(false) : false;'
                . ' echo \is_array($s) && !empty($s["opcache_enabled"]) ? "on" : "off";', $flags);
            if ($probe['exit'] === 0 && \trim($probe['stdout']) === 'on' && $probe['stderr'] === '') {
                self::$opcache = $flags;
            }
        }
        return self::$opcache;
    }

    /**
     * @param string       $script   PHP source starting with "<?php" (written to a temporary file),
     *                               or the path of an existing script
     * @param list<string> $iniFlags "name=value" entries, each passed as -d name=value
     * @param list<string> $args     arguments after the script ($argv[1...] in the child)
     * @param string|null  $cwd      working directory (default: the repository root)
     * @param float        $timeout  seconds before the child is terminated (then timedOut is true)
     * @param bool         $noIni    run with -n: no php.ini, so only the extensions compiled in (no openssl,
     *                               sodium, intl, fileinfo or mbstring on a typical build)
     * @param array<string, string> $env environment variables added to (and overriding) the inherited ones
     * @return array{exit: int, stdout: string, stderr: string, timedOut: bool}
     */
    public static function run(string $script, array $iniFlags = [], array $args = [], ?string $cwd = null, float $timeout = 60.0,
        bool $noIni = false, array $env = []): array
    {
        $dir = Runner::tempDir('child');
        try {
            $path = $script;
            if (\str_starts_with($script, '<?php')) {
                $path = $dir . \DIRECTORY_SEPARATOR . 'script.php';
                \file_put_contents($path, $script);
            } elseif (!\is_file($script)) {
                throw new \LogicException("Child::run(): no such script {$script}");
            }
            $command = [\PHP_BINARY, ...($noIni ? ['-n'] : []), '-d', 'display_errors=stderr', '-d', 'error_reporting=-1', '-d',
                'log_errors=0'];
            foreach ($iniFlags as $flag) {
                $command[] = '-d';
                $command[] = $flag;
            }
            $command[] = $path;
            foreach ($args as $arg) {
                $command[] = $arg;
            }
            $env = $env + \getenv();
            $env['TEHSMTP_LIB'] = Runner::libFile();
            $stdout = $dir . \DIRECTORY_SEPARATOR . 'stdout';
            $stderr = $dir . \DIRECTORY_SEPARATOR . 'stderr';
            $process = \proc_open(
                $command,
                [0 => ['pipe', 'r'], 1 => ['file', $stdout, 'w'], 2 => ['file', $stderr, 'w']],
                $pipes,
                $cwd ?? Runner::rootDir(),
                $env,
            );
            if ($process === false) {
                throw new \RuntimeException('Child::run(): proc_open failed');
            }
            \fclose($pipes[0]);
            $deadline = \hrtime(true) + (int) ($timeout * 1e9);
            $timedOut = false;
            while (true) {
                $status = \proc_get_status($process);
                if (!$status['running']) {
                    $exit = $status['exitcode'];
                    break;
                }
                if (\hrtime(true) > $deadline) {
                    \proc_terminate($process);
                    $timedOut = true;
                    $exit = -1;
                    break;
                }
                \usleep(5000);
            }
            \proc_close($process);
            return [
                'exit' => $exit,
                'stdout' => (string) \file_get_contents($stdout),
                'stderr' => (string) \file_get_contents($stderr),
                'timedOut' => $timedOut,
            ];
        } finally {
            Runner::removeTree($dir);
        }
    }

    /** A one-line summary of a result for failure messages. */
    public static function describe(array $result): string
    {
        return 'exit ' . $result['exit'] . ($result['timedOut'] ? ' (timed out)' : '')
            . "\n  stdout: " . Assert::export($result['stdout']) . "\n  stderr: " . Assert::export($result['stderr']);
    }
}
