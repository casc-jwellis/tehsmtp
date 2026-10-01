<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Guard;

/*
 * GlobalStateTest (I9, §9.6): the library leaves no global state behind. Its only static
 * property is Guard::$deprecationSink; it never changes ini settings, handlers, autoloaders, the
 * locale or the time zone; loading it defines nothing but its own classes. Also checks the
 * runner's per-test detectors themselves (handler leaks, the sink, ini changes).
 */

/** Functions whose call changes process-wide state (I9). */
const GLOBAL_STATE_CALLS = [
    'ini_set', 'ini_alter', 'ini_restore', 'set_time_limit', 'ignore_user_abort', 'pfsockopen', 'set_exception_handler',
    'restore_exception_handler', 'register_shutdown_function', 'spl_autoload_register', 'putenv', 'setlocale',
    'date_default_timezone_set', 'error_reporting', 'mt_srand', 'srand', 'set_include_path', 'chdir', 'umask',
    'ob_start', 'header', 'session_start', 'stream_wrapper_register', 'stream_filter_register', 'libxml_use_internal_errors',
];

$libraryClasses = static function (): array {
    \Tehsmtp\Secret::of('declares the anonymous holder class');
    $dir = Runner::libDir();
    $classes = [];
    foreach (\array_merge(\get_declared_classes(), \get_declared_interfaces()) as $name) {
        $file = (new \ReflectionClass($name))->getFileName();
        if ($file !== false && \dirname((string) \realpath($file)) === $dir) {
            $classes[] = $name;
        }
    }
    return $classes;
};

test('GlobalState: the library\'s only static property is Guard::$deprecationSink, null by default (I9)', function () use ($libraryClasses): void {
    $classes = $libraryClasses();
    Assert::true(\count($classes) >= 25, 'the scan sees the library classes');
    $static = [];
    foreach ($classes as $name) {
        foreach ((new \ReflectionClass($name))->getProperties(\ReflectionProperty::IS_STATIC) as $property) {
            $static[] = $property->getDeclaringClass()->getName() . '::$' . $property->getName();
        }
    }
    Assert::same(['Tehsmtp\Guard::$deprecationSink'], $static);
    $sink = new \ReflectionProperty(Guard::class, 'deprecationSink');
    Assert::true($sink->isPublic());
    Assert::same('?Closure', (string) $sink->getType());
    Assert::true($sink->hasDefaultValue());
    Assert::same(null, $sink->getDefaultValue());
});

test('GlobalState: every library class lives in namespace Tehsmtp (or is the Secret holder)', function () use ($libraryClasses): void {
    foreach ($libraryClasses() as $name) {
        Assert::true(\str_starts_with($name, 'Tehsmtp\\') || \str_starts_with($name, 'class@anonymous'), $name);
    }
});

test('GlobalState: no function-level static variables in the shipped files', function (): void {
    $found = [];
    foreach (\glob(Runner::libDir() . '/*.php') ?: [] as $file) {
        $t = Source::tokens((string) \file_get_contents($file));
        foreach ($t as $i => $token) {
            if ($token->is(\T_STATIC) && ($t[$i + 1] ?? null)?->is(\T_VARIABLE)
                && !($t[$i - 1] ?? null)?->is([\T_PUBLIC, \T_PROTECTED, \T_PRIVATE, \T_VAR, \T_READONLY])) {
                $found[] = \basename($file) . ':' . $token->line;
            }
        }
    }
    Assert::same([], $found);
});

test('GlobalState: the shipped files call nothing that changes process-wide state', function (): void {
    $found = [];
    foreach (\glob(Runner::libDir() . '/*.php') ?: [] as $file) {
        $t = Source::tokens((string) \file_get_contents($file));
        $class = null;
        foreach ($t as $i => $token) {
            if ($token->is(\T_CLASS) && ($t[$i + 1] ?? null)?->is(\T_STRING)) {
                $class = $t[$i + 1]->text;
            }
            if (!$token->is([\T_STRING, \T_NAME_FULLY_QUALIFIED])
                || ($t[$i - 1] ?? null)?->is([\T_OBJECT_OPERATOR, \T_NULLSAFE_OBJECT_OPERATOR, \T_DOUBLE_COLON, \T_FUNCTION, \T_CONST])) {
                continue;
            }
            $name = \strtolower(\ltrim($token->text, '\\'));
            $call = ($t[$i + 1] ?? null)?->text === '(';
            if (($call && \in_array($name, GLOBAL_STATE_CALLS, true)) || $name === 'stream_client_persistent'
                || ($call && \in_array($name, ['set_error_handler', 'restore_error_handler'], true) && $class !== 'Guard')) {
                $found[] = \basename($file) . ':' . $token->line . ' ' . $token->text;
            }
        }
    }
    Assert::same([], $found);
});

test('GlobalState: loading and using the core in a fresh process defines and changes nothing else', function (): void {
    $script = <<<'PHP'
        <?php
        declare(strict_types=1);
        $snapshot = static fn (): array => [
            'ini' => ini_get_all(null, false),
            'functions' => get_defined_functions()['user'],
            'constants' => get_defined_constants(true)['user'] ?? [],
            'autoload' => spl_autoload_functions(),
            'globals' => array_keys($GLOBALS),
            'locale' => setlocale(LC_ALL, '0'),
            'timezone' => date_default_timezone_get(),
            'level' => ob_get_level(),
        ];
        $before = $snapshot();
        ob_start();
        require getenv('TEHSMTP_LIB');
        $output = ob_get_clean();
        \Tehsmtp\Guard::run(static fn () => fopen(__DIR__ . '/no-such-file', 'rb'), $warnings);
        \Tehsmtp\Guard::run(static fn () => strftime('%Y'), $warnings, $deprecations);
        \Tehsmtp\Secret::of('x')->wipe();
        \Tehsmtp\Text::sanitize("a\r\n");
        new \Tehsmtp\Timeouts();
        (new \Tehsmtp\SystemRandom())->bytes(8);
        (new \Tehsmtp\SystemClock())->now();
        $errorHandler = set_error_handler(static fn (): bool => false);
        restore_error_handler();
        $exceptionHandler = set_exception_handler(null);
        $after = $snapshot();
        $ini = [];
        foreach ($before['ini'] + $after['ini'] as $name => $_) {
            if (($before['ini'][$name] ?? '(absent)') !== ($after['ini'][$name] ?? '(absent)')) {
                $ini[] = $name;
            }
        }
        echo json_encode([
            'output' => $output,
            'ini' => $ini,
            'functions' => $after['functions'],
            'constants' => array_keys($after['constants']),
            'autoload' => count($after['autoload']) - count($before['autoload']),
            'globals' => array_values(array_diff($after['globals'], $before['globals'],
                ['before', 'output', 'warnings', 'deprecations', 'errorHandler', 'exceptionHandler', 'after', 'snapshot'])),
            'same' => [$before['locale'] === $after['locale'], $before['timezone'] === $after['timezone'], $before['level'] === $after['level']],
            'handlers' => [$errorHandler === null, $exceptionHandler === null],
            'sink' => \Tehsmtp\Guard::$deprecationSink === null,
            'collected' => [count($warnings), count($deprecations)],
        ]);
        PHP;
    $result = Child::run($script);
    Assert::same(0, $result['exit'], Child::describe($result));
    Assert::same('', $result['stderr']);
    Assert::same([
        'output' => '',
        'ini' => [],
        'functions' => [],
        'constants' => [],
        'autoload' => 0,
        'globals' => [],
        'same' => [true, true, true],
        'handlers' => [true, true],
        'sink' => true,
        'collected' => [1, 1],
    ], \json_decode($result['stdout'], true));
});

test('runner self-check: the ini snapshot catches ini_set, set_time_limit and ignore_user_abort', function (): void {
    $before = Runner::iniSnapshot();
    \ini_set('precision', '10');
    \set_time_limit(100);
    \ignore_user_abort(true);
    $after = Runner::iniSnapshot();
    \ini_restore('precision');
    \ini_restore('max_execution_time');
    \ini_restore('ignore_user_abort');
    $changed = \array_map(static fn (string $line): string => \explode(':', $line)[0], Runner::iniDiff($before, $after));
    \sort($changed);
    Assert::same(['ignore_user_abort', 'max_execution_time', 'precision'], $changed);
    Assert::same([], Runner::iniDiff($before, Runner::iniSnapshot()), 'restored');
});

test('runner self-check: the handler check reports and repairs a leaked or a removed handler', function (): void {
    \set_error_handler(static fn (): bool => true);
    \set_error_handler(static fn (): bool => true);
    Assert::same('the test left 2 error handler(s) installed', Runner::checkErrorHandler());
    Assert::same(null, Runner::checkErrorHandler());
    \restore_error_handler();   // pops the runner's own handler
    Assert::contains('removed the runner\'s error handler', (string) Runner::checkErrorHandler());
    Assert::same(null, Runner::checkErrorHandler());
});

test('runner self-check: Guard::$deprecationSink is the bootstrap\'s appending closure', function (): void {
    Assert::same(Runner::deprecationSink(), Guard::$deprecationSink);
    (Guard::$deprecationSink)('synthetic entry');
    Assert::same(['synthetic entry'], Runner::takeDeprecations());
    Assert::same([], Runner::takeDeprecations());
});
