<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Guard;

$missing = Runner::testsDir() . '/fixtures/no-such-file-' . \bin2hex(\random_bytes(4));

/** The handler currently on top of the error-handler stack (looked at without changing it). */
$topHandler = static function (): mixed {
    $top = \set_error_handler(static fn (): bool => false);
    \restore_error_handler();
    return $top;
};

test('Guard::run returns the call\'s result and collects its E_WARNING messages', function () use ($missing): void {
    $result = Guard::run(static fn () => \fopen($missing, 'rb'), $warnings, $deprecations);
    Assert::false($result);
    Assert::count(1, $warnings);
    Assert::matches('/\Afopen\(.*\): Failed to open stream: No such file or directory\z/', $warnings[0]);
    Assert::same([], $deprecations);
});

test('Guard::run collects E_NOTICE with the warnings', function (): void {
    $result = Guard::run(static fn () => \array_pop(\explode(',', 'a,b')), $warnings, $deprecations);
    Assert::same('b', $result);
    Assert::same(['Only variables should be passed by reference'], $warnings);
    Assert::same([], $deprecations);
});

test('Guard::run collects E_DEPRECATED separately as "<message> (<file>:<line>)" and hands it to the sink', function (): void {
    $line = __LINE__ + 1;
    $year = Guard::run(static fn () => \strftime('%Y'), $warnings, $deprecations);
    Assert::matches('/\A\d{4}\z/', $year);
    Assert::same([], $warnings);
    Assert::same(['Function strftime() is deprecated (' . __FILE__ . ":{$line})"], $deprecations);
    Assert::same($deprecations, Runner::takeDeprecations(), 'the sink received the same entry');
});

test('Guard::run collects E_USER_DEPRECATED too', function (): void {
    $line = __LINE__ + 1;
    Guard::run(static fn () => \trigger_error('old API', \E_USER_DEPRECATED), $warnings, $deprecations);
    Assert::same([], $warnings);
    Assert::same(['old API (' . __FILE__ . ":{$line})"], $deprecations);
    Assert::count(1, Runner::takeDeprecations());
});

test('Guard::run appends to the arrays it is given, and works without them', function () use ($missing): void {
    $warnings = ['earlier'];
    $deprecations = ['older'];
    Guard::run(static fn () => \fopen($missing, 'rb'), $warnings, $deprecations);
    Guard::run(static fn () => \fopen($missing, 'rb'), $warnings);
    Assert::count(3, $warnings);
    Assert::same('earlier', $warnings[0]);
    Assert::same(['older'], $deprecations);
    Assert::same(42, Guard::run(static fn () => \intdiv(84, 2)));
});

test('Guard::run restores the previous handler after returning and after throwing', function () use ($topHandler, $missing): void {
    $mine = static fn (): bool => true;
    \set_error_handler($mine);
    try {
        Guard::run(static fn () => \fopen($missing, 'rb'));
        Assert::same($mine, $topHandler());
        Assert::throws(\ValueError::class, fn () => Guard::run(static fn () => \str_repeat('x', -1)));
        Assert::same($mine, $topHandler());
    } finally {
        \restore_error_handler();
    }
});

test('Guard::run lets exceptions through but still fills the arrays', function () use ($missing): void {
    $warnings = [];
    try {
        Guard::run(static function () use ($missing): void {
            \fopen($missing, 'rb');
            throw new \RuntimeException('after the warning');
        }, $warnings);
        Assert::fail('nothing was thrown');
    } catch (\RuntimeException $e) {
        Assert::same('after the warning', $e->getMessage());
    }
    Assert::count(1, $warnings);
});

test('an application error handler that throws is never called inside a Guard frame (I13)', function () use ($topHandler, $missing): void {
    $calls = 0;
    $throwing = static function (int $type, string $message) use (&$calls): bool {
        $calls++;
        throw new \ErrorException($message, 0, $type);
    };
    \set_error_handler($throwing);
    try {
        Guard::run(static fn () => \fopen($missing, 'rb'), $warnings, $deprecations);
        Guard::run(static fn () => \strftime('%Y'), $warnings, $deprecations);
        Guard::run(static fn () => \trigger_error('old API', \E_USER_DEPRECATED), $warnings, $deprecations);
        Assert::same(0, $calls);
        Assert::count(1, $warnings);
        Assert::count(2, $deprecations);
        Assert::same($throwing, $topHandler(), 'the application handler is back afterwards');
    } finally {
        \restore_error_handler();
        Runner::takeDeprecations();
    }
});

test('Guard::run collects even when error_reporting() is 0', function () use ($missing): void {
    $saved = \error_reporting(0);
    try {
        Guard::run(static fn () => \fopen($missing, 'rb'), $warnings);
    } finally {
        \error_reporting($saved);
    }
    Assert::count(1, $warnings);
});

test('a throwing deprecation sink never unwinds through the Guard frame', function (): void {
    $saved = Guard::$deprecationSink;
    $seen = [];
    Guard::$deprecationSink = static function (string $entry) use (&$seen): void {
        $seen[] = $entry;
        throw new \RuntimeException('sink failure');
    };
    try {
        $year = Guard::run(static fn () => \strftime('%Y'), $warnings, $deprecations);
    } finally {
        Guard::$deprecationSink = $saved;
    }
    Assert::matches('/\A\d{4}\z/', $year);
    Assert::count(1, $deprecations);
    Assert::same($deprecations, $seen);
});

test('without a sink, deprecations are still collected', function (): void {
    $saved = Guard::$deprecationSink;
    Guard::$deprecationSink = null;
    try {
        Guard::run(static fn () => \strftime('%Y'), $warnings, $deprecations);
    } finally {
        Guard::$deprecationSink = $saved;
    }
    Assert::count(1, $deprecations);
    Assert::same([], Runner::takeDeprecations());
});

test('nested Guard frames keep their own collections', function () use ($missing): void {
    $outer = Guard::run(static function () use ($missing): array {
        Guard::run(static fn () => \fopen($missing, 'rb'), $inner);
        return $inner;
    }, $warnings);
    Assert::count(1, $outer);
    Assert::same([], $warnings);
});

test('Guard::opensslErrors drains the queue oldest first; clearOpenssl discards it', function (): void {
    if (!\extension_loaded('openssl')) {
        Assert::same([], Guard::opensslErrors());
        skip('ext-openssl is not loaded');
    }
    Guard::clearOpenssl();
    Assert::same([], Guard::opensslErrors());
    Assert::false(Guard::run(static fn () => \openssl_pkey_get_private('not a key')));
    $errors = Guard::opensslErrors();
    Assert::true($errors !== [], 'a failed call queues errors');
    foreach ($errors as $error) {
        Assert::matches('/\Aerror:/', $error);
    }
    Assert::same([], Guard::opensslErrors(), 'drained');
    Guard::run(static fn () => \openssl_pkey_get_private('not a key'));
    Guard::clearOpenssl();
    Assert::same([], Guard::opensslErrors());
});
