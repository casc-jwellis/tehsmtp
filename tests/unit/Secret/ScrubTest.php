<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Secret;

/*
 * V2: PHP records the CURRENT values of a frame's parameters when an exception is created
 * (zend.exception_ignore_args=0), so overwriting a credential parameter before anything can
 * throw removes it from the trace. That is the "scrub, then validate" rule (§8.4): move the value
 * into a Secret, empty the parameter, validate afterwards.
 *
 * Under opcache the optimiser removes a plain `$param = null;` as a dead store when the parameter
 * can only hold a string (it may keep it when the type includes an object, whose release could run
 * a destructor). `\settype($param, 'null');` is an internal call with a by-reference argument, which
 * the optimiser never removes, so it is the scrub idiom that holds with and without opcache. The
 * last test checks both in an opcache child process.
 *
 * Each call under test is made straight from the test closure, so no helper frame holding a
 * Closure argument ends up in the trace (that would make serialize($e) fail, V7).
 */

$password = 'pw-' . \bin2hex(\random_bytes(6));

/** Records arguments in traces; returns the previous setting for ini_set() in `finally`. */
$recordArgs = static function (): string {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    return $saved;
};

/** A constructor that validates before scrubbing: the anti-pattern. */
$unscrubbed = static function (string $host, ?string $password = null): void {
    throw new \LogicException("invalid host {$host}");
};

/** A constructor that scrubs first, then validates (§2.5, §8.4). */
$scrubbed = static function (string $host, ?string $password = null): Secret {
    $secret = Secret::wrap($password);   // nothing before this can throw
    \settype($password, 'null');         // not `$password = null`: opcache may drop that dead store
    if (\str_contains($host, ' ')) {
        throw new \LogicException("invalid host {$host}");
    }
    return $secret;
};

test('V2 control: an unscrubbed credential parameter appears in the trace', function () use ($recordArgs, $unscrubbed, $password): void {
    $saved = $recordArgs();
    try {
        $unscrubbed('bad host', $password);
        Assert::fail('nothing was thrown');
    } catch (\LogicException $e) {
        Assert::contains($password, \print_r($e->getTrace(), true));
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('V2: scrubbing the parameter before validating keeps the credential out of the trace', function () use ($recordArgs, $scrubbed, $password): void {
    $saved = $recordArgs();
    try {
        $scrubbed('bad host', $password);
        Assert::fail('nothing was thrown');
    } catch (\LogicException $e) {
        Assert::same(null, $e->getTrace()[0]['args'][1], 'the parameter slot holds null');
        $everything = \print_r($e->getTrace(), true) . \var_export($e->getTrace(), true) . $e->getTraceAsString() . \serialize($e);
        Assert::notContains($password, $everything);
        Assert::notContains(\base64_encode($password), $everything);
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    Assert::same($password, $scrubbed('ok.example', $password)->reveal(), 'the value itself is kept');
});

test('V2: a Secret passed down as an argument shows up masked, and the trace serialises', function () use ($recordArgs, $password): void {
    $validate = static function (Secret $credential, string $host): void {
        throw new \LogicException("invalid host {$host}");
    };
    $saved = $recordArgs();
    try {
        $validate(Secret::of($password), 'bad host');
        Assert::fail('nothing was thrown');
    } catch (\LogicException $e) {
        Assert::instanceOf(Secret::class, $e->getTrace()[0]['args'][0]);
        Assert::contains('[redacted ' . \strlen($password) . ' bytes]', \print_r($e->getTrace(), true));
        Assert::notContains($password, \print_r($e->getTrace(), true) . \var_export($e->getTrace(), true) . \serialize($e));
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('V2: with zend.exception_ignore_args=1 no arguments are recorded at all', function () use ($unscrubbed, $password): void {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '1');
    try {
        $unscrubbed('bad host', $password);
        Assert::fail('nothing was thrown');
    } catch (\LogicException $e) {
        Assert::false(isset($e->getTrace()[0]['args']));
        Assert::notContains($password, \print_r($e->getTrace(), true));
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('V2 under opcache: settype() survives the optimiser; a plain "= null" on a string parameter does not', function (): void {
    $script = <<<'PHP'
        <?php
        declare(strict_types=1);
        ini_set('zend.exception_ignore_args', '0');
        final class Holder { public function __construct(public string $v) {} }
        function fail(string $host): void { if ($host === 'bad') { throw new LogicException('invalid host'); } }
        $idioms = [
            // Negative control: proves the optimiser ran (the dead store is gone, the value leaks).
            'plain null, string parameter' => function (string $host, ?string $pw = null): int {
                $n = strlen((string) $pw); $pw = null; fail($host); return $n;
            },
            'settype, string parameter' => function (string $host, ?string $pw = null): int {
                $n = strlen((string) $pw); settype($pw, 'null'); fail($host); return $n;
            },
            'plain null, parameter that may hold an object' => function (string $host, string|Holder|null $pw = null): mixed {
                $keep = $pw; $pw = null; fail($host); return $keep;
            },
        ];
        $result = [];
        foreach ($idioms as $label => $idiom) {
            try { $idiom('bad', 'hunter2'); } catch (LogicException $e) {
                $result[$label] = str_contains(print_r($e->getTrace(), true), 'hunter2') ? 'leak' : 'clean';
            }
        }
        $status = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
        $result['opcache'] = is_array($status) && !empty($status['opcache_enabled']);
        echo json_encode($result);
        PHP;
    $plain = Child::run($script, ['opcache.enable_cli=0']);
    Assert::same('', $plain['stderr']);
    Assert::same(['plain null, string parameter' => 'clean', 'settype, string parameter' => 'clean',
        'plain null, parameter that may hold an object' => 'clean', 'opcache' => false], \json_decode($plain['stdout'], true));

    $flags = Child::opcacheFlags() ?? skip('Zend OPcache cannot be enabled in a child process here');
    $optimised = Child::run($script, $flags);
    Assert::same('', $optimised['stderr'], Child::describe($optimised));
    Assert::same(['plain null, string parameter' => 'leak', 'settype, string parameter' => 'clean',
        'plain null, parameter that may hold an object' => 'clean', 'opcache' => true], \json_decode($optimised['stdout'], true));
});
