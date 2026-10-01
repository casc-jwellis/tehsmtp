<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;
use Tehsmtp\Rendered;
use Tehsmtp\Secret;
use Tehsmtp\UsageException;

require_once __DIR__ . '/DkimKit.php';

/*
 * Keeping the key secret (§8.4, T4, I13): Dkim dumps, casts and json_encode show no key
 * material; serialize() gives a placeholder and unserialize() a POISONED signer; the factories
 * scrub the key before validating, so no trace holds it; a Throwable raised where key material
 * is an argument is replaced by a fresh exception; clones and the destructor keep their own keys.
 *
 * Every factory call under test is made from the test closure (or through Assert::throws, which
 * scrubs its Closure), and dataset cases are plain data, so no frame in a trace holds a Closure
 * (V7) and serialize($e) is only ever refused for the reason below.
 *
 * PHP 8.2+ records a #[\SensitiveParameter] argument as a SensitiveParameterValue object, which
 * refuses serialisation; so with zend.exception_ignore_args=0 an exception whose trace passes
 * through a factory frame serialises on 8.2+ only when the library's exception classes replace
 * those wrappers in __serialize() (a request to the core). The tests check what Dkim itself must
 * guarantee: with the wrappers unwrapped (the trace as 8.1 records it) every argument is
 * serialisable and the key and passphrase parameters hold null.
 */

/** Everything a careless program might print about $value. */
$dumps = static function (mixed $value): string {
    \ob_start();
    try {
        \var_dump($value);
        \var_dump((array) $value);
        \debug_zval_dump($value);
    } finally {
        $out = (string) \ob_get_clean();
    }
    return $out . \print_r($value, true) . \print_r((array) $value, true) . \var_export($value, true)
        . \json_encode($value) . \json_encode((array) $value) . \serialize($value);
};

/** The key material of a fixture, in the forms it could leak in. */
$needles = static function (string $keyFile): array {
    $key = DkimKit::fixture($keyFile);
    if (\str_starts_with($key, '-----')) {
        return \array_values(\array_filter(\explode("\n", $key), static fn (string $l): bool => \strlen($l) === 64));
    }
    $seed = (string) \base64_decode($key, true);
    return [$seed, \base64_encode($seed), \bin2hex($seed), \addslashes($seed)];
};

/** A trace as PHP 8.1 records it: SensitiveParameterValue wrappers (8.2+) replaced by what they hold. */
$as81 = static function (array $trace): array {
    foreach ($trace as $i => $frame) {
        foreach ($frame['args'] ?? [] as $j => $arg) {
            if (\is_object($arg) && \get_class($arg) === 'SensitiveParameterValue') {
                $trace[$i]['args'][$j] = $arg->getValue();
            }
        }
    }
    return $trace;
};

/** Sets zend.exception_ignore_args; returns the previous value for ini_set() in `finally`. */
$ignoreArgs = static function (string $value): string {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', $value);
    return $saved;
};

dataset('Secrecy: dumps, casts and json_encode of a Dkim show no key material', [
    'rsa, PEM string' => ['rsa2048.pem', false],
    'rsa, key object' => ['rsa2048.pem', true],
    'ed25519' => ['ed25519.b64', false],
], function (string $keyFile, bool $object) use ($dumps, $needles): void {
    $dkim = match (true) {
        $keyFile === 'ed25519.b64' => DkimKit::ed25519(),
        $object => Dkim::rsa('example.com', 's', \openssl_pkey_get_private(DkimKit::fixture($keyFile))),
        default => DkimKit::rsa($keyFile),
    };
    $everything = $dumps($dkim);
    foreach ($needles($keyFile) as $needle) {
        Assert::notContains($needle, $everything);
    }
    Assert::same('[redacted]', $dkim->__debugInfo()['key']);
    Assert::same(['algorithm', 'domain', 'selector', 'warnings'], \array_keys(\json_decode(\json_encode($dkim), true)), 'json_encode shows the public fields only');
});

test('Secrecy: serialize() gives the placeholder; unserialize() gives a POISONED signer (§8.4)', function (): void {
    $dkim = DkimKit::rsa();
    $serialized = \serialize($dkim);
    Assert::same('O:12:"Tehsmtp\Dkim":1:{s:4:"dkim";s:36:"d=example.com; s=rsa; [key redacted]";}', $serialized);
    $poisoned = \unserialize($serialized);
    Assert::instanceOf(Dkim::class, $poisoned);
    foreach ([
        'signTemplate' => fn () => $poisoned->signTemplate("From: a@example.com\r\n", 'DKIM-Signature: v=1; a=rsa-sha256; h=from; b='),
        'dnsName' => fn () => $poisoned->dnsName(),
        'dnsValue' => fn () => $poisoned->dnsValue(),
        'dnsRecord' => fn () => $poisoned->dnsRecord(),
        'misalignment' => fn () => $poisoned->misalignment('example.com'),
    ] as $method => $call) {
        Assert::throws(UsageException::class, $call, null, 'unserialized');
    }
    Assert::same(['', '', '', []], [$poisoned->algorithm, $poisoned->domain, $poisoned->selector, $poisoned->warnings]);
    Assert::same('[none: unserialized]', $poisoned->__debugInfo()['key']);
    Assert::same('O:12:"Tehsmtp\Dkim":1:{s:4:"dkim";s:22:"d=; s=; [key redacted]";}', \serialize($poisoned));
    Assert::same('v=DKIM1; k=rsa; p=', \substr($dkim->dnsValue(), 0, 18), 'the original still works');
});

test('Secrecy: a poisoned signer refuses signRendered() before touching the message', function (): void {
    if (!\class_exists(Rendered::class)) {
        skip('Rendered (src/Message.php) is not there yet');
    }
    $poisoned = \unserialize(\serialize(DkimKit::rsa()));
    $rendered = (new \ReflectionClass(Rendered::class))->newInstanceWithoutConstructor();
    Assert::throws(UsageException::class, fn () => $poisoned->signRendered($rendered, DkimKit::TIME), null, 'unserialized');
});

test('Secrecy: crafted serialized data cannot set a key or any property', function (): void {
    $class = 'Tehsmtp\Dkim';
    $private = static fn (string $name): string => "\0{$class}\0{$name}";
    $fields = [
        'dkim' => 'x=y',
        'domain' => 'evil.example',
        $private('selfVerify') => false,
        $private('poisoned') => false,
        $private('publicKey') => 'forged',
        $private('headers') => ['to'],
    ];
    $data = '';
    foreach ($fields as $name => $value) {
        $data .= \serialize($name) . \serialize($value);
    }
    $dkim = \unserialize('O:' . \strlen($class) . ':"' . $class . '":' . \count($fields) . ':{' . $data . '}');
    Assert::instanceOf(Dkim::class, $dkim);
    Assert::same('', $dkim->domain);
    $info = $dkim->__debugInfo();
    Assert::same([true, '[none: unserialized]', []], [$info['selfVerify'], $info['key'], $info['headers']], 'the property defaults, poisoned');
    Assert::same('', DkimKit::bound($dkim, fn (): string => $this->publicKey));
    Assert::throws(UsageException::class, fn () => $dkim->dnsValue());
});

test('Secrecy: __unserialize() on a live signer poisons it and wipes its Ed25519 key', function (): void {
    $dkim = DkimKit::ed25519();
    $key = DkimKit::bound($dkim, fn (): Secret => $this->edKey);
    $dkim->__unserialize([]);
    Assert::same(0, $key->length(), 'the key is wiped');
    Assert::throws(UsageException::class, fn () => $dkim->dnsName());
    Assert::same('example.com', $dkim->domain, 'readonly fields keep their values');
});

test('Secrecy: the destructor wipes the Ed25519 key; a clone has its own copy', function (): void {
    $dkim = DkimKit::ed25519();
    $clone = clone $dkim;
    $original = DkimKit::bound($dkim, fn (): Secret => $this->edKey);
    Assert::notSame($original, DkimKit::bound($clone, fn (): Secret => $this->edKey));
    unset($dkim);
    Assert::same(0, $original->length(), 'wiped when the signer went away');
    Assert::true(DkimVerifier::allValid(DkimKit::signed($clone, DkimKit::HEADERS, DkimKit::BODY), DkimKit::keys($clone)), 'the clone still signs');
});

test('Secrecy: a key given as a Secret is never wiped; key Secrets the factory made are', function (): void {
    $given = Secret::of(DkimKit::fixture('rsa2048.pem'));
    Dkim::rsa('example.com', 's', $given, Secret::of('unused'));
    Assert::same(DkimKit::fixture('rsa2048.pem'), $given->reveal());
    if (\extension_loaded('sodium')) {
        $seed = Secret::of(DkimKit::fixture('ed25519.seed'));
        $dkim = Dkim::ed25519('example.com', 's', $seed);
        Assert::same(DkimKit::fixture('ed25519.seed'), $seed->reveal());
        Assert::notSame($seed, DkimKit::bound($dkim, fn (): Secret => $this->edKey), 'the signer keeps its own Secret');
    }
});

dataset('Secrecy: a factory that throws leaves no key in its trace (scrub, then validate: V2)', [
    'rsa, PEM string, bad domain' => ['rsa2048.pem', 'rsa: bad domain'],
    'rsa, PEM Secret, bad selector' => ['rsa2048.pem', 'rsa: Secret, bad selector'],
    'rsa, encrypted, bad headers' => ['rsa2048-encrypted.pem', 'rsa: encrypted, bad headers'],
    'rsa, encrypted, wrong passphrase' => ['rsa2048-encrypted.pem', 'rsa: passphrase mismatch'],
    'rsa, key object of the wrong type' => ['ec-p256.pem', 'rsa: EC key object'],
    'rsa, 512-bit key object' => ['rsa512.pem', 'rsa: small key object'],
    'ed25519, base64 seed, bad domain' => ['ed25519.b64', 'ed25519: bad domain'],
    'ed25519, inconsistent 64-byte key' => ['ed25519.b64', 'ed25519: inconsistent'],
], function (string $keyFile, string $case) use ($needles, $as81, $ignoreArgs): void {
    if (\str_starts_with($case, 'ed25519')) {
        DkimKit::needSodium();
    }
    $key = DkimKit::fixture($keyFile);
    $saved = $ignoreArgs('0');
    try {
        $e = match ($case) {
            'rsa: bad domain' => Assert::throws(ConfigException::class, fn () => Dkim::rsa('bad domain', 's', $key)),
            'rsa: Secret, bad selector' => Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's_1', Secret::of($key))),
            'rsa: encrypted, bad headers' => Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', $key, DkimKit::PASSPHRASE, headers: ['to'])),
            'rsa: passphrase mismatch' => Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', $key, 'wrong passphrase')),
            'rsa: EC key object', 'rsa: small key object' => Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', \openssl_pkey_get_private($key))),
            'ed25519: bad domain' => Assert::throws(ConfigException::class, fn () => Dkim::ed25519('bad domain', 's', $key)),
            'ed25519: inconsistent' => Assert::throws(ConfigException::class, fn () => Dkim::ed25519('example.com', 's', \str_repeat("\x01", 64))),
        };
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    $trace = $as81($e->getTrace());
    $frames = \array_values(\array_filter($trace, static fn (array $f): bool => ($f['class'] ?? '') === Dkim::class
        && \in_array($f['function'], ['rsa', 'ed25519'], true)));
    Assert::count(1, $frames, 'the factory frame is in the trace');
    Assert::same(null, $frames[0]['args'][2], 'the key parameter was emptied before anything could throw');
    if ($frames[0]['function'] === 'rsa' && \count($frames[0]['args']) > 3) {
        Assert::same(null, $frames[0]['args'][3], 'so was the passphrase');
    }
    $serialized = \serialize($trace);   // every argument is serialisable: no Closure, key object or resource (V7)
    $everything = \print_r($trace, true) . \var_export($trace, true) . $e->getTraceAsString() . $e->getMessage() . $serialized;
    foreach ($needles($keyFile) as $needle) {
        Assert::notContains($needle, $everything);
    }
    Assert::notContains(DkimKit::PASSPHRASE, $everything);
    Assert::notContains('wrong passphrase', $everything);
    Assert::same(null, $e->getPrevious());
});

test('Secrecy: the factories\' scrub holds under opcache too (settype() survives the optimiser)', function (): void {
    $script = <<<'PHP'
        <?php
        declare(strict_types=1);
        require getenv('TEHSMTP_LIB');
        ini_set('zend.exception_ignore_args', '0');
        [, $pemFile, $seedFile] = $argv;
        $pem = file_get_contents($pemFile);
        $seed = file_get_contents($seedFile);
        $calls = ['rsa' => static fn () => Tehsmtp\Dkim::rsa('bad domain', 's', $pem, 'passphrase-4f1c')];
        if (extension_loaded('sodium')) {
            $calls['ed25519'] = static fn () => Tehsmtp\Dkim::ed25519('bad domain', 's', $seed);
        }
        $result = [];
        foreach ($calls as $name => $call) {
            try {
                $call();
                $result[$name] = 'no exception';
            } catch (Tehsmtp\ConfigException $e) {
                $trace = $e->getTrace();
                foreach ($trace as $i => $frame) {   // unwrap PHP 8.2+'s SensitiveParameterValue, as 8.1 records it
                    foreach ($frame['args'] ?? [] as $j => $arg) {
                        if (is_object($arg) && get_class($arg) === 'SensitiveParameterValue') {
                            $trace[$i]['args'][$j] = $arg->getValue();
                        }
                    }
                }
                $frame = array_values(array_filter($trace, static fn (array $f): bool => ($f['class'] ?? '') === 'Tehsmtp\Dkim'
                    && $f['function'] === $name))[0];
                $dump = print_r($trace, true);
                $result[$name] = ['key' => $frame['args'][2], 'leak' => str_contains($dump, explode("\n", $pem)[1])
                    || str_contains($dump, $seed) || str_contains($dump, 'passphrase-4f1c')];
            }
        }
        $status = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
        $result['opcache'] = is_array($status) && !empty($status['opcache_enabled']);
        echo json_encode($result);
        PHP;
    $flags = Child::opcacheFlags() ?? skip('Zend OPcache cannot be enabled in a child process here');
    if (\extension_loaded('sodium')) {
        $flags[] = 'extension=sodium';
    }
    $run = Child::run($script, $flags, [DkimKit::path('rsa2048.pem'), DkimKit::path('ed25519.b64')]);
    Assert::same('', $run['stderr'], Child::describe($run));
    $clean = ['key' => null, 'leak' => false];
    Assert::same(['rsa' => $clean, ...(\extension_loaded('sodium') ? ['ed25519' => $clean] : []), 'opcache' => true], \json_decode($run['stdout'], true));
});

test('Secrecy: serialize($e) of a factory ConfigException succeeds with trace arguments recorded (§8.4, §9.4)', function () use ($ignoreArgs): void {
    if (\PHP_VERSION_ID >= 80200 && !\method_exists(ConfigException::class, '__serialize')) {
        skip('PHP 8.2+ records #[\SensitiveParameter] arguments as unserialisable SensitiveParameterValue objects;'
            . ' this needs ConfigException::__serialize() to replace them (requested from the core track)');
    }
    $pem = DkimKit::fixture('rsa2048.pem');
    $ec = DkimKit::fixture('ec-p256.pem');
    $saved = $ignoreArgs('0');
    try {
        $thrown = [
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('bad domain', 's', $pem)),
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', \openssl_pkey_get_private($ec))),
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', DkimKit::fixture('rsa2048-encrypted.pem'), 'wrong passphrase')),
        ];
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    foreach ($thrown as $i => $e) {
        $copy = \unserialize(\serialize($e));
        Assert::instanceOf(ConfigException::class, $copy, "case {$i}");
        Assert::same($e->getMessage(), $copy->getMessage());
        Assert::notContains(\explode("\n", $pem)[1], \print_r($copy->getTrace(), true));
    }
});

test('Secrecy: with zend.exception_ignore_args=1, serialize($e) succeeds for factory ConfigExceptions, key objects included (V7)', function () use ($ignoreArgs): void {
    $pem = DkimKit::fixture('rsa2048.pem');
    $ec = DkimKit::fixture('ec-p256.pem');
    $saved = $ignoreArgs('1');
    try {
        $thrown = [
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('bad domain', 's', $pem)),
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', \openssl_pkey_get_private($ec))),
            Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', DkimKit::fixture('rsa2048-encrypted.pem'), 'wrong passphrase')),
        ];
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    foreach ($thrown as $i => $e) {
        Assert::instanceOf(ConfigException::class, \unserialize(\serialize($e)), "case {$i}");
    }
});

test('Secrecy: a Throwable where key material is an argument is replaced by a fresh exception with only its message (§8.4)', function () use ($ignoreArgs, $needles, $as81): void {
    $poisonedPassphrase = \unserialize(\serialize(Secret::of('x')));   // its reveal() throws inside the Guard frame
    $pem = DkimKit::fixture('rsa2048.pem');
    $saved = $ignoreArgs('0');
    try {
        $e = Assert::throws(UsageException::class, fn () => Dkim::rsa('example.com', 's', $pem, $poisonedPassphrase), null,
            'this Secret was unserialized');
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
    Assert::same(null, $e->getPrevious(), 'the original Throwable, whose trace passed through the loading call, is dropped');
    Assert::same(Dkim::class, $e->getTrace()[0]['class'], 'created in the loader, not inside the Guard frame');
    $everything = \print_r($as81($e->getTrace()), true) . $e->getTraceAsString();
    foreach ($needles('rsa2048.pem') as $needle) {
        Assert::notContains($needle, $everything);
    }
});

test('Secrecy: an unserialized Secret as the key is misuse (UsageException, §8.1)', function (): void {
    $poisoned = \unserialize(\serialize(Secret::of(DkimKit::fixture('rsa2048.pem'))));
    Assert::throws(UsageException::class, fn () => Dkim::rsa('example.com', 's', $poisoned), null, 'unserialized');
    if (\extension_loaded('sodium')) {
        Assert::throws(UsageException::class, fn () => Dkim::ed25519('example.com', 's', $poisoned), null, 'unserialized');
    }
});

test('Secrecy: exception messages never quote key material', function () use ($needles): void {
    $pem = DkimKit::fixture('rsa2048.pem');
    $garbled = \str_replace('-----BEGIN PRIVATE KEY-----', 'BEGIN', $pem);   // neither PEM nor DER
    $corrupt = \str_replace('MII', 'M!!', $pem);                               // PEM that OpenSSL refuses
    foreach ([$garbled, $corrupt] as $key) {
        $e = Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 's', $key));
        foreach ($needles('rsa2048.pem') as $needle) {
            Assert::notContains($needle, $e->getMessage());
        }
    }
});
