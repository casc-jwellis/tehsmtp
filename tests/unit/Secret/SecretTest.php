<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Secret;
use Tehsmtp\UsageException;

dataset('Secret::of keeps the exact bytes', [
    'empty' => [''],
    'ASCII' => ['hunter2'],
    'binary with NUL' => ["\0pa\xFFss\0"],
    'UTF-8' => ['pässwörd €'],
    'long' => [\str_repeat('k', 4096)],
], function (string $value): void {
    $secret = Secret::of($value);
    Assert::same($value, $secret->reveal());
    Assert::same(\strlen($value), $secret->length());
    Assert::same(['secret' => '[redacted ' . \strlen($value) . ' bytes]'], $secret->__debugInfo());
});

test('Secret::wrap: null stays null, a Secret is returned as is, a string is wrapped', function (): void {
    Assert::same(null, Secret::wrap(null));
    $secret = Secret::of('x');
    Assert::same($secret, Secret::wrap($secret));
    $wrapped = Secret::wrap('hunter2');
    Assert::instanceOf(Secret::class, $wrapped);
    Assert::same('hunter2', $wrapped->reveal());
});

test('Secret::wipe clears the value, is idempotent, and never changes the caller\'s string', function (): void {
    $original = 'pw-' . \bin2hex(\random_bytes(8));   // not interned
    $copy = $original;
    $secret = Secret::of($copy);
    $secret->wipe();
    Assert::same('', $secret->reveal());
    Assert::same(0, $secret->length());
    Assert::same(['secret' => '[redacted 0 bytes]'], $secret->__debugInfo());
    $secret->wipe();
    Assert::same('', $secret->reveal());
    Assert::same($original, $copy, 'the caller still holds its own string');
    Assert::same(\extension_loaded('sodium') ? 'sodium' : 'overwrite', \function_exists('sodium_memzero') ? 'sodium' : 'overwrite');
});

test('Secret::wipe works on a value only the Secret holds', function (): void {
    $secret = Secret::of(\str_repeat('z', 3) . \bin2hex(\random_bytes(4)));   // a temporary: nothing else refers to it
    $secret->wipe();
    Assert::same('', $secret->reveal());
});

test('a cloned Secret is independent: wiping one copy leaves the other', function (): void {
    $a = Secret::of('shared-value');
    $b = clone $a;
    $b->wipe();
    Assert::same('shared-value', $a->reveal());
    Assert::same('', $b->reveal());
});

test('Secret serialises to a placeholder and unserialises POISONED', function (): void {
    $secret = Secret::of('hunter2');
    $serialized = \serialize($secret);
    Assert::same('O:14:"Tehsmtp\Secret":1:{s:6:"secret";s:10:"[redacted]";}', $serialized);
    $poisoned = \unserialize($serialized);
    Assert::instanceOf(Secret::class, $poisoned);
    Assert::throws(UsageException::class, fn () => $poisoned->reveal(), null, 'unserialized');
    Assert::same(0, $poisoned->length());
    Assert::same(['secret' => '[redacted 0 bytes]'], $poisoned->__debugInfo());
    $poisoned->wipe();
    Assert::same($serialized, \serialize($poisoned));
    Assert::same('hunter2', $secret->reveal(), 'the original is untouched');
});

test('__unserialize on a live Secret poisons it (and clears its value)', function (): void {
    $secret = Secret::of('hunter2');
    $secret->__unserialize([]);
    Assert::throws(UsageException::class, fn () => $secret->reveal());
    Assert::same(0, $secret->length());
});

test('a Secret cannot be cast to string, has no public state and no public constructor', function (): void {
    $secret = Secret::of('hunter2');
    Assert::throws(\Error::class, fn () => (string) $secret, null, 'could not be converted to string');
    Assert::false(\method_exists($secret, '__toString'));
    Assert::same([], \get_object_vars($secret));
    Assert::throws(\Error::class, fn () => new Secret());
    $class = new \ReflectionClass(Secret::class);
    Assert::true($class->isFinal());
    Assert::same([], $class->getProperties(\ReflectionProperty::IS_PUBLIC | \ReflectionProperty::IS_STATIC));
});

test('Secret keeps #[\SensitiveParameter] on every parameter that receives the raw value', function (): void {
    $sensitive = static function (\ReflectionFunctionAbstract $f, string $param): bool {
        foreach ($f->getParameters() as $p) {
            if ($p->getName() === $param) {
                return $p->getAttributes('SensitiveParameter') !== [];
            }
        }
        return false;
    };
    Assert::true($sensitive(new \ReflectionMethod(Secret::class, 'of'), 'value'));
    Assert::true($sensitive(new \ReflectionMethod(Secret::class, 'wrap'), 'value'));
    Assert::true($sensitive(new \ReflectionMethod(Secret::class, 'seal'), 'value'));
    Assert::true($sensitive(new \ReflectionMethod(\Tehsmtp\ByteStream::class, 'writeSome'), 'bytes'));
});
