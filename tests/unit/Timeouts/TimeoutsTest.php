<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Timeouts;

$fields = ['connect', 'greeting', 'command', 'data', 'block', 'final', 'quit', 'bodyTotal', 'idleProbe', 'maxIdle'];

$values = static fn (Timeouts $t): array => [
    'connect' => $t->connect, 'greeting' => $t->greeting, 'command' => $t->command, 'data' => $t->data,
    'block' => $t->block, 'final' => $t->final, 'quit' => $t->quit, 'bodyTotal' => $t->bodyTotal,
    'idleProbe' => $t->idleProbe, 'maxIdle' => $t->maxIdle,
];

test('new Timeouts() has the RFC 5321 defaults of §3.10', function () use ($values): void {
    Assert::same([
        'connect' => 30.0, 'greeting' => 300.0, 'command' => 300.0, 'data' => 120.0, 'block' => 180.0,
        'final' => 600.0, 'quit' => 10.0, 'bodyTotal' => null, 'idleProbe' => 30.0, 'maxIdle' => 240.0,
    ], $values(new Timeouts()));
});

test('Timeouts::interactive() is 10/30/30/30/60/120/5 and keeps the idle defaults', function () use ($values): void {
    Assert::same([
        'connect' => 10.0, 'greeting' => 30.0, 'command' => 30.0, 'data' => 30.0, 'block' => 60.0,
        'final' => 120.0, 'quit' => 5.0, 'bodyTotal' => null, 'idleProbe' => 30.0, 'maxIdle' => 240.0,
    ], $values(Timeouts::interactive()));
});

test('Timeouts::interactive() documents the duplicate-delivery risk of its short final timeout', function (): void {
    $doc = (string) (new \ReflectionMethod(Timeouts::class, 'interactive'))->getDocComment();
    Assert::contains('duplicate', $doc);
    Assert::contains('P13', $doc);
});

test('Timeouts accepts integers and small positive values, and a bodyTotal', function (): void {
    $t = new Timeouts(connect: 5, quit: 0.001, bodyTotal: 3600);
    Assert::same(5.0, $t->connect);
    Assert::same(0.001, $t->quit);
    Assert::same(3600.0, $t->bodyTotal);
});

foreach ($fields as $field) {
    dataset("Timeouts rejects a {$field} that is not positive and finite", [
        'zero' => [0.0], 'negative' => [-1.0], 'NAN' => [\NAN], 'INF' => [\INF], '-INF' => [-\INF],
    ], function (float $bad) use ($field): void {
        $e = Assert::throws(ConfigException::class, fn () => new Timeouts(...[$field => $bad]), null, "Timeouts: {$field} must be");
        Assert::same(null, $e->extension);
    });
}

test('Timeouts properties are readonly', function (): void {
    $t = new Timeouts();
    Assert::throws(\Error::class, function () use ($t): void {
        $t->connect = 1.0;
    }, null, 'readonly');
});
