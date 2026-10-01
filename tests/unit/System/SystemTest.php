<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Clock;
use Tehsmtp\Outcome;
use Tehsmtp\RandomSource;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\SystemClock;
use Tehsmtp\SystemRandom;

test('SystemClock::now is the current wall-clock time', function (): void {
    $clock = new SystemClock();
    Assert::instanceOf(Clock::class, $clock);
    $now = $clock->now();
    Assert::instanceOf(\DateTimeImmutable::class, $now);
    Assert::true(\abs($now->getTimestamp() - \time()) <= 5, 'within 5 s of time()');
});

test('SystemClock::monotonic is in seconds and never goes backwards', function (): void {
    $clock = new SystemClock();
    $previous = $clock->monotonic();
    for ($i = 0; $i < 1000; $i++) {
        $t = $clock->monotonic();
        Assert::true($t >= $previous, 'monotonic');
        $previous = $t;
    }
    $start = $clock->monotonic();
    $hr = \hrtime(true);
    \usleep(20000);
    $elapsed = $clock->monotonic() - $start;
    $hrElapsed = (\hrtime(true) - $hr) / 1e9;
    Assert::true($elapsed >= 0.015 && $elapsed < 5.0, "20 ms sleep measured as {$elapsed} s");
    Assert::true(\abs($elapsed - $hrElapsed) < 0.05, 'agrees with hrtime()');
});

test('SystemRandom::bytes returns exactly the bytes asked for, and different ones each time', function (): void {
    $random = new SystemRandom();
    Assert::instanceOf(RandomSource::class, $random);
    foreach ([1, 16, 57, 1000] as $n) {
        Assert::same($n, \strlen($random->bytes($n)));
    }
    Assert::notSame($random->bytes(16), $random->bytes(16));
    Assert::same('', $random->bytes(0));
    Assert::throws(\LogicException::class, fn () => $random->bytes(-1));
});

test('SystemRandom maps a random_bytes() failure to SmtpException(Local, Transient, Prepare, retrySafe)', function (): void {
    $failure = \Closure::bind(static fn (\Exception $e): SmtpException => self::failure($e), null, SystemRandom::class);
    $cause = new \Exception("Could not gather sufficient random data\r\n");
    $e = $failure($cause);
    Assert::same(Reason::Local, $e->reason);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Prepare, $e->stage);
    Assert::same(Scope::Transaction, $e->scope);
    Assert::true($e->retrySafe);
    Assert::false($e->connectionUsable);
    Assert::same(null, $e->command);
    Assert::same($cause, $e->getPrevious());
    Assert::same('no random bytes available: Could not gather sufficient random data\x0D\x0A', $e->getMessage());
});
