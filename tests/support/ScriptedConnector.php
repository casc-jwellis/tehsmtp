<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\Connector;

/**
 * A Connector that hands out one scripted connection per connect() (§9.3), for reconnect and
 * stale-session tests. Each entry is a ScriptedStream, a script for one (built with the shared
 * clock), or a Throwable that connect() throws (e.g. an SmtpException(Connect)). A connect() after
 * the last entry fails the test.
 */
final class ScriptedConnector implements Connector
{
    private FixedClock $clock;

    /** @var list<ScriptedStream|string|array|\Throwable> */
    private array $queue;

    /** @var list<ScriptedStream> */
    private array $streams = [];

    /** @var list<array{address: string, port: int, timeout: float, bindTo: ?string}> */
    private array $calls = [];

    /** @param list<ScriptedStream|string|list<string>|\Throwable> $scripts */
    public function __construct(array $scripts, ?FixedClock $clock = null)
    {
        $this->queue = \array_values($scripts);
        $this->clock = $clock ?? new FixedClock();
    }

    public function connect(string $address, int $port, float $timeout, ?string $bindTo): ByteStream
    {
        $this->calls[] = ['address' => $address, 'port' => $port, 'timeout' => $timeout, 'bindTo' => $bindTo];
        if ($this->queue === []) {
            Assert::fail('ScriptedConnector: connect() #' . \count($this->calls) . " to {$address}:{$port}, but no script is left");
        }
        $next = \array_shift($this->queue);
        if ($next instanceof \Throwable) {
            throw $next;
        }
        $stream = $next instanceof ScriptedStream ? $next : new ScriptedStream($next, $this->clock);
        $this->streams[] = $stream;
        return $stream;
    }

    /** The clock shared by the scripts built here. */
    public function clock(): FixedClock
    {
        return $this->clock;
    }

    /** @return list<ScriptedStream> the streams handed out so far, in order */
    public function streams(): array
    {
        return $this->streams;
    }

    /** @return list<array{address: string, port: int, timeout: float, bindTo: ?string}> */
    public function calls(): array
    {
        return $this->calls;
    }

    /** Fails unless every entry was used and every stream handed out is done. */
    public function assertDone(): void
    {
        if ($this->queue !== []) {
            Assert::fail('ScriptedConnector: ' . \count($this->queue) . ' connection(s) were never opened');
        }
        foreach ($this->streams as $i => $stream) {
            try {
                $stream->assertDone();
            } catch (AssertionFailed $e) {
                Assert::fail("connection #{$i}: " . $e->getMessage());
            }
        }
    }
}
