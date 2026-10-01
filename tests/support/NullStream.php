<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\IoEvent;

/**
 * A ByteStream where nothing happens: reads time out, writes fail, nothing is buffered or readable.
 * Tests extend it with an anonymous class to override the one or two methods a case needs
 * (partial writes, a contract violation, unreadBytes() = -1, ...), where a ScriptedStream cannot
 * express the behaviour.
 */
class NullStream implements ByteStream
{
    public function readSome(int $max, float $timeout): string|IoEvent
    {
        return IoEvent::Timeout;
    }

    public function writeSome(#[\SensitiveParameter] string $bytes, float $timeout): int|IoEvent
    {
        return IoEvent::Error;
    }

    public function enableTls(array $context, int $cryptoMethod): array
    {
        return ['ok' => false, 'timedOut' => false, 'info' => null, 'peer' => null, 'chain' => []];
    }

    public function unreadBytes(): int
    {
        return 0;
    }

    public function pollReadable(): bool
    {
        return false;
    }

    public function localName(): ?string
    {
        return null;
    }

    public function peerName(): ?string
    {
        return null;
    }

    public function lastWarnings(): array
    {
        return [];
    }

    public function lastDeprecations(): array
    {
        return [];
    }

    public function close(): void
    {
    }
}
