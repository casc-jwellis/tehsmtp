<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\IoEvent;
use Tehsmtp\Outcome;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Tls;

$cases = static fn (string $enum): array => \array_map(
    static fn (\UnitEnum $c): string => $c instanceof \BackedEnum ? "{$c->name}={$c->value}" : $c->name,
    $enum::cases(),
);

test('Tls: the four modes and their default ports (§2.2, §4.1)', function () use ($cases): void {
    Assert::same(['None=none', 'StartTls=starttls', 'Opportunistic=opportunistic', 'Implicit=implicit'], $cases(Tls::class));
    Assert::same(25, Tls::None->defaultPort());
    Assert::same(587, Tls::StartTls->defaultPort());
    Assert::same(25, Tls::Opportunistic->defaultPort());
    Assert::same(465, Tls::Implicit->defaultPort());
});

test('the pure enums have exactly the cases of §2.2', function () use ($cases): void {
    Assert::same(['Never', 'LoopbackOnly', 'DangerouslyAllowAny'], $cases(PlaintextAuth::class));
    Assert::same(['Success', 'Transient', 'Permanent', 'Unknown'], $cases(Outcome::class));
    Assert::same(['Timeout', 'Eof', 'Error'], $cases(IoEvent::class));
    Assert::same(['Connect', 'Timeout', 'ConnectionLost', 'Tls', 'TlsVerify', 'Injection', 'Protocol', 'Rejected',
        'Recipients', 'Auth', 'Capability', 'TooLarge', 'Local'], $cases(Reason::class));
    Assert::same(['Disconnected', 'Connecting', 'TlsHandshake', 'AwaitGreeting', 'Greeted', 'Ready', 'StartTlsSent',
        'NeedEhlo', 'AuthInProgress', 'InTransaction', 'AwaitData', 'Streaming', 'AwaitFinal', 'Quitting', 'Closed',
        'Broken'], $cases(State::class));
    Assert::contains('@internal', (string) (new \ReflectionEnum(State::class))->getDocComment());
});

test('the backed enums have exactly the cases and values of §2.2', function () use ($cases): void {
    Assert::same(['XOAuth2=XOAUTH2', 'Plain=PLAIN', 'Login=LOGIN'], $cases(AuthMethod::class));
    Assert::same(['Session=session', 'Transaction=transaction', 'Recipient=recipient'], $cases(Scope::class));
    Assert::same(['Prepare=prepare', 'Connect=connect', 'Tls=tls', 'Greeting=greeting', 'Ehlo=ehlo', 'Helo=helo',
        'StartTls=starttls', 'Auth=auth', 'Mail=mail', 'Rcpt=rcpt', 'Data=data', 'Body=body', 'Final=final',
        'Rset=rset', 'Quit=quit', 'Idle=idle'], $cases(Stage::class));
    Assert::same(Stage::StartTls, Stage::from('starttls'));
    Assert::same(null, AuthMethod::tryFrom('plain'), 'values are case-sensitive');
});

/** "name(type $param, ...): return" for every method an interface declares itself, in declaration order. */
$signatures = static function (string $interface): array {
    $out = [];
    foreach ((new \ReflectionClass($interface))->getMethods() as $m) {
        if ($m->getDeclaringClass()->getName() !== $interface) {
            continue;   // inherited, e.g. Throwable's methods
        }
        $params = \array_map(static fn (\ReflectionParameter $p): string => $p->getType() . ' $' . $p->getName(), $m->getParameters());
        $out[] = $m->getName() . '(' . \implode(', ', $params) . '): ' . $m->getReturnType();
    }
    return $out;
};

test('the interfaces have exactly the signatures of §2.2', function () use ($signatures): void {
    Assert::same(['now(): DateTimeImmutable', 'monotonic(): float'], $signatures(\Tehsmtp\Clock::class));
    Assert::same(['bytes(int $length): string'], $signatures(\Tehsmtp\RandomSource::class));
    Assert::same([
        'readSome(int $max, float $timeout): Tehsmtp\IoEvent|string',
        'writeSome(string $bytes, float $timeout): Tehsmtp\IoEvent|int',
        'enableTls(array $context, int $cryptoMethod): array',
        'unreadBytes(): int',
        'pollReadable(): bool',
        'localName(): ?string',
        'peerName(): ?string',
        'lastWarnings(): array',
        'lastDeprecations(): array',
        'close(): void',
    ], $signatures(\Tehsmtp\ByteStream::class));
    Assert::same(['connect(string $address, int $port, float $timeout, ?string $bindTo): Tehsmtp\ByteStream'],
        $signatures(\Tehsmtp\Connector::class));
    Assert::same([], $signatures(\Tehsmtp\TehsmtpException::class));
});
