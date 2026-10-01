<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Capabilities;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/*
 * Capabilities (§3.4): the EHLO model of one connection and one TLS epoch. SIZE edge values are in
 * tests/vectors/Rfc1870Test.php, LIMITS in Rfc9422Test.php, whole EHLO replies read through Wire in
 * Rfc5321Test.php.
 */

$ehlo = static fn (string ...$lines): array => $lines;

test('fromEhlo parses keywords and parameters, upper-cased, in the server\'s order', function () use ($ehlo): void {
    $caps = Capabilities::fromEhlo($ehlo('mx.test Hello client.test [192.0.2.1]', 'pipelining', 'SIZE 35882577',
        '8BITMIME', 'Enhancedstatuscodes', 'DSN', 'smtputf8', 'CHUNKING', 'X-Vendor-Thing a b'), 3, false);
    Assert::same(3, $caps->epoch());
    Assert::false($caps->viaHelo());
    Assert::false($caps->tls());
    Assert::same('mx.test Hello client.test [192.0.2.1]', $caps->server());
    foreach (['PIPELINING', 'pipelining', 'Size', '8BITMIME', 'ENHANCEDSTATUSCODES', 'DSN', 'SMTPUTF8', 'CHUNKING', 'X-VENDOR-THING'] as $k) {
        Assert::true($caps->has($k), $k);
    }
    Assert::false($caps->has('STARTTLS'));
    Assert::false($caps->has('AUTH'));
    Assert::same(['35882577'], $caps->params('size'));
    Assert::same([], $caps->params('PIPELINING'));
    Assert::same(['a', 'b'], $caps->params('X-VENDOR-THING'), 'unknown keywords are kept (and never used)');
    Assert::same(null, $caps->params('AUTH'));
    Assert::same(35882577, $caps->sizeLimit());
    Assert::same(['PIPELINING', 'SIZE', '8BITMIME', 'ENHANCEDSTATUSCODES', 'DSN', 'SMTPUTF8', 'CHUNKING', 'X-VENDOR-THING'],
        \array_keys($caps->toArray()['keywords']));
});

test('a single-line EHLO reply offers no extensions (research item 26)', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test'], 0, false);
    Assert::same([], $caps->toArray()['keywords']);
    Assert::same('mx.test', $caps->server());
    Assert::same([], $caps->authMechanisms());
    Assert::same(null, $caps->sizeLimit());
});

test('line 1 is never a keyword, and it is sanitised display text only', function () use ($ehlo): void {
    $caps = Capabilities::fromEhlo($ehlo("STARTTLS \x1B[2J evil", 'SIZE 10'), 0, false);
    Assert::false($caps->has('STARTTLS'), 'the domain line never advertises anything');
    Assert::same('STARTTLS \x1B[2J evil', $caps->server());
    Assert::same(255, \strlen(Capabilities::fromEhlo([\str_repeat('d', 400)], 0, false)->server()));
});

dataset('a keyword that is not (ALPHA / DIGIT) *(ALPHA / DIGIT / "-") is ignored', [
    'leading hyphen' => '-PIPELINING',
    'underscore' => 'X_FOO',
    'dot' => 'SIZE.1',
    'colon' => 'AUTH:PLAIN',
    'non-ASCII' => "PIPELIN\xC3\x89NG",
    'control' => "PIPE\x01LINING",
    'TAB inside' => "SIZE\t100",
], function (string $line): void {
    $caps = Capabilities::fromEhlo(['mx.test', $line, 'DSN'], 0, false);
    Assert::same(['DSN'], \array_keys($caps->toArray()['keywords']));
});

test('parameters outside %d33-126 are dropped; the keyword stays', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', "X-FOO ok bad\x7F \xC3\xA9 also-ok", 'DSN'], 0, false);
    Assert::same(['ok', 'also-ok'], $caps->params('X-FOO'));
});

test('extra spaces between tokens are tolerated; empty lines are skipped', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', '  SIZE   1000  ', '', '   ', 'PIPELINING '], 0, false);
    Assert::same(['1000'], $caps->params('SIZE'));
    Assert::true($caps->has('PIPELINING'));
});

test('AUTH lines, the legacy AUTH= line and duplicates are merged and de-duplicated (research item 28)', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', 'AUTH login PLAIN', 'AUTH=LOGIN CRAM-MD5', 'auth plain XOAUTH2', 'AUTH='], 0, true);
    Assert::same(['LOGIN', 'PLAIN', 'CRAM-MD5', 'XOAUTH2'], $caps->authMechanisms());
    Assert::true($caps->has('AUTH'));
    Assert::same($caps->authMechanisms(), $caps->params('AUTH'));
});

test('the legacy AUTH= line alone advertises AUTH', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', 'AUTH=PLAIN LOGIN'], 0, true);
    Assert::same(['PLAIN', 'LOGIN'], $caps->authMechanisms());
});

test('AUTH mechanism names outside the SASL grammar are dropped (RFC 4422 §3.1)', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', 'AUTH PLAIN L=GIN ' . \str_repeat('A', 21) . ' SCRAM-SHA-256 GS2_KRB5'], 0, true);
    Assert::same(['PLAIN', 'SCRAM-SHA-256', 'GS2_KRB5'], $caps->authMechanisms());
});

test('duplicate keyword lines merge their parameters', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', 'X-A 1 2', 'x-a 2 3', 'SIZE 100', 'SIZE 200'], 0, false);
    Assert::same(['1', '2', '3'], $caps->params('X-A'));
    Assert::same(100, $caps->sizeLimit(), 'the first SIZE value decides');
});

test('STARTTLS is dropped when the capabilities were learned under TLS (§3.4)', function (): void {
    Assert::true(Capabilities::fromEhlo(['mx.test', 'STARTTLS'], 0, false)->has('STARTTLS'));
    $underTls = Capabilities::fromEhlo(['mx.test', 'STARTTLS', 'AUTH PLAIN'], 1, true);
    Assert::false($underTls->has('STARTTLS'));
    Assert::same(['AUTH'], \array_keys($underTls->toArray()['keywords']));
    Assert::true($underTls->tls());
});

test('none() is the HELO fallback: no extensions (§3.3)', function (): void {
    $caps = Capabilities::none(2, true);
    Assert::true($caps->viaHelo());
    Assert::same(2, $caps->epoch());
    Assert::true($caps->tls());
    Assert::false($caps->has('PIPELINING'));
    Assert::same([], $caps->authMechanisms());
    Assert::same(null, $caps->sizeLimit());
    Assert::same(null, $caps->rcptMax());
    Assert::same(null, $caps->mailMax());
    Assert::same('', $caps->server());
});

test('toArray has the documented shape', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test hi', 'SIZE 0', 'AUTH PLAIN', 'LIMITS RCPTMAX=5 MAILMAX=7'], 4, true);
    Assert::same([
        'epoch' => 4,
        'tls' => true,
        'viaHelo' => false,
        'server' => 'mx.test hi',
        'keywords' => ['SIZE' => ['0'], 'AUTH' => ['PLAIN'], 'LIMITS' => ['RCPTMAX=5', 'MAILMAX=7']],
        'auth' => ['PLAIN'],
        'size' => 0,
        'rcptMax' => 5,
        'mailMax' => 7,
    ], $caps->toArray());
});

test('more than 256 lines is a Protocol error (§3.4)', function (): void {
    $lines = \array_merge(['mx.test'], \array_map(static fn (int $i): string => "X-K{$i}", \range(1, 255)));
    Assert::count(255, Capabilities::fromEhlo($lines, 0, false)->toArray()['keywords'], '256 lines are accepted');
    $lines[] = 'X-ONE-TOO-MANY';
    $e = Assert::throws(SmtpException::class, fn () => Capabilities::fromEhlo($lines, 0, false), Reason::Protocol);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::same(Stage::Ehlo, $e->stage);
    Assert::same(Scope::Session, $e->scope);
});

test('more than 64 KiB is a Protocol error (§3.4)', function (): void {
    $lines = ['mx.test'];
    for ($i = 0; $i < 20; $i++) {
        $lines[] = 'X-BIG ' . \str_repeat('p', 3300);
    }
    Assert::throws(SmtpException::class, fn () => Capabilities::fromEhlo($lines, 0, false), Reason::Protocol);
});

test('Capabilities survive serialize() (they hold only scalars)', function (): void {
    $caps = Capabilities::fromEhlo(['mx.test', 'SIZE 10', 'AUTH PLAIN'], 1, true);
    $copy = \unserialize(\serialize($caps));
    Assert::same($caps->toArray(), $copy->toArray());
});
