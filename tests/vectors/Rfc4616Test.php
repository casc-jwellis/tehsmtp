<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Sasl;
use Tehsmtp\Secret;
use Tehsmtp\Wire;

/*
 * RFC 4616 (PLAIN): the message is [authzid] NUL authcid NUL passwd in UTF-8 (§2); tehsmtp always
 * sends an empty authzid (research item 108) and the caller's bytes (no SASLprep, D15).
 */

test('RFC 4616 §4: "\0tim\0tanstaaftanstaaf" is AHRpbQB0YW5zdGFhZnRhbnN0YWFm', function (): void {
    Assert::same('AHRpbQB0YW5zdGFhZnRhbnN0YWFm', Sasl::plain('tim', Secret::of('tanstaaftanstaaf'))->reveal());
});

test('RFC 4616 §2: always an empty authzid and exactly two NULs', function (): void {
    Prop::forAll(
        static fn (Prop $p): array => [$p->utf8(1, 20), $p->utf8(1, 40)],
        static function (array $case): bool {
            [$user, $password] = $case;
            $message = \base64_decode(Sasl::plain($user, Secret::of($password))->reveal(), true);
            return $message === "\0{$user}\0{$password}" && \substr_count($message, "\0") === 2;
        },
        100,
    );
});

test('RFC 4616 §2: UTF-8 is sent as given, without normalisation (D15)', function (): void {
    $nfd = "Jose\u{0301}";   // "José" with a combining accent: never composed to U+00E9
    Assert::same(\base64_encode("\0{$nfd}\0p\u{00E4}ss"), Sasl::plain($nfd, Secret::of("p\u{00E4}ss"))->reveal());
});

test('RFC 4616 §2: fields up to 255 octets are fine; longer ones warn long-plain-credential', function (): void {
    foreach ([255 => [], 256 => ['long-plain-credential']] as $length => $codes) {
        $password = \str_repeat('p', $length);
        $io = new ScriptedStream(['C: AUTH PLAIN', 'S: 334 ', 'C: ' . \base64_encode("\0u\0{$password}"), 'S: 235 ok'], new FixedClock());
        $warnings = (new Sasl(new Wire($io, $io->clock(), null), 30.0))->run(AuthMethod::Plain, 'u', Secret::of($password), 'never')['warnings'];
        Assert::same($codes, \array_map(static fn (string $w): string => \explode(':', $w)[0], $warnings), "{$length} octets");
    }
});
