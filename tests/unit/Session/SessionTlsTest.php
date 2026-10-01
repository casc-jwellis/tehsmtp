<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\State;

/*
 * TLS verification results (§4.3) on the implicit handshake: the handshake-failure mapping and
 * tlsDiagnostics, the pins (certificate or SPKI SHA-256, several for rotation), verifyPeer (after
 * the pins, before the greeting; refuse-only, D30), the verified flag and tlsInfo. The STARTTLS
 * variants (QUIT over TLS on a refusal) are in StartTlsTest.
 */

/** An implicit-TLS session whose handshake the script decides. @return array{\Tehsmtp\Session, ScriptedStream, \ArrayObject} */
$implicit = static function (array $script, array $options = []): array {
    [$s, $io, $log] = SessionHarness::session($script, $options);
    if (isset($options['certs'])) {
        $io->setPeer($options['certs'][0], $options['certs'][1] ?? []);
    }
    return [$s, $io, $log];
};

$openImplicit = static fn (\Tehsmtp\Session $s, array $ssl = SessionHarness::VERIFIED): \Tehsmtp\Reply
    => SessionHarness::open($s, ['implicit' => true, 'ssl' => $ssl, 'crypto' => 97, 'port' => 465]);

dataset('handshake failure: classified by warning text; the socket is closed at once, nothing read or written (§4.3)', [
    'chain' => ['stream_socket_enable_crypto(): SSL operation failed with code 1. OpenSSL Error messages:'
        . ' error:0A000086:SSL routines::certificate verify failed', Reason::TlsVerify, Outcome::Permanent],
    'name' => ["stream_socket_enable_crypto(): Peer certificate CN=`other.test' did not match expected CN=`mx.test'",
        Reason::TlsVerify, Outcome::Permanent],
    'fingerprint' => ['stream_socket_enable_crypto(): peer_fingerprint match failure', Reason::TlsVerify, Outcome::Permanent],
    'plaintext server' => ['stream_socket_enable_crypto(): SSL operation failed with code 1. OpenSSL Error messages:'
        . ' error:0A00010B:SSL routines::wrong version number', Reason::Tls, Outcome::Transient],
    'anything else' => ['stream_socket_enable_crypto(): SSL: An existing connection was forcibly closed', Reason::Tls, Outcome::Transient],
], function (string $warning, Reason $reason, Outcome $outcome) use ($implicit, $openImplicit): void {
    [$s, $io] = $implicit(["!tls fail:{$warning}"]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), $reason);
    Assert::same($outcome, $e->outcome);
    Assert::same(Stage::Tls, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same(null, $e->command);
    Assert::same($outcome === Outcome::Transient, $e->retrySafe);
    Assert::same([\Tehsmtp\Text::sanitize($warning)], $e->details['phpWarnings']);
    Assert::same($reason === Reason::TlsVerify, isset($e->details['tlsDiagnostics']));
    Assert::same(\str_contains($warning, 'wrong version number'), isset($e->details['hint']));
    Assert::same([], $io->reads());
    Assert::same([], $io->writes());
    Assert::true($io->closed());
    Assert::same(State::Broken, $s->state());
    Assert::false($s->tls());
    Assert::same(\serialize($e), \serialize(\unserialize(\serialize($e))), 'serialisable');
});

test('handshake failure: a handshake timeout (V10) is Timeout, Transient, and names Timeouts->connect', function () use ($implicit, $openImplicit): void {
    [$s, $io] = $implicit(['!tls timeout'], ['timeouts' => new \Tehsmtp\Timeouts(connect: 12.5)]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::Timeout);
    Assert::contains('12.5 s', $e->getMessage());
    Assert::true($e->retrySafe);
    Assert::true($io->closed(), 'closed at once: the stream is non-blocking now (K3)');
});

test('handshake failure: the plaintext-server hint is for implicit TLS only', function () use ($implicit, $openImplicit): void {
    [$s] = $implicit(['!tls fail:wrong version number']);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::Tls);
    Assert::same('server answered in plaintext; did you mean Tls::StartTls?', $e->details['hint']);
});

test('tlsDiagnostics: the trust source and hints, strings and booleans only (§4.3)', function () use ($implicit, $openImplicit): void {
    [$s] = $implicit(['!tls fail:certificate verify failed']);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s, ['cafile' => 'C:/certs/dev-ca.pem'] + SessionHarness::VERIFIED),
        Reason::TlsVerify);
    $d = $e->details['tlsDiagnostics'];
    Assert::same(['caFile', 'caPath', 'openssl.cafile', 'openssl.capath', 'defaultCertFile', 'defaultCertFileExists', 'hints'], \array_keys($d));
    Assert::same('C:/certs/dev-ca.pem', $d['caFile']);
    Assert::same(null, $d['caPath']);
    Assert::contains('REPLACE the platform store', $d['hints'][0]);
    \array_walk_recursive($d, static function (mixed $v): void {
        Assert::true($v === null || \is_string($v) || \is_bool($v), 'display-safe scalar');
    });

    [$s] = $implicit(['!tls fail:certificate verify failed']);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::TlsVerify);
    Assert::contains('platform store', $e->details['tlsDiagnostics']['hints'][0]);
    Assert::same(null, $e->details['tlsDiagnostics']['caFile']);
});

test('verified: only with verify_peer and verify_peer_name true and self-signed not allowed (§4.3)', function () use ($implicit, $openImplicit): void {
    $contexts = [
        'verified' => [SessionHarness::VERIFIED, true],
        'Opportunistic / insecureSkipVerify' => [SessionHarness::UNVERIFIED, false],
        'no verify_peer_name' => [['verify_peer' => true], false],
        'verify options missing (PHP defaults are not trusted)' => [[], false],
        'self-signed allowed' => [['allow_self_signed' => true] + SessionHarness::VERIFIED, false],
        'a truthy string is not true' => [['verify_peer' => '1', 'verify_peer_name' => true], false],
    ];
    foreach ($contexts as $name => [$ssl, $verified]) {
        [$s, $io, $log] = $implicit(['!tls ok', 'S: 220 mx.test']);
        $openImplicit($s, $ssl);
        Assert::same($verified, $s->verified(), $name);
        Assert::same($verified, $s->tlsInfo()['verified'], $name);
        Assert::same('*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 ' . ($verified ? 'verified' : 'NOT VERIFIED'), $log[0], $name);
        $warnings = $s->takeWarnings();
        Assert::same($verified ? [] : ['tls-unauthenticated'], \array_map(static fn (string $w): string => \explode(':', $w)[0], $warnings), $name);
    }
});

test('tlsInfo: the Result->tls shape, with the captured certificate\'s SHA-256', function () use ($implicit, $openImplicit): void {
    [$leaf, $ca, $sha256] = SessionHarness::certificates();
    [$s, $io] = $implicit(['!tls ok', 'S: 220 mx.test'], ['certs' => [$leaf, [$leaf, $ca]]]);
    $io->setTlsInfo(['protocol' => 'TLSv1.2', 'cipher_name' => 'ECDHE-ECDSA-AES256-GCM-SHA384']);
    $openImplicit($s);
    Assert::same(['protocol' => 'TLSv1.2', 'cipher' => 'ECDHE-ECDSA-AES256-GCM-SHA384', 'verified' => true, 'peerSha256' => $sha256],
        $s->tlsInfo());
    [$plain] = SessionHarness::session(['S: 220 mx.test']);
    SessionHarness::open($plain);
    Assert::same(null, $plain->tlsInfo());
    Assert::false($plain->verified());
});

dataset('pins: any one matching certificate SHA-256 (any case) or SPKI SHA-256 passes (§4.3, D23)', [
    'certificate SHA-256' => [static fn (string $cert, string $spki): array => [$cert]],
    'upper-case hex' => [static fn (string $cert, string $spki): array => [\strtoupper($cert)]],
    'SPKI' => [static fn (string $cert, string $spki): array => ["sha256/{$spki}"]],
    'rotation: an old pin first' => [static fn (string $cert, string $spki): array => [\str_repeat('0', 64), "sha256/{$spki}"]],
], function (\Closure $pins) use ($implicit, $openImplicit): void {
    [$leaf, $ca, $sha256, $spki] = SessionHarness::certificates();
    [$s, $io] = $implicit(['!tls ok', 'S: 220 mx.test'], ['certs' => [$leaf, [$leaf, $ca]], 'pins' => $pins($sha256, $spki)]);
    $openImplicit($s);
    Assert::true($s->verified());
    Assert::same(State::Greeted, $s->state());
    $io->assertDone();
});

test('pins: none matching is TlsVerify, Permanent; under implicit TLS the socket closes with no greeting read', function () use ($implicit, $openImplicit): void {
    [$leaf, $ca, $sha256, $spki] = SessionHarness::certificates();
    [$s, $io] = $implicit(['!tls ok'], ['certs' => [$leaf, [$leaf, $ca]], 'pins' => [\str_repeat('a', 64), 'sha256/' . \base64_encode(\str_repeat("\0", 32))],
        'verifyPeer' => static function (): bool {
            Assert::fail('verifyPeer runs only after the pins passed');
        }]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::TlsVerify);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::Tls, $e->stage);
    Assert::false($e->retrySafe);
    Assert::contains('none of the configured pins', $e->getMessage());
    Assert::same($sha256, $e->details['peerSha256']);
    Assert::same([], $io->reads());
    Assert::same([], $io->writes(), 'no QUIT: writes are locked until the greeting');
    Assert::true($io->closed());
    Assert::false($s->verified());
});

test('pins: a handshake without a captured certificate is refused (fail closed)', function () use ($implicit, $openImplicit): void {
    [$s] = $implicit(['!tls ok'], ['pins' => [\str_repeat('a', 64)]]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::TlsVerify);
    Assert::contains('not captured', $e->getMessage());
});

test('verifyPeer: called once after the handshake and pins, before the greeting, with the PEM chain, host and tlsInfo', function () use ($implicit, $openImplicit): void {
    [$leaf, $ca, $sha256] = SessionHarness::certificates();
    $calls = [];
    $hook = static function (array $chainPem, string $host, array $tlsInfo) use (&$calls): bool {
        $calls[] = [$chainPem, $host, $tlsInfo];
        return true;
    };
    [$s, $io] = $implicit(['!tls ok', 'S: 220 mx.test'], ['certs' => [$leaf, [$leaf, $ca]], 'verifyPeer' => $hook, 'pins' => [$sha256]]);
    $openImplicit($s);
    Assert::count(1, $calls);
    [$chainPem, $host, $tlsInfo] = $calls[0];
    \openssl_x509_export($leaf, $leafPem);
    \openssl_x509_export($ca, $caPem);
    Assert::same([$leafPem, $caPem], $chainPem, 'PEM strings, leaf first, the leaf once');
    Assert::same(SessionHarness::HOST, $host);
    Assert::same($s->tlsInfo(), $tlsInfo);
    Assert::same(1, \count($io->reads()), 'the greeting was read after the hook');
});

test('verifyPeer: without a captured chain it gets the certificate alone; without either, []', function () use ($implicit, $openImplicit): void {
    [$leaf] = SessionHarness::certificates();
    $seen = null;
    $hook = static function (array $chainPem) use (&$seen): bool {
        $seen = $chainPem;
        return true;
    };
    [$s] = $implicit(['!tls ok', 'S: 220 mx.test'], ['certs' => [$leaf], 'verifyPeer' => $hook]);
    $openImplicit($s);
    Assert::count(1, $seen);
    Assert::true(\str_starts_with($seen[0], '-----BEGIN CERTIFICATE-----'));
    [$s] = $implicit(['!tls ok', 'S: 220 mx.test'], ['verifyPeer' => $hook]);
    $openImplicit($s);
    Assert::same([], $seen);
});

dataset('verifyPeer: only === true continues; anything else refuses: TlsVerify, Permanent, no QUIT under implicit TLS', [
    'false' => [false], 'null' => [null], '1' => [1], '"yes"' => ['yes'], 'an array' => [[true]],
], function (mixed $answer) use ($implicit, $openImplicit): void {
    [$s, $io] = $implicit(['!tls ok'], ['verifyPeer' => static fn (): mixed => $answer]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::TlsVerify);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::contains('verifyPeer refused the server (it returned ' . \get_debug_type($answer) . ')', $e->getMessage());
    Assert::same(null, $e->getPrevious());
    Assert::same([], $io->writes());
    Assert::same(State::Broken, $s->state());
});

test('verifyPeer: a throw is a refusal with the throwable as previous; the exception serialises (§8.4)', function () use ($implicit, $openImplicit): void {
    $thrown = new \RuntimeException('MTA-STS policy says no');
    [$s] = $implicit(['!tls ok'], ['verifyPeer' => static function () use ($thrown): bool {
        throw $thrown;
    }]);
    $e = Assert::throws(SmtpException::class, fn () => $openImplicit($s), Reason::TlsVerify);
    Assert::same($thrown, $e->getPrevious());
    Assert::contains('it threw RuntimeException: MTA-STS policy says no', $e->getMessage());
    $copy = \unserialize(\serialize($e));
    Assert::same('MTA-STS policy says no', $copy->getPrevious()->getMessage());
});

test('verifyPeer: misuse inside the hook (a UsageException) is not a verdict on the certificate: it propagates as it is (§4.3, §8.1)', function () use ($implicit, $openImplicit): void {
    $misuse = new \Tehsmtp\UsageException('re-entrant call: this Mailer is busy');
    [$s, $io] = $implicit(['!tls ok'], ['verifyPeer' => static function () use ($misuse): bool {
        throw $misuse;
    }]);
    $thrown = Assert::throws(\Tehsmtp\UsageException::class, fn () => $openImplicit($s));
    Assert::same($misuse, $thrown, 'the very exception the hook threw, not a TlsVerify wrapping it');
    Assert::same([], $io->writes(), 'implicit TLS: the socket is just closed, no greeting read and no QUIT');
    Assert::true($io->closed());
    Assert::same(State::Broken, $s->state());
    Assert::false($s->verified());
    Assert::false($s->tlsInfo()['verified']);
});

test('verifyPeer: a passing hook never makes a session verified or opens the AUTH gate (D30)', function () use ($implicit, $openImplicit): void {
    [$s] = $implicit(['!tls ok', 'S: 220 mx.test'], ['verifyPeer' => static fn (): bool => true]);
    $openImplicit($s, SessionHarness::UNVERIFIED);
    Assert::false($s->verified());
    Assert::false($s->tlsInfo()['verified']);
});
