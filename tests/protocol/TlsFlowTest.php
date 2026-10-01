<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * TLS verification through the Mailer (§4.3, §4.4; §9.4 "Protocol flows"): the pins and verifyPeer
 * options reach the session, a refusal is TlsVerify, Permanent (STARTTLS: QUIT over TLS; Implicit:
 * closed before the greeting), the handshake-warning mapping with tlsDiagnostics naming the
 * Mailer's caFile, the STARTTLS injection guard, and none of these ever uses the transparent
 * reconnect or weakens the settings. Every exception here serialises (§8.4).
 */

$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

$modes = ['StartTls' => [Tls::StartTls], 'Implicit' => [Tls::Implicit]];

/**
 * One scripted connection in $mode up to the end of the handshake, then $after. The peer presents
 * the test leaf certificate (and chain).
 *
 * @return array{ScriptedConnector, ScriptedStream}
 */
$connection = static function (Tls $mode, array $after, bool $withCertificate = true): array {
    $before = $mode === Tls::Implicit ? ['!tls ok'] : [...MailerHarness::setup(['STARTTLS', 'PIPELINING']), 'C: STARTTLS',
        'S: 220 2.0.0 ready', '!tls ok'];
    $io = new ScriptedStream([...$before, ...$after], new FixedClock(step: 0.001));
    if ($withCertificate) {
        [$leaf, $ca] = SessionHarness::certificates();
        $io->setPeer($leaf, [$leaf, $ca]);
    }
    return [new ScriptedConnector([$io], $io->clock()), $io];
};

/** The rest of a successful send once TLS is up. */
$rest = static fn (Tls $mode): array => [...($mode === Tls::Implicit ? MailerHarness::setup(['PIPELINING'])
    : SessionHarness::ehlo(['PIPELINING'])), ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(),
    ...MailerHarness::quit()];

/** Mailer options for $mode on its usual port. */
$tls = static fn (Tls $mode, array $options = []): array => $options + ['tls' => $mode, 'port' => $mode->defaultPort()];

dataset('tls: a matching certificate or SPKI pin passes; Result->tls names the certificate (§4.3, D23)', [
    'StartTls, certificate SHA-256' => [Tls::StartTls, 'certificate'], 'StartTls, SPKI' => [Tls::StartTls, 'spki'],
    'Implicit, upper-case certificate SHA-256 among others' => [Tls::Implicit, 'rotation'],
], function (Tls $mode, string $kind) use ($needsTls, $connection, $rest, $tls): void {
    $needsTls();
    [, , $sha256, $spki] = SessionHarness::certificates();
    $pins = match ($kind) {
        'certificate' => [$sha256],
        'spki' => ["sha256/{$spki}"],
        'rotation' => [\str_repeat('a', 64), \strtoupper($sha256), 'sha256/' . \base64_encode(\str_repeat("\1", 32))],
    };
    [$connector, $io] = $connection($mode, $rest($mode));
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), $tls($mode, ['pins' => $pins]));
    $result = $mailer->send(MailerHarness::message());
    Assert::same(['protocol' => 'TLSv1.3', 'cipher' => 'TLS_AES_256_GCM_SHA384', 'verified' => true, 'peerSha256' => $sha256], $result->tls);
    Assert::same($result->tls, $mailer->info()['tls']);
    $mailer->close();
    $connector->assertDone();
});

dataset('tls: a pin mismatch is TlsVerify, Permanent: QUIT over TLS after STARTTLS, a plain close under Implicit', $modes,
    function (Tls $mode) use ($needsTls, $connection, $tls): void {
        $needsTls();
        [, , $sha256] = SessionHarness::certificates();
        [$connector, $io] = $connection($mode, $mode === Tls::StartTls ? MailerHarness::quit() : []);
        [$mailer, $log] = MailerHarness::mailer($connector, $io->clock(), $tls($mode, ['pins' => [\str_repeat('b', 64)]]));
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::TlsVerify,
            'matches none of the configured pins');
        Assert::same([Outcome::Permanent, Stage::Tls, Scope::Session, null, null], [$e->outcome, $e->stage, $e->scope, $e->command, $e->result]);
        Assert::false($e->retrySafe || $e->connectionUsable);
        Assert::same($sha256, $e->details['peerSha256']);
        $writes = \array_map('trim', $io->writes());
        Assert::same($mode === Tls::StartTls ? ['EHLO client.test', 'STARTTLS', 'QUIT'] : [], $writes,
            'the QUIT goes over TLS; under Implicit nothing is written before the greeting');
        Assert::true($io->closed());
        Assert::count(1, $connector->calls(), 'a refusal is never retried');
        Assert::notContains('TLS TLSv1.3', MailerHarness::logText($log), 'never logged as a working TLS session');
        Assert::instanceOf(SmtpException::class, \unserialize(\serialize($e)));
        $connector->assertDone();
    });

dataset('tls: verifyPeer is called once, after the handshake and pins, with the PEM chain, the host and the TLS info (§4.3)', $modes,
    function (Tls $mode) use ($needsTls, $connection, $rest, $tls): void {
        $needsTls();
        [, , $sha256] = SessionHarness::certificates();
        $calls = new \ArrayObject();
        $hook = static function (array $chainPem, string $host, array $tlsInfo) use ($calls): bool {
            $calls[] = [\count($chainPem), $host, $tlsInfo];
            foreach ($chainPem as $pem) {
                Assert::true(\str_starts_with($pem, '-----BEGIN CERTIFICATE-----'), 'PEM strings, never certificate objects');
            }
            return true;
        };
        [$connector, $io] = $connection($mode, $rest($mode));
        [$mailer] = MailerHarness::mailer($connector, $io->clock(), $tls($mode, ['verifyPeer' => $hook, 'pins' => [$sha256]]));
        $mailer->send(MailerHarness::message());
        Assert::same([[2, 'mx.test', ['protocol' => 'TLSv1.3', 'cipher' => 'TLS_AES_256_GCM_SHA384', 'verified' => true,
            'peerSha256' => $sha256]]], $calls->getArrayCopy());
        Assert::true($io->tlsCalls()[0][0]['capture_peer_cert_chain'], 'verifyPeer asks for the chain');
        $mailer->close();
        $connector->assertDone();
    });

dataset('tls: verifyPeer refuses with anything but true: TlsVerify, Permanent, a throw kept as previous (D30)', [
    'StartTls, false' => [Tls::StartTls, 'false'], 'StartTls, a truthy non-bool' => [Tls::StartTls, 'one'],
    'StartTls, a throw' => [Tls::StartTls, 'throw'], 'Implicit, false' => [Tls::Implicit, 'false'],
    'Implicit, a throw' => [Tls::Implicit, 'throw'],
], function (Tls $mode, string $answer) use ($needsTls, $connection, $tls): void {
    $needsTls();
    $hook = match ($answer) {
        'false' => static fn (): bool => false,
        'one' => static fn (): int => 1,
        'throw' => static function (): bool {
            throw new \RuntimeException('MTA-STS policy lookup failed');
        },
    };
    [$connector, $io] = $connection($mode, $mode === Tls::StartTls ? MailerHarness::quit() : []);
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), $tls($mode, ['verifyPeer' => $hook]));
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::TlsVerify, 'verifyPeer refused');
    Assert::same([Outcome::Permanent, Scope::Session], [$e->outcome, $e->scope]);
    Assert::same($answer === 'throw' ? 'MTA-STS policy lookup failed' : null, $e->getPrevious()?->getMessage());
    Assert::same($mode === Tls::StartTls ? ['EHLO client.test', 'STARTTLS', 'QUIT'] : [], \array_map('trim', $io->writes()));
    Assert::count(1, $connector->calls());
    Assert::instanceOf(SmtpException::class, \unserialize(\serialize($e)), 'serialisable, the hook\'s throwable included (§8.4)');
    $connector->assertDone();
});

dataset('tls: handshake failures: classified by warning, the socket closed at once, no plaintext QUIT, no reconnect (§4.3)', [
    'StartTls, chain' => [Tls::StartTls, '!tls fail:error:0A000086:SSL routines::certificate verify failed', Reason::TlsVerify, false],
    'StartTls, name' => [Tls::StartTls, "!tls fail:Peer certificate CN=`other.test' did not match expected CN=`mx.test'", Reason::TlsVerify, false],
    'StartTls, a timeout' => [Tls::StartTls, '!tls timeout', Reason::Timeout, false],
    'Implicit, a plaintext server' => [Tls::Implicit, '!tls fail:error:0A00010B:SSL routines::wrong version number', Reason::Tls, true],
    'Implicit, a reset' => [Tls::Implicit, '!tls fail:SSL: An existing connection was forcibly closed by the remote host', Reason::Tls, false],
], function (Tls $mode, string $step, Reason $reason, bool $hint) use ($needsTls, $tls): void {
    $needsTls();
    $before = $mode === Tls::Implicit ? [] : [...MailerHarness::setup(['STARTTLS']), 'C: STARTTLS', 'S: 220 2.0.0 ready'];
    $io = new ScriptedStream([...$before, $step], new FixedClock(step: 0.001));
    $connector = new ScriptedConnector([$io], $io->clock());
    $caFile = DkimKit::path('rsa2048-public.pem');   // any readable file: the script never checks the chain
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), $tls($mode, ['caFile' => $caFile]));
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), $reason);
    Assert::same($reason === Reason::TlsVerify ? Outcome::Permanent : Outcome::Transient, $e->outcome);
    Assert::same([Stage::Tls, Scope::Session, false], [$e->stage, $e->scope, $e->connectionUsable]);
    Assert::same($reason !== Reason::TlsVerify, $e->retrySafe);
    Assert::same($reason === Reason::TlsVerify ? $caFile : null, $e->details['tlsDiagnostics']['caFile'] ?? null,
        'tlsDiagnostics names the configured CA file');
    Assert::same($hint, isset($e->details['hint']));
    Assert::same($mode === Tls::StartTls ? ['EHLO client.test', 'STARTTLS'] : [], \array_map('trim', $io->writes()),
        'nothing after the failed handshake');
    Assert::true($io->closed());
    Assert::count(1, $connector->calls(), 'never retried, never weakened');
    Assert::instanceOf(SmtpException::class, \unserialize(\serialize($e)));
    $connector->assertDone();
});

dataset('tls: bytes injected after the 220 to STARTTLS: Injection, Permanent, no handshake, nothing more written (I2, P2)', [
    'in the same read' => [['S| 220 go ahead\r\n250 injected\r\n']],
    'left in the buffer' => [['S: 220 go ahead', '!pending 14']],
    'arriving at once' => [['S: 220 go ahead', '!readable', 'S: 250 injected']],
], function (array $reply) use ($needsTls, $tls): void {
    $needsTls();
    $io = new ScriptedStream([...MailerHarness::setup(['STARTTLS', 'AUTH PLAIN']), 'C: STARTTLS', ...$reply], new FixedClock(step: 0.001));
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), $tls(Tls::StartTls, ['username' => FakeSmtpServer::USER,
        'password' => FakeSmtpServer::PASSWORD]));
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Injection);
    Assert::same([Outcome::Permanent, Stage::StartTls, 'STARTTLS', false], [$e->outcome, $e->stage, $e->command, $e->retrySafe]);
    Assert::same([], $io->tlsCalls(), 'no handshake');
    Assert::same(['EHLO client.test', 'STARTTLS'], \array_map('trim', $io->writes()), 'no QUIT, no AUTH, nothing else');
    Assert::count(1, $connector->calls());
    $connector->assertDone();
});

test('tls: no greeting on an unusual port under Tls::StartTls hints at Tls::Implicit (§4.2)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted(['!timeout']);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 2465,
        'timeouts' => new \Tehsmtp\Timeouts(greeting: 5.0)]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Timeout);
    Assert::same([Stage::Greeting, true], [$e->stage, $e->retrySafe]);
    Assert::contains('Tls::Implicit', $e->details['hint'] ?? '');
    $connector->assertDone();
});

test('tls: insecureSkipVerify switches verification off, logs NOT VERIFIED and marks every Result (§4.3)', function () use ($needsTls, $connection, $rest, $tls): void {
    $needsTls();
    [$connector, $io] = $connection(Tls::StartTls, $rest(Tls::StartTls), false);
    [$mailer, $log] = MailerHarness::mailer($connector, $io->clock(), $tls(Tls::StartTls, ['insecureSkipVerify' => true]));
    $result = $mailer->send(MailerHarness::message());
    $context = $io->tlsCalls()[0][0];
    Assert::same([false, false, true], [$context['verify_peer'], $context['verify_peer_name'], $context['allow_self_signed']]);
    Assert::same(['verified' => false, 'peerSha256' => null], \array_intersect_key($result->tls, ['verified' => 0, 'peerSha256' => 0]));
    Assert::contains('*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 NOT VERIFIED', MailerHarness::logText($log));
    Assert::count(1, \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'tls-unauthenticated: ')));
    $mailer->close();
    $connector->assertDone();
});

test('tls: Result->tls describes the connection the message went over: a plaintext reconnect shows []', function () use ($needsTls): void {
    $needsTls();
    // Opportunistic: the first connection negotiates TLS, the server then closes it while idle,
    // and the new connection does not offer STARTTLS.
    $send = [...MailerHarness::tx(false, MailerHarness::accepted()), ...MailerHarness::data()];
    [$connector, $clock] = MailerHarness::scripted(
        [...MailerHarness::setup(['STARTTLS']), ...MailerHarness::starttls([]), ...$send, '!readable', '!eof'],
        [...MailerHarness::setup([]), ...$send, ...MailerHarness::quit()],
    );
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Opportunistic]);
    Assert::same('TLSv1.3', $mailer->send(MailerHarness::message())->tls['protocol'] ?? null);
    $second = $mailer->send(MailerHarness::message());
    Assert::same([], $second->tls);
    Assert::count(1, \array_filter($second->warnings, static fn (string $w): bool => \str_starts_with($w, 'plaintext-session: ')));
    Assert::same([], \array_filter($second->warnings, static fn (string $w): bool => \str_starts_with($w, 'tls-unauthenticated: ')),
        'the first connection\'s warnings stay with it');
    $mailer->close();
    $connector->assertDone();
});
