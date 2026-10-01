<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * Connection setup through the Mailer (§3.2, §3.3, §4.1, §4.4): the mode rules, STARTTLS and its
 * failures, the HELO fallback and when it is forbidden, the greeting table. Every flow runs
 * pipelined and serial (the setup is the same; the transaction after it differs).
 */

$modes = ['pipelined' => [true], 'serial' => [false]];

/** A TLS flow needs ext-openssl: the Mailer refuses TLS modes without it (§2.5). */
$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

dataset('setup: Tls::None sends in plaintext; the Result has the final reply and no TLS', $modes, function (bool $pipelined): void {
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(), ...MailerHarness::tx($pipelined, MailerHarness::accepted()),
        ...MailerHarness::data('250 2.0.0 Ok: queued as ABC123'), ...MailerHarness::quit()]);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message());
    Assert::true($result->ok());
    Assert::same('250 2.0.0 Ok: queued as ABC123', (string) $result->replies[0]);
    Assert::same([], $result->tls);
    Assert::same([], $result->warnings);
    Assert::same(['address' => 'mx.test', 'port' => 25, 'timeout' => 30.0, 'bindTo' => null], $connector->calls()[0]);
    Assert::contains('C: [body ' . ($result->size + 1) . ' octets]', MailerHarness::logText($log), 'the body is logged as a count; one dot was stuffed');
    $mailer->close();
    $connector->assertDone();
});

dataset('setup: Tls::StartTls negotiates TLS, sends EHLO again and verifies (§3.2, §4.4)', $modes, function (bool $pipelined) use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(['STARTTLS', 'PIPELINING']), ...MailerHarness::starttls(),
        ...MailerHarness::tx($pipelined, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 587, 'pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message());
    Assert::true($result->ok());
    Assert::same(['protocol' => 'TLSv1.3', 'cipher' => 'TLS_AES_256_GCM_SHA384', 'verified' => true, 'peerSha256' => null], $result->tls);
    Assert::contains('*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 verified', MailerHarness::logText($log));
    [$context, $crypto] = $connector->streams()[0]->tlsCalls()[0];
    Assert::same('mx.test', $context['peer_name']);
    Assert::true($context['verify_peer'] && $context['verify_peer_name'] && $context['SNI_enabled'] && $context['capture_peer_cert']);
    Assert::false($context['allow_self_signed']);
    Assert::same(\OPENSSL_VERSION_NUMBER >= 0x10101000 ? 97 : 33, $crypto);
    $mailer->close();
    $connector->assertDone();
});

test('setup: Tls::StartTls without STARTTLS advertised fails closed: QUIT, Capability, Permanent, no MAIL (P1)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(['PIPELINING']), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 587]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Capability, 'possible stripping');
    Assert::same([Outcome::Permanent, Stage::StartTls, Scope::Session, null], [$e->outcome, $e->stage, $e->scope, $e->result]);
    Assert::false($e->connectionUsable);
    Assert::contains('C: QUIT', \implode("\n", $e->transcript));
    $connector->assertDone();
});

dataset('setup: a refused STARTTLS under Tls::StartTls is Tls, Transient, after QUIT (§4.1)', ['454' => ['454 4.7.0 TLS not available'],
    '554' => ['554 5.7.3 no TLS for you']], function (string $reply) use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(['STARTTLS']), 'C: STARTTLS', "S: {$reply}",
        ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 587]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Tls);
    Assert::same([Outcome::Transient, Stage::StartTls, 'STARTTLS'], [$e->outcome, $e->stage, $e->command]);
    Assert::true($e->retrySafe);
    $connector->assertDone();
});

dataset('setup: Tls::Opportunistic uses TLS when offered, unauthenticated (§4.1, RFC 7435)', $modes, function (bool $pipelined) use ($needsTls): void {
    // The EHLO after TLS advertises no PIPELINING, so both modes send one command at a time.
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(['STARTTLS']), ...MailerHarness::starttls([]),
        ...MailerHarness::tx(false, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Opportunistic, 'pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message());
    Assert::false($result->tls['verified']);
    Assert::count(1, \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'tls-unauthenticated: ')));
    $context = $connector->streams()[0]->tlsCalls()[0][0];
    Assert::same([false, false, true], [$context['verify_peer'], $context['verify_peer_name'], $context['allow_self_signed']]);
    $mailer->close();
    $connector->assertDone();
});

dataset('setup: Tls::Opportunistic continues in plaintext when STARTTLS is not offered or refused, with plaintext-session',
    ['not offered' => [[], []], 'refused with 454' => [['STARTTLS'], ['C: STARTTLS', 'S: 454 4.7.0 not now']],
        'refused with 502' => [['STARTTLS'], ['C: STARTTLS', 'S: 502 5.5.1 no']]],
    function (array $extensions, array $exchange) use ($needsTls): void {
        $needsTls();
        [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup($extensions), ...$exchange,
            ...MailerHarness::tx(false, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Opportunistic]);
        $result = $mailer->send(MailerHarness::message());
        Assert::true($result->ok());
        Assert::same([], $result->tls);
        $plaintext = \array_values(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'plaintext-session: ')));
        Assert::count(1, $plaintext, 'exactly one plaintext-session warning (the session\'s or the Mailer\'s, never both)');
        $mailer->close();
        $connector->assertDone();
    });

test('setup: Tls::Opportunistic after a 421 to STARTTLS is Broken, Transient; no plaintext retry (§4.1)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...MailerHarness::setup(['STARTTLS']), 'C: STARTTLS', 'S: 421 4.3.2 shutting down']);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Opportunistic]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Tls);
    Assert::same(Outcome::Transient, $e->outcome);
    Assert::true($connector->streams()[0]->closed());
    $connector->assertDone();
});

dataset('setup: Tls::Implicit shakes hands before reading the greeting (§4.1)', $modes, function (bool $pipelined) use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup(['STARTTLS', 'PIPELINING']),
        ...MailerHarness::tx($pipelined, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465, 'pipelining' => $pipelined]);
    $result = $mailer->send(MailerHarness::message());
    Assert::true($result->tls['verified']);
    Assert::count(1, $connector->streams()[0]->tlsCalls(), 'STARTTLS advertised under Implicit is ignored');
    $mailer->close();
    $connector->assertDone();
});

test('setup: an IP literal host sends no SNI, and peer_name is the bare IP (§4.3, RFC 6066)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup([]), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['host' => '[2001:db8::25]', 'tls' => Tls::Implicit, 'port' => 465]);
    $mailer->connect();
    $context = $connector->streams()[0]->tlsCalls()[0][0];
    Assert::same(['2001:db8::25', false], [$context['peer_name'], $context['SNI_enabled']]);
    Assert::same('[2001:db8::25]', $connector->calls()[0]['address']);
    $mailer->close();
    $connector->assertDone();
});

test('setup: connectAddress is dialled while host is verified; bindTo reaches the connector (§4.3)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup([]), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['host' => 'mail.internal.test', 'connectAddress' => '10.0.0.5',
        'bindTo' => '10.0.0.9:0', 'tls' => Tls::Implicit, 'port' => 465]);
    $mailer->connect();
    Assert::same(['address' => '10.0.0.5', 'port' => 465, 'timeout' => 30.0, 'bindTo' => '10.0.0.9:0'], $connector->calls()[0]);
    Assert::same('mail.internal.test', $connector->streams()[0]->tlsCalls()[0][0]['peer_name']);
    $mailer->close();
    $connector->assertDone();
});

test('setup: caFile, caPath, sslOptions and verifyPeer shape the context; the platform store is otherwise used (§4.3)', function () use ($needsTls): void {
    $needsTls();
    $dir = Runner::tempDir('mailer-ca');
    try {
        \file_put_contents("{$dir}/ca.pem", "not checked here\n");
        [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup([]), ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465, 'caFile' => "{$dir}/ca.pem",
            'caPath' => $dir, 'sslOptions' => ['security_level' => 2, 'ciphers' => 'HIGH:!aNULL'],
            'verifyPeer' => static fn (array $chain, string $host, array $info): bool => true, 'tlsMin' => '1.3']);
        $mailer->connect();
        $context = $connector->streams()[0]->tlsCalls()[0][0];
        Assert::same(["{$dir}/ca.pem", $dir, 2, 'HIGH:!aNULL', true, \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT],
            [$context['cafile'], $context['capath'], $context['security_level'], $context['ciphers'], $context['capture_peer_cert_chain'],
                $context['crypto_method']]);
        $mailer->close();
        $connector->assertDone();

        [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup([]), ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465]);
        $mailer->connect();
        $context = $connector->streams()[0]->tlsCalls()[0][0];
        Assert::false(isset($context['cafile']) || isset($context['capath']) || isset($context['capture_peer_cert_chain']));
        $mailer->close();
    } finally {
        Runner::removeTree($dir);
    }
});

dataset('setup: the greeting table (§3.2)', [
    '421: Transient, closed without QUIT' => [['S: 421 4.3.2 busy'], Reason::Rejected, Outcome::Transient],
    '554: QUIT, Permanent' => [['S: 554 5.7.1 go away', ...MailerHarness::quit()], Reason::Rejected, Outcome::Permanent],
    '521: QUIT, Permanent' => [['S: 521 5.3.2 no mail here', ...MailerHarness::quit()], Reason::Rejected, Outcome::Permanent],
    '250: Protocol' => [['S: 250 hello?'], Reason::Protocol, Outcome::Transient],
], function (array $script, Reason $reason, Outcome $outcome): void {
    [$connector, $clock] = MailerHarness::scripted($script);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), $reason);
    Assert::same([$outcome, Stage::Greeting, Scope::Session, null], [$e->outcome, $e->stage, $e->scope, $e->command]);
    $connector->assertDone();
});

dataset('setup: EHLO 500/502 falls back to HELO without credentials; no extension is used afterwards (§3.3, D29)', $modes,
    function (bool $pipelined): void {
        [$connector, $clock] = MailerHarness::scripted([...SessionHarness::greeting(), 'C: EHLO client.test', 'S: 502 5.5.1 no EHLO',
            'C: HELO client.test', 'S: 250 mx.test', ...MailerHarness::tx(false, MailerHarness::accepted()), ...MailerHarness::data(),
            ...MailerHarness::quit()]);
        [$mailer] = MailerHarness::mailer($connector, $clock, ['pipelining' => $pipelined]);
        $result = $mailer->send(MailerHarness::message());
        Assert::true($result->ok());
        Assert::count(1, \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'helo-fallback: ')));
        $mailer->close();
        $connector->assertDone();
    });

test('setup: a forged EHLO 502 under Tls::StartTls fails closed: no HELO, QUIT, Capability (§3.3, T1)', function () use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted([...SessionHarness::greeting(), 'C: EHLO client.test', 'S: 502 5.5.1 no EHLO',
        ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::StartTls, 'port' => 587]);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Capability, 'HELO fallback is not allowed');
    Assert::same([Outcome::Permanent, Stage::Ehlo, 'EHLO client.test'], [$e->outcome, $e->stage, $e->command]);
    $connector->assertDone();
});

test('setup: EHLO 502 with credentials never falls back to HELO, even on loopback (§3.3)', function (): void {
    $io = new ScriptedStream([...SessionHarness::greeting(), 'C: EHLO client.test', 'S: 500 5.5.2 what', ...MailerHarness::quit()],
        new FixedClock(step: 0.001), '127.0.0.1:50000', '127.0.0.1:1025');
    $connector = new ScriptedConnector([$io], $io->clock());
    [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['username' => 'u', 'password' => 'p',
        'plaintextAuth' => \Tehsmtp\PlaintextAuth::LoopbackOnly]);
    Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), Reason::Capability);
    $connector->assertDone();
});

dataset('setup: the EHLO reply table through the Mailer (§3.3)', [
    '501: Rejected with a hint' => ['501 5.5.4 bad name', Reason::Rejected, Outcome::Permanent, true],
    '550: Rejected' => ['550 5.7.1 not you', Reason::Rejected, Outcome::Permanent, true],
    '451: Rejected, Transient' => ['451 4.3.0 later', Reason::Rejected, Outcome::Transient, true],
    '421: Transient, no QUIT' => ['421 4.3.2 bye', Reason::Rejected, Outcome::Transient, false],
    '220: Protocol' => ['220 again?', Reason::Protocol, Outcome::Transient, false],
], function (string $reply, Reason $reason, Outcome $outcome, bool $quit): void {
    [$connector, $clock] = MailerHarness::scripted([...SessionHarness::greeting(), 'C: EHLO client.test', "S: {$reply}",
        ...($quit ? MailerHarness::quit() : [])]);
    [$mailer] = MailerHarness::mailer($connector, $clock);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), $reason);
    Assert::same([$outcome, Stage::Ehlo, Scope::Session], [$e->outcome, $e->stage, $e->scope]);
    if (\str_starts_with($reply, '501')) {
        Assert::same('EHLO identity rejected; set helo:', $e->details['hint']);
    }
    $connector->assertDone();
});

test('setup: the EHLO identity is helo:, else a dotted host name, else the local IP literal (§3.3)', function (): void {
    $host = \gethostname();
    if (\is_string($host) && \str_contains($host, '.')) {
        skip('this host name has a dot, so it is used instead of the address literal');
    }
    foreach (['192.0.2.1:50123' => '[192.0.2.1]', '[2001:db8::1]:50123' => '[IPv6:2001:db8::1]',
        '[::ffff:192.0.2.7]:50123' => '[192.0.2.7]'] as $local => $literal) {
        $io = new ScriptedStream([...SessionHarness::greeting(), "C: EHLO {$literal}", 'S: 250 mx.test', ...MailerHarness::quit()],
            new FixedClock(step: 0.001), $local);
        $connector = new ScriptedConnector([$io], $io->clock());
        [$mailer] = MailerHarness::mailer($connector, $io->clock(), ['helo' => null]);
        $mailer->connect();
        $mailer->close();
        $connector->assertDone();
    }
});
