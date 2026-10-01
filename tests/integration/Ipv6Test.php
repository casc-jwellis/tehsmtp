<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\PlaintextAuth;
use Tehsmtp\Tls;

/*
 * IPv6 for real (§5.1, §3.3, §4.3; §9.3 "ServerProcess ... binds 127.0.0.1:0 (or [::1]:0)"): the peer
 * and local names PHP reports for an IPv6 connection ("[::1]:port" on every platform tested), the
 * loopback judgement for ::1, the "[IPv6:...]" EHLO literal, an IP literal verified against the IP
 * SAN with no SNI, bindTo with an IPv6 source, and brackets around the host and connectAddress.
 * Every test skips cleanly when this machine cannot listen on [::1].
 */

$needsIpv6 = static function (): void {
    if (!IntegrationKit::ipv6Available()) {
        skip('[::1] is not available on this machine');
    }
};

/** A ServerProcess on [::1]. */
$v6 = static fn (array $config = []): ServerProcess => ServerProcess::start($config + ['bind' => '::1']);

dataset('ipv6: a message to [::1] over plaintext; AUTH is allowed because the CONNECTED peer is the IPv6 loopback (§5.1)', [
    'host ::1' => ['::1'], 'host [::1]' => ['[::1]'],
], function (string $host) use ($needsIpv6, $v6): void {
    $needsIpv6();
    $server = $v6();
    try {
        $mailer = IntegrationKit::mailer($server, ['host' => $host, 'username' => FakeSmtpServer::USER,
            'password' => FakeSmtpServer::PASSWORD, 'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        Assert::matches('/\A\[?::1\]?:\d+\z/', (string) $mailer->info()['localAddress'], 'the raw local name is an IPv6 loopback address and port');
        $mailer->close();
        Assert::same([['PLAIN', true]], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('ipv6: the EHLO identity is an address literal "[IPv6:::1]" when there is no dotted host name (§3.3)', function () use ($needsIpv6, $v6): void {
    $needsIpv6();
    if (\str_contains((string) \gethostname(), '.')) {
        skip('this machine has a dotted host name, which is used instead of the literal');
    }
    $server = $v6();
    try {
        $mailer = IntegrationKit::mailer($server, ['host' => '::1', 'helo' => null]);
        $mailer->send(IntegrationKit::message());
        $mailer->close();
        Assert::same('EHLO [IPv6:::1]', $server->commandLines()[0]);
    } finally {
        $server->stop();
    }
});

test('ipv6: the helo option can be an IPv6 literal, and it is used as given (§3.3)', function () use ($needsIpv6, $v6): void {
    $needsIpv6();
    $server = $v6();
    try {
        $mailer = IntegrationKit::mailer($server, ['host' => '::1', 'helo' => '[IPv6:2001:db8::25]']);
        $mailer->send(IntegrationKit::message());
        $mailer->close();
        Assert::same('EHLO [IPv6:2001:db8::25]', $server->commandLines()[0]);
    } finally {
        $server->stop();
    }
});

dataset('ipv6: TLS to ::1: the IP literal is verified against the IP SAN and sends no SNI (§4.3, RFC 6066)', [
    'StartTls' => ['starttls', Tls::StartTls], 'Implicit' => ['implicit', Tls::Implicit],
], function (string $transport, Tls $mode) use ($needsIpv6, $v6): void {
    $needsIpv6();
    CertFactory::require();
    $default = CertFactory::leaf('sni6-default', cn: 'default.test');
    $named = CertFactory::leaf('sni6-named', cn: 'named.test');
    $server = $v6(['tls' => $transport, 'cert' => $default['both'], 'sni' => ['::1' => $named['both'], 'localhost' => $named['both']]]);
    try {
        $byIp = IntegrationKit::mailer($server, ['tls' => $mode, 'host' => '::1', 'caFile' => CertFactory::ca()['cert']]);
        $result = $byIp->send(IntegrationKit::message());
        Assert::true($result->tls['verified'], 'verified through the IP SAN');
        Assert::same($default['sha256'], $result->tls['peerSha256'], 'no SNI was sent for the IP literal');
        $byIp->close();

        // A host name dialled at the IPv6 address: verified through the DNS SAN, and SNI is sent.
        $byName = IntegrationKit::mailer($server, ['tls' => $mode] + IntegrationKit::verified('::1'));
        $result = $byName->send(IntegrationKit::message());
        Assert::true($result->tls['verified']);
        Assert::same($named['sha256'], $result->tls['peerSha256'], 'SNI localhost was sent');
        $byName->close();
    } finally {
        $server->stop();
    }
});

test('ipv6: connectAddress may be an IPv6 literal in brackets or without (§4.3)', function () use ($needsIpv6): void {
    $needsIpv6();
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', ['bind' => '::1']);
    try {
        foreach (['::1', '[::1]'] as $address) {
            $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified($address));
            Assert::true($mailer->send(IntegrationKit::message())->tls['verified'], $address);
            $mailer->close();
        }
    } finally {
        $server->stop();
    }
});

test('ipv6: bindTo takes an IPv6 source "[addr]:port"; an IPv4 source cannot reach an IPv6 server (Connect)', function () use ($needsIpv6, $v6): void {
    $needsIpv6();
    $server = $v6();
    try {
        $mailer = IntegrationKit::mailer($server, ['host' => '::1', 'bindTo' => '[::1]:0']);
        $mailer->send(IntegrationKit::message());
        Assert::matches('/\A\[?::1\]?:\d+\z/', (string) $mailer->info()['localAddress']);
        $mailer->close();

        $wrong = IntegrationKit::mailer($server, ['host' => '::1', 'bindTo' => '127.0.0.1:0', 'timeouts' => new \Tehsmtp\Timeouts(connect: 1.0)]);
        $e = Assert::throws(\Tehsmtp\SmtpException::class, fn () => $wrong->send(IntegrationKit::message()), \Tehsmtp\Reason::Connect);
        Assert::same(\Tehsmtp\Outcome::Transient, $e->outcome);
    } finally {
        $server->stop();
    }
});

test('ipv6: a server on IPv4 only is not reachable at ::1: Connect, and the failure is reported, not hung', function () use ($needsIpv6): void {
    $needsIpv6();
    $server = ServerProcess::start();   // 127.0.0.1 only
    try {
        $mailer = new \Tehsmtp\Mailer('::1', port: $server->port(), tls: Tls::None, helo: IntegrationKit::HELO,
            timeouts: new \Tehsmtp\Timeouts(connect: 1.0));
        $start = \hrtime(true);
        Assert::throws(\Tehsmtp\SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), \Tehsmtp\Reason::Connect);
        Assert::true((\hrtime(true) - $start) / 1e9 < 4.0);
    } finally {
        $server->stop();
    }
});
