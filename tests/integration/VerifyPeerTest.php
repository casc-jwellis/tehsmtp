<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;

/*
 * The verifyPeer hook against real certificates (§4.3, D30): called after the handshake and the pins,
 * before EHLO (before the greeting under Implicit), with the server certificates as PEM strings,
 * leaf first, the host and the TLS info. It can only refuse: anything but true is TlsVerify,
 * Permanent (under STARTTLS QUIT goes over TLS; under Implicit the client just closes), a throw is
 * kept as `previous`, and it never opens the AUTH gate of an unverified session. The hook sees what
 * the server really sent, so these tests read the server's record from inside the hook to prove
 * the moment of the call.
 */

$modes = ['StartTls' => ['starttls', Tls::StartTls], 'Implicit' => ['implicit', Tls::Implicit]];

$account = ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD];

dataset('verifyPeer: called once, after the handshake and before EHLO (Implicit: before the greeting), with PEM strings, the host and the TLS info', $modes,
    function (string $transport, Tls $mode): void {
        CertFactory::require();
        $leaf = CertFactory::leaf('localhost');
        $ca = CertFactory::ca();
        // The server sends its chain: leaf, then the CA.
        $dir = Runner::tempDir('verifypeer');
        $chainFile = "{$dir}/chain.pem";
        \file_put_contents($chainFile, $leaf['pem'] . $ca['pem'] . \file_get_contents($leaf['key']));
        $server = ServerProcess::start(['tls' => $transport, 'cert' => $chainFile]);
        try {
            $calls = [];
            $hook = static function (array $chain, string $host, array $info) use (&$calls, $server): bool {
                $calls[] = ['chain' => $chain, 'host' => $host, 'info' => $info, 'verbs' => IntegrationKit::verbs($server->commandLines())];
                return true;
            };
            $mailer = IntegrationKit::mailer($server, ['tls' => $mode, 'verifyPeer' => $hook] + IntegrationKit::verified());
            Assert::true($mailer->send(IntegrationKit::message())->ok());
            $mailer->close();

            Assert::same(1, \count($calls));
            [$call] = $calls;
            Assert::same($transport === 'implicit' ? [] : ['EHLO', 'STARTTLS'], $call['verbs'], 'nothing was said after the handshake yet');
            Assert::same('localhost', $call['host']);
            Assert::same(2, \count($call['chain']));
            foreach ($call['chain'] as $pem) {
                Assert::true(\is_string($pem), 'PEM strings, never OpenSSLCertificate objects (they would not serialize)');
            }
            Assert::same(CertFactory::normalizePem($leaf['pem']), CertFactory::normalizePem($call['chain'][0]), 'the leaf is first');
            Assert::same(CertFactory::normalizePem($ca['pem']), CertFactory::normalizePem($call['chain'][1]));
            Assert::same(['protocol', 'cipher', 'verified', 'peerSha256'], \array_keys($call['info']));
            Assert::same($leaf['sha256'], $call['info']['peerSha256']);
            Assert::true($call['info']['verified']);
        } finally {
            $server->stop();
            Runner::removeTree($dir);
        }
    });

dataset('verifyPeer: refuses with anything but true: TlsVerify, Permanent; QUIT over TLS under STARTTLS, a plain close under Implicit', [
    'StartTls, false' => ['starttls', Tls::StartTls, 'false'],
    'Implicit, false' => ['implicit', Tls::Implicit, 'false'],
    'StartTls, null (no return value)' => ['starttls', Tls::StartTls, 'null'],
    'StartTls, a truthy string' => ['starttls', Tls::StartTls, 'string'],
    'Implicit, the integer 1' => ['implicit', Tls::Implicit, 'int'],
], function (string $transport, Tls $mode, string $answer) use ($account): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer($transport);
    try {
        $hook = match ($answer) {
            'false' => static fn (array $chain, string $host, array $info): bool => false,
            'null' => static function (array $chain, string $host, array $info): void {
            },
            'string' => static fn (array $chain, string $host, array $info): string => 'yes',
            'int' => static fn (array $chain, string $host, array $info): int => 1,
        };
        $mailer = IntegrationKit::mailer($server, ['tls' => $mode, 'verifyPeer' => $hook] + IntegrationKit::verified() + $account);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::same(Stage::Tls, $e->stage);
        Assert::contains('verifyPeer refused the server', $e->getMessage());
        \serialize($e);
        $mailer->close();
        Assert::same($transport === 'implicit' ? [] : ['EHLO', 'STARTTLS', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        Assert::same([], $server->records()['auths']);
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('verifyPeer: a hook that throws is a refusal with the throwable kept as previous; the exception still serializes (§8.4)', function () use ($account): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $hook = static function (array $chain, string $host, array $info): bool {
            throw new \RuntimeException('DANE lookup failed');
        };
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'verifyPeer' => $hook] + IntegrationKit::verified() + $account);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
        Assert::instanceOf(\RuntimeException::class, $e->getPrevious());
        Assert::same('DANE lookup failed', $e->getPrevious()->getMessage());
        Assert::contains('RuntimeException', $e->getMessage());
        \serialize($e);
        $mailer->close();
        Assert::same(['EHLO', 'STARTTLS', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
    } finally {
        $server->stop();
    }
});

test('verifyPeer: a realistic hook that compares the leaf fingerprint (the place for DANE or MTA-STS) accepts and refuses', function (): void {
    CertFactory::require();
    $leaf = CertFactory::leaf('localhost');
    $server = IntegrationKit::tlsServer('starttls');
    try {
        foreach ([[$leaf['sha256'], true], [\str_repeat('0', 64), false]] as [$expected, $accepted]) {
            $hook = static fn (array $chain, string $host, array $info): bool => \openssl_x509_fingerprint($chain[0], 'sha256') === $expected;
            $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'verifyPeer' => $hook] + IntegrationKit::verified());
            if ($accepted) {
                Assert::true($mailer->send(IntegrationKit::message())->ok());
                $mailer->close();
            } else {
                Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
            }
        }
    } finally {
        $server->stop();
    }
});

test('verifyPeer: it can only refuse: on an unverified session it never opens the AUTH gate (§5.1, D30)', function () use ($account): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $hook = static fn (array $chain, string $host, array $info): bool => true;
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'host' => 'wrong.example', 'connectAddress' => '127.0.0.1',
            'insecureSkipVerify' => true, 'verifyPeer' => $hook] + $account);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Capability);
        Assert::same(Stage::Auth, $e->stage);
        Assert::same([], $server->records()['auths']);
        $mailer->close();
    } finally {
        $server->stop();
    }
});

dataset('verifyPeer: under Opportunistic it runs on the unauthenticated session: true continues, false refuses without a plaintext retry (§4.1)', [
    'true' => [true], 'false' => [false],
], function (bool $answer): void {
    CertFactory::require();
    $server = IntegrationKit::tlsServer('starttls', [], CertFactory::leaf('rogue-signed', issuer: CertFactory::rogue()));
    try {
        $seen = [];
        $hook = static function (array $chain, string $host, array $info) use ($answer, &$seen): bool {
            $seen[] = $info['verified'];
            return $answer;
        };
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::Opportunistic, 'verifyPeer' => $hook]);
        if ($answer) {
            Assert::true($mailer->send(IntegrationKit::message())->ok());
            $mailer->close();
        } else {
            Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
            Assert::same(['EHLO', 'STARTTLS', 'QUIT'], IntegrationKit::verbs($server->commandLines()), 'no plaintext MAIL after the refusal');
            Assert::same([], $server->messages());
        }
        Assert::same([false], $seen, 'Opportunistic TLS is never verified');
    } finally {
        $server->stop();
    }
});

test('verifyPeer: with None there is no TLS, so the option is a ConfigException (§2.5)', function (): void {
    Assert::throws(\Tehsmtp\ConfigException::class, fn () => new \Tehsmtp\Mailer('127.0.0.1', port: 1025, tls: Tls::None,
        verifyPeer: static fn (array $chain, string $host, array $info): bool => true));
});
