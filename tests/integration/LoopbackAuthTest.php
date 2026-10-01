<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

/*
 * Plaintext AUTH is judged by the CONNECTED peer IP, never by a name (§5.1, D13, I1): the loopback
 * gate of PlaintextAuth::LoopbackOnly on real sockets. "localhost" may resolve anywhere, and a name
 * that looks remote may be dialled at 127.0.0.1 through connectAddress: only the peer address the
 * kernel reports counts. IPv6's ::1 is in Ipv6Test. The one case that needs a real non-loopback
 * address (a LAN interface) binds a socket there, which a firewall may question, so it is opt-in:
 * set TEHSMTP_TEST_LAN=1.
 */

$credentials = ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD];

/** Whether the AUTH line reached the server. */
$authenticated = static fn (ServerProcess $server): bool => $server->records()['auths'] !== [];

test('loopback: 127.0.0.1 is loopback: AUTH goes out in plaintext under LoopbackOnly', function () use ($credentials, $authenticated): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server, $credentials + ['plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        Assert::true($mailer->send(IntegrationKit::message())->ok());
        Assert::true($authenticated($server));
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('loopback: the whole 127.0.0.0/8 is loopback (127.0.0.2)', function () use ($credentials, $authenticated): void {
    if (!IntegrationKit::canListen('127.0.0.2')) {
        skip('this machine cannot listen on 127.0.0.2');
    }
    $server = ServerProcess::start(['bind' => '127.0.0.2']);
    try {
        $mailer = IntegrationKit::mailer($server, $credentials + ['plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        Assert::true($mailer->send(IntegrationKit::message())->ok());
        Assert::true($authenticated($server));
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('loopback: the name proves nothing: a remote-looking host dialled at 127.0.0.1 IS loopback (the peer IP decides)', function () use ($credentials, $authenticated): void {
    $server = ServerProcess::start();
    try {
        $mailer = IntegrationKit::mailer($server, $credentials + ['host' => 'mail.example.com', 'connectAddress' => '127.0.0.1',
            'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        Assert::true($mailer->send(IntegrationKit::message())->ok());
        Assert::true($authenticated($server));
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('loopback: PlaintextAuth::Never is refused at construction, before any connection (I1)', function () use ($credentials): void {
    Assert::throws(\Tehsmtp\ConfigException::class, fn () => new \Tehsmtp\Mailer(...($credentials + ['host' => '127.0.0.1', 'port' => 1025,
        'tls' => \Tehsmtp\Tls::None])));
});

test('loopback: DangerouslyAllowAny sends AUTH in plaintext and warns on the Result and the log (§5.1)', function () use ($credentials, $authenticated): void {
    $server = ServerProcess::start();
    try {
        $log = new \ArrayObject();
        $mailer = IntegrationKit::mailer($server, $credentials + ['plaintextAuth' => PlaintextAuth::DangerouslyAllowAny,
            'logger' => static function (string $line) use ($log): void {
                $log[] = $line;
            }]);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($authenticated($server));
        Assert::true(\count(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'plaintext-session: credentials were sent without TLS'))) === 1);
        Assert::true(\count(\array_filter($log->getArrayCopy(), static fn (string $l): bool => \str_contains($l, 'AUTH over plaintext'))) >= 1);
        Assert::false(\str_contains(\implode("\n", $log->getArrayCopy()), FakeSmtpServer::PASSWORD), 'the password is not logged');
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('loopback: a peer that is NOT loopback is refused, whatever the host name says (opt-in: TEHSMTP_TEST_LAN=1)', function () use ($credentials, $authenticated): void {
    if (\getenv('TEHSMTP_TEST_LAN') !== '1') {
        skip('opt-in: set TEHSMTP_TEST_LAN=1 (this binds a socket on a non-loopback address, which a firewall may question)');
    }
    $lan = IntegrationKit::lanAddress();
    if ($lan === null || !IntegrationKit::canListen($lan)) {
        skip('this machine has no usable non-loopback IPv4 address');
    }
    $server = ServerProcess::start(['bind' => $lan]);
    try {
        // "localhost" is the name, the LAN address is the peer: AUTH must be refused.
        $mailer = IntegrationKit::mailer($server, $credentials + ['host' => 'localhost', 'connectAddress' => $lan,
            'plaintextAuth' => PlaintextAuth::LoopbackOnly]);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Capability);
        Assert::same(Stage::Auth, $e->stage);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::contains('not a loopback IP', $e->getMessage());
        Assert::false($authenticated($server));
        Assert::false(\in_array('AUTH', IntegrationKit::verbs($server->commandLines()), true), 'no AUTH line was written');
        \serialize($e);
        $mailer->close();

        $open = IntegrationKit::mailer($server, $credentials + ['host' => 'localhost', 'connectAddress' => $lan,
            'plaintextAuth' => PlaintextAuth::DangerouslyAllowAny]);
        Assert::true($open->send(IntegrationKit::message())->ok(), 'only the explicit opt-in sends credentials to a non-loopback peer');
        $open->close();
    } finally {
        $server->stop();
    }
});
