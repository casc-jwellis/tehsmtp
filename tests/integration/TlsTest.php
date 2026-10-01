<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Timeouts;
use Tehsmtp\Tls;

/*
 * TLS for real (§4, §9.4 "TLS context"): the Mailer, StreamConnector and StreamByteStream against a
 * ServerProcess that speaks TLS (implicit or STARTTLS), with certificates from CertFactory and
 * verification through caFile. Covers the three modes (Implicit, StartTls, Opportunistic), every
 * verification failure with details['tlsDiagnostics'], pins under both transports, SNI off for IP
 * literals, insecureSkipVerify with the AUTH gate, tlsMin, TLS 1.3 session tickets, caPath and a
 * large message over TLS records.
 *
 * Whatever the failure, the credentials never reach the server: the server's command list shows it.
 * Every exception here must serialize() (§8.4). Skipped without ext-openssl.
 */

$needsTls = static function (): void {
    CertFactory::require();
};

/** mode label => [server transport, client mode] */
$modes = ['StartTls' => ['starttls', Tls::StartTls], 'Implicit' => ['implicit', Tls::Implicit]];

$account = ['username' => FakeSmtpServer::USER, 'password' => FakeSmtpServer::PASSWORD];

/** The verbs a server sees for a full send with AUTH in $mode. */
$fullSend = static fn (string $transport): array => $transport === 'implicit'
    ? ['EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT']
    : ['EHLO', 'STARTTLS', 'EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT'];

dataset('tls: a verified handshake: AUTH and the message travel only inside TLS; Result->tls and info() describe it (§4.3, I1, I2)', $modes,
    function (string $transport, Tls $mode) use ($needsTls, $account, $fullSend): void {
        $needsTls();
        $leaf = CertFactory::leaf('localhost');
        $server = IntegrationKit::tlsServer($transport);
        try {
            $mailer = IntegrationKit::mailer($server, ['tls' => $mode] + IntegrationKit::verified() + $account);
            $result = $mailer->send(IntegrationKit::message());
            Assert::true($result->ok());
            Assert::true($result->tls['verified']);
            Assert::contains($result->tls['protocol'], ['TLSv1.2', 'TLSv1.3']);
            Assert::same($leaf['sha256'], $result->tls['peerSha256']);
            Assert::same($result->tls, $mailer->info()['tls']);
            Assert::same([], \array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'tls-unauthenticated')));
            $mailer->close();

            $verbs = IntegrationKit::verbs($server->commandLines());
            Assert::same($fullSend($transport), $verbs);
            Assert::same(1, \count($server->messages()));
            Assert::same(1, \count($server->events()));
            Assert::matches('/\Aconnection 1: TLS TLSv1\.[23] /', $server->events()[0]);
            $server->assertClean();
        } finally {
            $server->stop();
        }
    });

dataset('tls: the negotiated version follows the server and tlsMin (§4.3)', [
    'server 1.2, tlsMin 1.2' => ['1.2', '1.2', 'TLSv1.2'],
    'server 1.3, tlsMin 1.2' => ['1.3', '1.2', 'TLSv1.3'],
    'server 1.3, tlsMin 1.3' => ['1.3', '1.3', 'TLSv1.3'],
    'server 1.2, tlsMin 1.3' => ['1.2', '1.3', null],
], function (string $serverVersions, string $tlsMin, ?string $expected) use ($needsTls): void {
    $needsTls();
    $server = IntegrationKit::tlsServer('starttls', ['tlsVersions' => $serverVersions]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'tlsMin' => $tlsMin] + IntegrationKit::verified());
        if ($expected === null) {
            $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::Tls);
            Assert::same(Outcome::Transient, $e->outcome, 'a protocol mismatch is not a verification failure');
            Assert::same(Stage::Tls, $e->stage);
            Assert::true(\count($e->details['phpWarnings']) > 0);
            Assert::same(['EHLO', 'STARTTLS'], IntegrationKit::verbs($server->commandLines()), 'no plaintext QUIT after a failed handshake (P5)');
            \serialize($e);
        } else {
            Assert::same($expected, $mailer->send(IntegrationKit::message())->tls['protocol']);
        }
        $mailer->close();
    } finally {
        $server->stop();
    }
});

dataset('tls: every verification failure is TlsVerify, Permanent, with tlsDiagnostics; no credential or MAIL is ever sent (§4.3, P5)', [
    'StartTls, wrong name' => ['starttls', 'name'],
    'Implicit, wrong name' => ['implicit', 'name'],
    'StartTls, untrusted CA' => ['starttls', 'rogue'],
    'Implicit, untrusted CA' => ['implicit', 'rogue'],
    'StartTls, expired certificate' => ['starttls', 'expired'],
    'Implicit, expired certificate' => ['implicit', 'expired'],
    'StartTls, the trusted CA is not the caFile' => ['starttls', 'other-ca'],
], function (string $transport, string $fault) use ($needsTls, $account): void {
    $needsTls();
    $leaf = match ($fault) {
        'rogue' => CertFactory::leaf('rogue-signed', issuer: CertFactory::rogue()),
        'expired' => CertFactory::leaf('expired', days: -1),
        default => CertFactory::leaf('localhost'),
    };
    if ($fault === 'expired') {
        Assert::true(\openssl_x509_parse($leaf['pem'])['validTo_time_t'] <= \time(), 'the certificate is expired');
    }
    $caFile = $fault === 'other-ca' ? CertFactory::rogue()['cert'] : CertFactory::ca()['cert'];
    $options = ['tls' => $transport === 'implicit' ? Tls::Implicit : Tls::StartTls, 'caFile' => $caFile] + $account
        + ($fault === 'name' ? ['host' => 'wrong.example', 'connectAddress' => '127.0.0.1'] : IntegrationKit::verified());
    $server = IntegrationKit::tlsServer($transport, [], $leaf);
    try {
        $mailer = IntegrationKit::mailer($server, $options);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::same(Stage::Tls, $e->stage);
        Assert::same(Scope::Session, $e->scope);
        Assert::false($e->retrySafe, 'a verification failure is never retried');
        Assert::true(\count($e->details['phpWarnings']) > 0);
        $diagnostics = $e->details['tlsDiagnostics'];
        Assert::same($caFile, $diagnostics['caFile']);
        Assert::same(null, $diagnostics['caPath']);
        Assert::contains('caFile/caPath REPLACE the platform store: the server chain must lead to a CA in them', $diagnostics['hints']);
        Assert::same(['caFile', 'caPath', 'openssl.cafile', 'openssl.capath', 'defaultCertFile', 'defaultCertFileExists', 'hints'],
            \array_keys($diagnostics));
        \serialize($e);

        // The same Mailer tries again on the next send, with the same settings: never weaker.
        $again = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
        Assert::same(Reason::TlsVerify, $again->reason);
        $verbs = IntegrationKit::verbs($server->commandLines());
        Assert::same([], \array_intersect($verbs, ['AUTH', 'MAIL', 'RCPT', 'DATA']), 'no credentials, no message');
        Assert::same($transport === 'implicit' ? [] : ['EHLO', 'STARTTLS', 'EHLO', 'STARTTLS'], $verbs);
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

test('tls: without caFile the platform store is used, and a test CA is not in it: TlsVerify names the store (§4.3)', function () use ($needsTls): void {
    $needsTls();
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'host' => 'localhost', 'connectAddress' => '127.0.0.1']);
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
        $diagnostics = $e->details['tlsDiagnostics'];
        Assert::same(null, $diagnostics['caFile']);
        Assert::true(\is_bool($diagnostics['defaultCertFileExists']));
        Assert::true(\str_contains(\implode("\n", $diagnostics['hints']), 'the platform store was used'));
        Assert::false(\in_array('caFile/caPath REPLACE the platform store: the server chain must lead to a CA in them', $diagnostics['hints'], true));
        \serialize($e);
    } finally {
        $server->stop();
    }
});

test('tls: caPath (a hashed directory) verifies like caFile (§4.3)', function () use ($needsTls): void {
    $needsTls();
    $dir = Runner::tempDir('capath');
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $hash = \openssl_x509_parse(CertFactory::ca()['pem'])['hash'];
        \copy(CertFactory::ca()['cert'], "{$dir}/{$hash}.0");
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'host' => 'localhost', 'connectAddress' => '127.0.0.1', 'caPath' => $dir]);
        Assert::true($mailer->send(IntegrationKit::message())->tls['verified']);
        $mailer->close();
    } finally {
        $server->stop();
        Runner::removeTree($dir);
    }
});

dataset('tls: pins are checked by the library after the handshake: the certificate SHA-256, the SPKI, or any of several (D23)', [
    'StartTls, certificate' => ['starttls', 'certificate'], 'Implicit, certificate' => ['implicit', 'certificate'],
    'StartTls, SPKI' => ['starttls', 'spki'], 'Implicit, SPKI' => ['implicit', 'spki'],
    'StartTls, rotation: the second of three matches' => ['starttls', 'rotation'],
    'Implicit, upper-case hex' => ['implicit', 'upper'],
], function (string $transport, string $kind) use ($needsTls): void {
    $needsTls();
    $leaf = CertFactory::leaf('localhost');
    $bogus = \str_repeat('ab', 32);
    $pins = match ($kind) {
        'certificate' => [$leaf['sha256']],
        'spki' => [$leaf['pin']],
        'rotation' => [$bogus, $leaf['pin'], 'sha256/' . \base64_encode(\str_repeat("\x01", 32))],
        'upper' => [\strtoupper($leaf['sha256'])],
    };
    $server = IntegrationKit::tlsServer($transport);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => $transport === 'implicit' ? Tls::Implicit : Tls::StartTls, 'pins' => $pins]
            + IntegrationKit::verified());
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        Assert::true($result->tls['verified']);
        $mailer->close();
    } finally {
        $server->stop();
    }
});

dataset('tls: a pin mismatch is TlsVerify, Permanent: QUIT over TLS under STARTTLS, a plain close under Implicit (§4.3)', $modes,
    function (string $transport, Tls $mode) use ($needsTls, $account): void {
        $needsTls();
        $leaf = CertFactory::leaf('localhost');
        $server = IntegrationKit::tlsServer($transport);
        try {
            $mailer = IntegrationKit::mailer($server, ['tls' => $mode, 'pins' => [\str_repeat('cd', 32), 'sha256/' . \base64_encode(\str_repeat("\x02", 32))]]
                + IntegrationKit::verified() + $account);
            $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), Reason::TlsVerify);
            Assert::same(Outcome::Permanent, $e->outcome);
            Assert::same(Stage::Tls, $e->stage);
            Assert::same($leaf['sha256'], $e->details['peerSha256'], 'the certificate that was refused is named');
            Assert::contains('none of the configured pins', $e->getMessage());
            \serialize($e);
            $mailer->close();
            // Under STARTTLS the refusal is polite (QUIT inside the TLS session); under Implicit the client
            // closes before it reads the greeting, so the server sees no command at all.
            Assert::same($transport === 'implicit' ? [] : ['EHLO', 'STARTTLS', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
            Assert::same([], $server->messages());
        } finally {
            $server->stop();
        }
    });

dataset('tls: SNI is sent for a name and never for an IP literal (RFC 6066 §3, §4.3)', $modes,
    function (string $transport, Tls $mode) use ($needsTls): void {
        $needsTls();
        // The server picks a certificate by the SNI name, and another one when the client sends none:
        // the certificate the client sees tells what it sent. The map names 127.0.0.1 too: if the client
        // sent an IP literal as SNI, it would get the "named" certificate.
        $default = CertFactory::leaf('sni-default', cn: 'default.test');
        $named = CertFactory::leaf('sni-named', cn: 'named.test');
        $server = IntegrationKit::tlsServer($transport, ['sni' => ['localhost' => $named['both'], '127.0.0.1' => $named['both']]], $default);
        try {
            $byName = IntegrationKit::mailer($server, ['tls' => $mode] + IntegrationKit::verified());
            Assert::same($named['sha256'], $byName->send(IntegrationKit::message())->tls['peerSha256'], 'host name: SNI localhost was sent');
            $byName->close();

            $byIp = IntegrationKit::mailer($server, ['tls' => $mode, 'host' => '127.0.0.1', 'caFile' => CertFactory::ca()['cert']]);
            $result = $byIp->send(IntegrationKit::message());
            Assert::same($default['sha256'], $result->tls['peerSha256'], 'IP literal: no SNI, the default certificate');
            Assert::true($result->tls['verified'], 'an IP literal is verified against the IP SAN');
            $byIp->close();
        } finally {
            $server->stop();
        }
    });

test('tls: insecureSkipVerify connects to a wrong-name, untrusted server, logs NOT VERIFIED and marks the Result (§4.3)', function () use ($needsTls): void {
    $needsTls();
    $server = IntegrationKit::tlsServer('starttls', [], CertFactory::leaf('rogue-signed', issuer: CertFactory::rogue()));
    try {
        $log = new \ArrayObject();
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'host' => 'wrong.example', 'connectAddress' => '127.0.0.1',
            'insecureSkipVerify' => true, 'logger' => static function (string $line) use ($log): void {
                $log[] = $line;
            }]);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        Assert::false($result->tls['verified']);
        Assert::same(CertFactory::leaf('rogue-signed', issuer: CertFactory::rogue())['sha256'], $result->tls['peerSha256']);
        Assert::same(1, \count(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'tls-unauthenticated: '))));
        Assert::same(1, \count(\array_filter($log->getArrayCopy(), static fn (string $l): bool => \str_starts_with($l, '*  TLS ') && \str_ends_with($l, ' NOT VERIFIED'))));
        $mailer->close();
    } finally {
        $server->stop();
    }
});

test('tls: unverified TLS keeps AUTH blocked without the second opt-in; with it the credentials are sent (§5.1, I1)', function () use ($needsTls, $account): void {
    $needsTls();
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $options = ['tls' => Tls::StartTls, 'host' => 'wrong.example', 'connectAddress' => '127.0.0.1', 'insecureSkipVerify' => true] + $account;
        $blocked = IntegrationKit::mailer($server, $options);
        $e = Assert::throws(SmtpException::class, fn () => $blocked->send(IntegrationKit::message()), Reason::Capability);
        Assert::same(Stage::Auth, $e->stage);
        Assert::same(Outcome::Permanent, $e->outcome);
        Assert::contains('insecureAuthOverUnverifiedTls', $e->getMessage());
        \serialize($e);
        Assert::same([], $server->records()['auths']);
        Assert::false(\in_array('AUTH', IntegrationKit::verbs($server->commandLines()), true));

        $allowed = IntegrationKit::mailer($server, $options + ['insecureAuthOverUnverifiedTls' => true]);
        Assert::true($allowed->send(IntegrationKit::message())->ok());
        Assert::same([['PLAIN', true]], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $allowed->close();
    } finally {
        $server->stop();
    }
});

dataset('tls: under Tls::StartTls a stripped, forged or refused STARTTLS fails closed: nothing is sent in plaintext (§4.1, P1, D29)', [
    'STARTTLS not advertised (stripped by a man in the middle), with credentials' => [[], true, Reason::Capability, Outcome::Permanent, Stage::StartTls, ['EHLO', 'QUIT']],
    'STARTTLS not advertised, without credentials: still no plaintext MAIL' => [[], false, Reason::Capability, Outcome::Permanent, Stage::StartTls, ['EHLO', 'QUIT']],
    'a forged EHLO 502 (no HELO fallback, no STARTTLS strip)' => [['ehloReply' => '502 5.5.1 Command not implemented'], true, Reason::Capability,
        Outcome::Permanent, Stage::Ehlo, ['EHLO', 'QUIT']],
    'a forged EHLO 502 without credentials: no HELO before TLS under StartTls' => [['ehloReply' => '502 5.5.1 Command not implemented'], false,
        Reason::Capability, Outcome::Permanent, Stage::Ehlo, ['EHLO', 'QUIT']],
    '454 to STARTTLS (TLS not available)' => [['starttls' => true, 'starttlsReply' => '454 4.7.0 TLS not available due to a temporary reason'], false,
        Reason::Tls, Outcome::Transient, Stage::StartTls, ['EHLO', 'STARTTLS', 'QUIT']],
    '501 to STARTTLS (a client bug)' => [['starttls' => true, 'starttlsReply' => '501 5.5.4 Syntax error'], false, Reason::Protocol,
        Outcome::Permanent, Stage::StartTls, ['EHLO', 'STARTTLS', 'QUIT']],
], function (array $profile, bool $credentials, Reason $reason, Outcome $outcome, Stage $stage, array $verbs) use ($needsTls, $account): void {
    $needsTls();
    $server = ServerProcess::start(['tls' => isset($profile['starttls']) ? 'starttls' : 'none', 'cert' => CertFactory::leaf('localhost')['both'],
        'profile' => $profile]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls] + IntegrationKit::verified() + ($credentials ? $account : []));
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send(IntegrationKit::message()), $reason);
        Assert::same($outcome, $e->outcome);
        Assert::same($stage, $e->stage);
        Assert::same(Scope::Session, $e->scope);
        \serialize($e);
        $mailer->close();
        Assert::same($verbs, IntegrationKit::verbs($server->commandLines()));
        Assert::same([], $server->records()['auths']);
        Assert::same([], $server->messages());
    } finally {
        $server->stop();
    }
});

dataset('tls: Opportunistic: encryption without authentication, STARTTLS or plaintext, never a credential (§4.1, RFC 7435)', [
    'an untrusted certificate is accepted, marked unverified' => ['tls'],
    'STARTTLS not offered: plaintext, warned' => ['not-offered'],
    'STARTTLS refused with 454: plaintext, warned' => ['refused'],
], function (string $case) use ($needsTls): void {
    $needsTls();
    $server = match ($case) {
        'tls' => IntegrationKit::tlsServer('starttls', [], CertFactory::leaf('rogue-nobody', cn: 'nobody.example', issuer: CertFactory::rogue())),
        'not-offered' => ServerProcess::start(),
        'refused' => ServerProcess::start(['tls' => 'starttls', 'cert' => CertFactory::leaf('localhost')['both'],
            'profile' => ['starttlsReply' => '454 4.7.0 TLS not available due to a temporary reason']]),
    };
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::Opportunistic]);
        $result = $mailer->send(IntegrationKit::message());
        Assert::true($result->ok());
        $mailer->close();
        $warnings = \implode("\n", $result->warnings);
        if ($case === 'tls') {
            Assert::false($result->tls['verified']);
            Assert::contains('tls-unauthenticated', $warnings);
            Assert::same(['EHLO', 'STARTTLS', 'EHLO', 'MAIL', 'RCPT', 'DATA', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        } else {
            Assert::same([], $result->tls);
            Assert::contains('plaintext-session: STARTTLS ' . ($case === 'refused' ? 'refused (454)' : 'not offered'), $warnings);
            Assert::same(['EHLO', ...($case === 'refused' ? ['STARTTLS'] : []), 'MAIL', 'RCPT', 'DATA', 'QUIT'],
                IntegrationKit::verbs($server->commandLines()));
        }
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

dataset('tls: TLS 1.3 session tickets and TLS 1.2 do not disturb the reuse check: a second send on the same connection (V9, X1)', [
    'TLS 1.3' => ['1.3'], 'TLS 1.2' => ['1.2'],
], function (string $versions) use ($needsTls): void {
    $needsTls();
    $server = IntegrationKit::tlsServer('starttls', ['tlsVersions' => $versions]);
    try {
        $mailer = IntegrationKit::mailer($server, ['tls' => Tls::StartTls, 'timeouts' => new Timeouts(idleProbe: 0.05)] + IntegrationKit::verified());
        $mailer->send(IntegrationKit::message());
        \usleep(150000);   // the tickets have arrived; the probe then sends RSET
        $mailer->send(IntegrationKit::message('carol@example.test'));
        $mailer->send(IntegrationKit::message('dave@example.test'));   // no idle time: no RSET, still no desync
        $mailer->close();
        Assert::same(1, $server->records()['connections']);
        Assert::same(3, \count($server->messages()));
        Assert::same(['EHLO', 'STARTTLS', 'EHLO', 'MAIL', 'RCPT', 'DATA', 'RSET', 'MAIL', 'RCPT', 'DATA', 'MAIL', 'RCPT', 'DATA', 'QUIT'],
            IntegrationKit::verbs($server->commandLines()));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

dataset('tls: a message much larger than a TLS record goes through intact (I4)', $modes, function (string $transport, Tls $mode) use ($needsTls): void {
    $needsTls();
    $dir = Runner::tempDir('tls-attach');
    $server = IntegrationKit::tlsServer($transport, ['profile' => ['extensions' => ['PIPELINING', '8BITMIME', 'ENHANCEDSTATUSCODES']]]);
    try {
        $file = IntegrationKit::patternFile($dir, 'big.bin', 2 * 1024 * 1024 + 17);
        $mailer = IntegrationKit::mailer($server, ['tls' => $mode] + IntegrationKit::verified());
        $result = $mailer->send(IntegrationKit::message()->attach($file, type: 'application/octet-stream'));
        $mailer->close();
        $stored = $server->messages()[0];
        Assert::same($result->size, \strlen($stored['data']));
        Assert::same(\hash_file('sha256', $file), \hash('sha256', MimeDecoder::leaves(MimeDecoder::parse($stored['data']))[1]['content']));
        $server->assertClean();
    } finally {
        $server->stop();
        Runner::removeTree($dir);
    }
});
