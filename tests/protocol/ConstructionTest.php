<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;
use Tehsmtp\Mailer;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Secret;
use Tehsmtp\Timeouts;
use Tehsmtp\Tls;
use Tehsmtp\UsageException;

/*
 * The constructor contract (§2.5): one case per rule. Every invalid option is a ConfigException at
 * construction, never mid-send; construction does no I/O; the defaults of port and mode follow
 * Tls::defaultPort() and port 465.
 */

$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded (TLS modes are refused without it; covered by the -n child below)');
    }
};

/** A connector that fails the test when used: construction never connects. */
$noConnect = new class implements \Tehsmtp\Connector {
    public function connect(string $address, int $port, float $timeout, ?string $bindTo): \Tehsmtp\ByteStream
    {
        Assert::fail('construction must not connect');
    }
};

test('construction: the defaults: StartTls on 587; port 465 means Implicit; each mode has its port (§2.5, §4.1)', function () use ($needsTls, $noConnect): void {
    $needsTls();
    $info = static fn (Mailer $m): array => [$m->info()['port'], $m->info()['mode']];
    Assert::same([587, 'starttls'], $info(new Mailer('smtp.example.com', connector: $noConnect)));
    Assert::same([465, 'implicit'], $info(new Mailer('smtp.example.com', port: 465, connector: $noConnect)));
    Assert::same([465, 'implicit'], $info(new Mailer('smtp.example.com', tls: Tls::Implicit, connector: $noConnect)));
    Assert::same([25, 'none'], $info(new Mailer('smtp.example.com', tls: Tls::None, connector: $noConnect)));
    Assert::same([25, 'opportunistic'], $info(new Mailer('smtp.example.com', tls: Tls::Opportunistic, connector: $noConnect)));
    Assert::same([2525, 'starttls'], $info(new Mailer('smtp.example.com', port: 2525, connector: $noConnect)));
    Assert::same(['smtp.example.com', false, [], null, null],
        [($i = (new Mailer('smtp.example.com', connector: $noConnect))->info())['host'], $i['connected'], $i['tls'], $i['authMechanism'],
            $i['localAddress']]);
    Assert::same('1.0.0', Mailer::VERSION);
});

test('construction: host, connectAddress and idDomain names become lower-case A-labels (§2.5, §6.4)', function () use ($noConnect): void {
    Assert::same('xn--bcher-kva.example', (new Mailer('bücher.example', tls: Tls::None, connector: $noConnect))->info()['host']);
    Assert::same('smtp.example.com', (new Mailer('SMTP.Example.COM', tls: Tls::None, connector: $noConnect))->info()['host']);
    foreach (['192.0.2.1', '[192.0.2.1]', '::1', '[2001:db8::25]'] as $ip) {
        Assert::same($ip, (new Mailer($ip, tls: Tls::None, connector: $noConnect))->info()['host']);
    }
});

$tlsOnly = static fn (array $args): array => $args + ['host' => 'smtp.example.com', 'tls' => Tls::None];
$cases = [
    // host, port, connectAddress, bindTo, idDomain syntax
    'empty host' => [['host' => ''], 'Invalid host'],
    'host with a port' => [['host' => 'smtp.example.com:587'], 'Invalid host'],
    'host with a space' => [['host' => 'smtp example.com'], 'Invalid host'],
    'host with a trailing dot' => [['host' => 'smtp.example.com.'], 'Invalid host'],
    'host with CRLF' => [['host' => "smtp.example.com\r\nX"], 'Invalid host'],
    'port 0' => [['port' => 0], 'Invalid port 0'],
    'port 65536' => [['port' => 65536], 'Invalid port 65536'],
    'connectAddress not a name or IP' => [['connectAddress' => '10.0.0.5:25'], 'Invalid connectAddress'],
    'bindTo without a port' => [['bindTo' => '10.0.0.1'], 'Invalid bindTo'],
    'bindTo with a name' => [['bindTo' => 'client.example:0'], 'Invalid bindTo'],
    'bindTo port out of range' => [['bindTo' => '10.0.0.1:70000'], 'Invalid bindTo'],
    'idDomain not a domain' => [['idDomain' => 'not a domain'], 'Invalid idDomain'],
    'idDomain with ">"' => [['idDomain' => 'x.example>'], 'Invalid idDomain'],
    // credentials
    'password and oauthToken' => [['username' => 'u', 'password' => 'S3cr3t-Pw', 'oauthToken' => 'T0ken-Value', 'plaintextAuth' => PlaintextAuth::LoopbackOnly],
        'not both'],
    'password without username' => [['password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'needs a username'],
    'token without username' => [['oauthToken' => 'T0ken-Value', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'needs a username'],
    'username without credentials' => [['username' => 'u'], 'without a password or oauthToken'],
    'authMethod without credentials' => [['authMethod' => AuthMethod::Plain], 'without credentials'],
    'authMethod XOAUTH2 with a password' => [['username' => 'u', 'password' => 'S3cr3t-Pw', 'authMethod' => AuthMethod::XOAuth2,
        'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'does not match'],
    'authMethod PLAIN with a token' => [['username' => 'u', 'oauthToken' => 'T0ken-Value', 'authMethod' => AuthMethod::Plain,
        'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'does not match'],
    'an empty password' => [['username' => 'u', 'password' => '', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'is empty'],
    'a password with NUL' => [['username' => 'u', 'password' => "S3cr3t\0Pw", 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'NUL'],
    'a password that is not UTF-8' => [['username' => 'u', 'password' => "S3cr3t\xFFPw", 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'UTF-8'],
    'an empty Secret password' => [['username' => 'u', 'password' => Secret::of(''), 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'is empty'],
    'an empty username' => [['username' => '', 'password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'Invalid username'],
    'a username with NUL' => [['username' => "u\0v", 'password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'Invalid username'],
    'a username with ^A' => [['username' => "u\x01v", 'oauthToken' => 'T0ken-Value', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'Invalid username'],
    'a username with CR LF' => [['username' => "u\r\nv", 'password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::LoopbackOnly], 'Invalid username'],
    'a token that is not a bearer token' => [['username' => 'u', 'oauthToken' => 'two words', 'plaintextAuth' => PlaintextAuth::LoopbackOnly],
        'bearer token'],
    'a Secret token with CRLF' => [['username' => 'u', 'oauthToken' => Secret::of("tok\r\nQUIT"), 'plaintextAuth' => PlaintextAuth::LoopbackOnly],
        'bearer token'],
    'Opportunistic with credentials' => [['tls' => Tls::Opportunistic, 'username' => 'u', 'password' => 'S3cr3t-Pw'], 'never sends credentials'],
    'None with credentials under PlaintextAuth::Never' => [['username' => 'u', 'password' => 'S3cr3t-Pw'], 'PlaintextAuth::LoopbackOnly'],
    'authInitialResponse outside the three' => [['authInitialResponse' => 'sometimes'], 'Invalid authInitialResponse'],
    // messages and limits
    'maxRecipients 0' => [['maxRecipients' => 0], 'Invalid maxRecipients'],
    'spoolMemory -1' => [['spoolMemory' => -1], 'Invalid spoolMemory'],
    'helo localhost' => [['helo' => 'localhost'], 'Invalid helo'],
    'helo LOCALHOST.localdomain' => [['helo' => 'LOCALHOST.localdomain'], 'Invalid helo'],
    'helo with a space' => [['helo' => 'client example'], 'Invalid helo'],
    'helo not ASCII' => [['helo' => 'bücher.example'], 'Invalid helo'],
    'helo with a bad IPv4 literal' => [['helo' => '[300.1.2.3]'], 'Invalid helo'],
    'helo with an IPv6 literal without the tag' => [['helo' => '[2001:db8::1]'], 'Invalid helo'],
    'spoolDir that does not exist' => [['spoolDir' => __DIR__ . '/no-such-dir'], 'Invalid spoolDir'],
    'spoolDir that is a file' => [['spoolDir' => __FILE__], 'Invalid spoolDir'],
    'a dkim element that is not a Dkim' => [['dkim' => ['not a signer']], 'Invalid dkim[0]'],
    'a Closure as a dkim element' => [['dkim' => [static fn () => null]], 'Invalid dkim[0]'],
];

dataset('construction: every rule of §2.5 is a ConfigException', \array_map(static fn (array $c): array => [$tlsOnly($c[0]), $c[1]], $cases),
    function (array $args, string $needle) use ($noConnect): void {
        $e = Assert::throws(ConfigException::class, fn () => new Mailer(...($args + ['connector' => $noConnect])), null, $needle);
        Assert::notContains('S3cr3t', $e->getMessage(), 'a credential never appears in a message (§8.4.6)');
        Assert::notContains('T0ken', $e->getMessage());
    });

$tlsCases = [
    'tlsMin 1.4' => [['tlsMin' => '1.4'], 'Invalid tlsMin'],
    'tlsMin 1' => [['tlsMin' => '1'], 'Invalid tlsMin'],
    'a short pin' => [['pins' => ['abc']], 'Invalid pins[0]'],
    'a 63-hex pin' => [['pins' => [\str_repeat('a', 63)]], 'Invalid pins[0]'],
    'a pin that is not base64' => [['pins' => ['sha256/not base64!']], 'Invalid pins[0]'],
    'a pin of 31 bytes' => [['pins' => ['sha256/' . \base64_encode(\str_repeat("\1", 31))]], 'Invalid pins[0]'],
    'a pin that is not a string' => [['pins' => [42]], 'Invalid pins[0]'],
    'the second pin' => [['pins' => [\str_repeat('a', 64), 'x']], 'Invalid pins[1]'],
    'sslOptions verify_peer' => [['sslOptions' => ['verify_peer' => false]], '"verify_peer" is not allowed'],
    'sslOptions verify_peer_name' => [['sslOptions' => ['verify_peer_name' => false]], 'is not allowed'],
    'sslOptions allow_self_signed' => [['sslOptions' => ['allow_self_signed' => true]], 'is not allowed'],
    'sslOptions peer_name' => [['sslOptions' => ['peer_name' => 'other.example']], 'is not allowed'],
    'sslOptions peer_fingerprint' => [['sslOptions' => ['peer_fingerprint' => 'abc']], 'is not allowed'],
    'sslOptions cafile' => [['sslOptions' => ['cafile' => 'x.pem']], 'is not allowed'],
    'sslOptions capath' => [['sslOptions' => ['capath' => '/etc/ssl']], 'is not allowed'],
    'sslOptions crypto_method' => [['sslOptions' => ['crypto_method' => 1]], 'is not allowed'],
    'sslOptions SNI_enabled' => [['sslOptions' => ['SNI_enabled' => false]], 'is not allowed'],
    'sslOptions passphrase' => [['sslOptions' => ['passphrase' => 'x']], 'is not allowed'],
    'sslOptions security_level out of range' => [['sslOptions' => ['security_level' => 9]], 'wrong type or range'],
    'sslOptions verify_depth as a string' => [['sslOptions' => ['verify_depth' => '5']], 'wrong type or range'],
    'sslOptions capture_peer_cert_chain as an int' => [['sslOptions' => ['capture_peer_cert_chain' => 1]], 'wrong type or range'],
    'sslOptions ciphers empty' => [['sslOptions' => ['ciphers' => '']], 'wrong type or range'],
    'insecureSkipVerify with None' => [['tls' => Tls::None, 'insecureSkipVerify' => true], 'insecureSkipVerify with Tls::None'],
    'insecureSkipVerify with Opportunistic' => [['tls' => Tls::Opportunistic, 'insecureSkipVerify' => true], 'never verified'],
    'caFile with None' => [['tls' => Tls::None, 'caFile' => __FILE__], 'caFile with Tls::None'],
    'caFile with Opportunistic' => [['tls' => Tls::Opportunistic, 'caFile' => __FILE__], 'caFile with Tls::Opportunistic'],
    'caPath with Opportunistic' => [['tls' => Tls::Opportunistic, 'caPath' => __DIR__], 'caPath with Tls::Opportunistic'],
    'pins with None' => [['tls' => Tls::None, 'pins' => [\str_repeat('a', 64)]], 'pins with Tls::None'],
    'pins with Opportunistic' => [['tls' => Tls::Opportunistic, 'pins' => [\str_repeat('a', 64)]], 'pins with Tls::Opportunistic'],
    'verifyPeer with None' => [['tls' => Tls::None, 'verifyPeer' => static fn (): bool => true], 'verifyPeer with Tls::None'],
    'sslOptions with None' => [['tls' => Tls::None, 'sslOptions' => ['ciphers' => 'HIGH']], 'sslOptions with Tls::None'],
    'caFile that does not exist' => [['caFile' => __DIR__ . '/no-such.pem'], 'Invalid caFile'],
    'caPath that is a file' => [['caPath' => __FILE__], 'Invalid caPath'],
    // the port/mode check (§4.2)
    'StartTls on 465' => [['port' => 465, 'tls' => Tls::StartTls], 'Tls::StartTls on port 465'],
    'None on 465' => [['port' => 465, 'tls' => Tls::None], 'Tls::None on port 465'],
    'Opportunistic on 465' => [['port' => 465, 'tls' => Tls::Opportunistic], 'Tls::Opportunistic on port 465'],
    'Implicit on 25' => [['port' => 25, 'tls' => Tls::Implicit], 'Tls::Implicit on port 25'],
    'Implicit on 587' => [['port' => 587, 'tls' => Tls::Implicit], 'Tls::Implicit on port 587'],
];

dataset('construction: every TLS rule of §2.5 and the port/mode check of §4.2 are ConfigExceptions', $tlsCases,
    function (array $args, string $needle) use ($needsTls, $noConnect): void {
        $needsTls();
        Assert::throws(ConfigException::class, fn () => new Mailer(...($args + ['host' => 'smtp.example.com', 'connector' => $noConnect])),
            null, $needle);
    });

test('construction: what the rules allow (§2.5, §4.2, §4.3)', function () use ($needsTls, $noConnect): void {
    $needsTls();
    $ok = [
        ['tls' => Tls::StartTls, 'port' => 465, 'allowUnusualPort' => true],
        ['tls' => Tls::Implicit, 'port' => 587, 'allowUnusualPort' => true],
        ['tls' => Tls::Implicit, 'port' => 2465],
        ['pins' => [\str_repeat('A', 64), 'sha256/' . \base64_encode(\str_repeat("\1", 32))]],
        ['sslOptions' => ['security_level' => 0, 'verify_depth' => 3, 'ciphers' => 'HIGH', 'capture_peer_cert_chain' => true,
            'local_cert' => 'client.pem', 'local_pk' => 'client.key']],
        ['tls' => Tls::Opportunistic, 'verifyPeer' => static fn (): bool => true, 'sslOptions' => ['ciphers' => 'HIGH']],
        ['caFile' => __FILE__, 'caPath' => __DIR__],
        ['insecureSkipVerify' => true, 'insecureAuthOverUnverifiedTls' => true, 'username' => 'u', 'password' => 'S3cr3t-Pw'],
        ['username' => 'u', 'password' => Secret::of('p'), 'authMethod' => AuthMethod::Login],
        ['username' => 'u', 'oauthToken' => static fn (bool $f): string => 't', 'authMethod' => AuthMethod::XOAuth2],
        ['tls' => Tls::None, 'username' => 'u', 'password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::LoopbackOnly],
        ['tls' => Tls::None, 'username' => 'u', 'password' => 'S3cr3t-Pw', 'plaintextAuth' => PlaintextAuth::DangerouslyAllowAny],
        ['helo' => '[192.0.2.1]'], ['helo' => '[IPv6:2001:db8::1]'], ['helo' => 'client'], ['helo' => 'Client.Example'],
        ['connectAddress' => '10.0.0.5', 'bindTo' => '[::1]:0'], ['connectAddress' => 'relay.internal'],
        ['idDomain' => 'Example.COM'], ['spoolDir' => Runner::tmpDir()], ['spoolMemory' => 0],
        ['timeouts' => Timeouts::interactive(), 'maxRecipients' => 1],
    ];
    foreach ($ok as $i => $args) {
        new Mailer(...($args + ['host' => 'smtp.example.com', 'connector' => $noConnect]));
        Assert::true(true, "case {$i}");
    }
});

dataset('construction: tlsMin values; 1.1 and 1.0 warn legacy-tls on every Result (§4.3)', [
    '1.2' => ['1.2', false], '1.3' => ['1.3', false], '1.1' => ['1.1', true], '1.0' => ['1.0', true],
], function (string $tlsMin, bool $legacy) use ($needsTls): void {
    $needsTls();
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup([]), ...MailerHarness::tx(false, MailerHarness::accepted()),
        ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465, 'tlsMin' => $tlsMin]);
    $result = $mailer->send(MailerHarness::message());
    Assert::same($legacy, \count(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'legacy-tls: '))) === 1);
    $mailer->close();
});

test('construction: the crypto mask per tlsMin names TLS 1.3 only when OpenSSL has it (§4.3, G6)', function (): void {
    $mask = static fn (string $tlsMin, int $version): int => (new \ReflectionMethod(Mailer::class, 'cryptoMask'))->invoke(null, $tlsMin, $version);
    $v3 = 0x30000000;
    $v102 = 0x1000214F;
    Assert::same([97, 65, 113, 121], [$mask('1.2', $v3), $mask('1.3', $v3), $mask('1.1', $v3), $mask('1.0', $v3)]);
    Assert::same([33, 49, 57], [$mask('1.2', $v102), $mask('1.1', $v102), $mask('1.0', $v102)], 'below OpenSSL 1.1.1: 33 alone for 1.2');
    Assert::same(\STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT, 97);
    foreach ([$mask('1.2', $v3), $mask('1.0', $v102)] as $m) {
        Assert::same(0, $m & ~(\STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT
            | \STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | \STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT), 'never TLS_CLIENT, SSLv23 or ANY bits');
    }
});

test('construction: without ext-openssl every TLS mode is ConfigException(extension: openssl); Tls::None still works (-n child)', function (): void {
    $script = '<?php require getenv("TEHSMTP_LIB");'
        . ' foreach (["StartTls", "Implicit", "Opportunistic"] as $mode) {'
        . '   try { new Tehsmtp\Mailer("smtp.example.com", tls: constant("Tehsmtp\\\\Tls::$mode")); echo "no exception\n"; }'
        . '   catch (Tehsmtp\ConfigException $e) { echo $e->extension, "|"; } }'
        . ' new Tehsmtp\Mailer("127.0.0.1", tls: Tehsmtp\Tls::None); echo "none ok";';
    $result = Child::run($script, [], [], null, 60.0, true);
    if (\str_contains($result['stdout'], 'no exception')) {
        skip('ext-openssl is compiled into this PHP, so a child without php.ini still has it');
    }
    Assert::same('openssl|openssl|openssl|none ok', $result['stdout'], Child::describe($result));
});

test('construction: an unserialized Dkim signer is a UsageException (§8.4)', function () use ($noConnect): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $signer = Dkim::rsa('example.com', 'rsa', 'file://' . Runner::rootDir() . '/tests/fixtures/dkim/rsa2048.pem');
    $poisoned = \unserialize(\serialize($signer));
    Assert::throws(UsageException::class, fn () => new Mailer('smtp.example.com', tls: Tls::None, dkim: $poisoned, connector: $noConnect));
    new Mailer('smtp.example.com', tls: Tls::None, dkim: [$signer, $signer], connector: $noConnect);
});

test('construction: invalid Timeouts are refused by Timeouts itself', function (): void {
    Assert::throws(ConfigException::class, fn () => new Timeouts(command: 0.0), null, 'command must be a positive');
    Assert::throws(ConfigException::class, fn () => new Timeouts(bodyTotal: \INF), null, 'bodyTotal');
});
