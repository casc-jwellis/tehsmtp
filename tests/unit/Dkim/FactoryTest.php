<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;
use Tehsmtp\Secret;

require_once __DIR__ . '/DkimKit.php';

/*
 * The Dkim factories (§2.5, §7.4, §7.5, §7.8): every key format, the key checks, the d=/s=,
 * canonicalization, header-list and expiry validation, the warnings, and the missing-extension
 * errors. Every accepted key is proven by a signature the independent oracle verifies.
 */

/** The DNS p= value of a PEM public key. */
$spki = static fn (string $pem): string => (string) \preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem);

/** Signs the kit's message and asks the oracle. */
$verifies = static fn (Dkim $dkim): bool => DkimVerifier::allValid(DkimKit::signed($dkim, DkimKit::HEADERS, DkimKit::BODY), DkimKit::keys($dkim));

// ---------------------------------------------------------------------------------------------
// RSA keys
// ---------------------------------------------------------------------------------------------

dataset('Dkim::rsa loads every key format', [
    'PKCS#8 PEM' => [static fn () => DkimKit::fixture('rsa2048.pem'), null, 2048],
    'PKCS#1 PEM' => [static fn () => DkimKit::fixture('rsa2048-pkcs1.pem'), null, 2048],
    'encrypted PKCS#8 PEM with a string passphrase' => [static fn () => DkimKit::fixture('rsa2048-encrypted.pem'), DkimKit::PASSPHRASE, 2048],
    'encrypted PKCS#8 PEM with a Secret passphrase' => [static fn () => DkimKit::fixture('rsa2048-encrypted.pem'), 'secret', 2048],
    'PKCS#8 DER' => [static fn () => DkimKit::fixture('rsa2048.der'), null, 2048],
    'PKCS#1 DER' => [static fn () => DkimKit::fixture('rsa1024-pkcs1.der'), null, 1024],
    'file:// PEM' => [static fn () => 'file://' . DkimKit::path('rsa2048.pem'), null, 2048],
    'file:// DER' => [static fn () => 'file://' . DkimKit::path('rsa1024-pkcs1.der'), null, 1024],
    'file:// encrypted PEM' => [static fn () => 'file://' . DkimKit::path('rsa2048-encrypted.pem'), DkimKit::PASSPHRASE, 2048],
    'a Secret holding PEM' => [static fn () => Secret::of(DkimKit::fixture('rsa2048-pkcs1.pem')), null, 2048],
    'an OpenSSLAsymmetricKey' => [static fn () => \openssl_pkey_get_private(DkimKit::fixture('rsa2048.pem')), null, 2048],
    'a PEM with CRLF line ends and surrounding text' => [static fn () => "key:\r\n" . \str_replace("\n", "\r\n", DkimKit::fixture('rsa2048.pem')) . "\r\n", null, 2048],
], function (\Closure $key, ?string $passphrase, int $bits) use ($spki, $verifies): void {
    $pass = $passphrase === 'secret' ? Secret::of(DkimKit::PASSPHRASE) : $passphrase;
    $dkim = Dkim::rsa('example.com', 'rsa', $key(), $pass);
    Assert::same('rsa-sha256', $dkim->algorithm);
    $public = $bits === 2048 ? DkimKit::fixture('rsa2048-public.pem')
        : (string) \openssl_pkey_get_details(\openssl_pkey_get_private(DkimKit::fixture('rsa1024.pem')))['key'];
    Assert::same('v=DKIM1; k=rsa; p=' . $spki($public), $dkim->dnsValue());
    Assert::same($bits < 2048 ? ["dkim-weak-key: RSA {$bits} bits < 2048 recommended"] : [], $dkim->warnings);
    Assert::true($verifies($dkim), 'the oracle verifies a signature made with it');
    if ($pass instanceof Secret) {
        Assert::same(DkimKit::PASSPHRASE, $pass->reveal(), "the caller's Secret is never wiped");
    }
});

test('Dkim::rsa: a 1024-bit key warns dkim-weak-key (RFC 8301 §3.2); 2048 bits does not', function (): void {
    Assert::same(['dkim-weak-key: RSA 1024 bits < 2048 recommended'], DkimKit::rsa('rsa1024.pem')->warnings);
    Assert::same([], DkimKit::rsa('rsa2048.pem')->warnings);
});

dataset('Dkim::rsa refuses bad keys with a ConfigException', [
    'an empty string' => [static fn () => '', null, 'the DKIM key is empty'],
    'an empty Secret' => [static fn () => Secret::of(''), null, 'the DKIM key is empty'],
    'text that is neither PEM nor DER' => [static fn () => 'not a key at all', null, 'neither PEM nor DER; for a key file, pass "file://"'],
    'a path without file://' => [static fn () => DkimKit::path('rsa2048.pem'), null, 'pass "file://" followed by its path'],
    'a missing file' => [static fn () => 'file://' . DkimKit::path('no-such-key.pem'), null, 'does not exist or is not a file'],
    'a directory' => [static fn () => 'file://' . Runner::rootDir() . '/tests/fixtures/dkim', null, 'does not exist or is not a file'],
    'an encrypted key without a passphrase' => [static fn () => DkimKit::fixture('rsa2048-encrypted.pem'), null, 'encrypted: pass its passphrase'],
    'an encrypted key with a wrong passphrase' => [static fn () => DkimKit::fixture('rsa2048-encrypted.pem'), 'wrong', 'could not load the DKIM RSA key (is the passphrase right?)'],
    'an OpenSSH key' => [static fn () => DkimKit::fixture('openssh-rsa.key'), null, 'OpenSSH format'],
    'a public key PEM' => [static fn () => DkimKit::fixture('rsa2048-public.pem'), null, 'is a PUBLIC KEY: pass the private key'],
    'a public key object' => [static fn () => \openssl_pkey_get_public(DkimKit::fixture('rsa2048-public.pem')), null, 'is a public key: pass the private key'],
    'an EC key PEM' => [static fn () => DkimKit::fixture('ec-p256.pem'), null, 'not an RSA key (an EC key)'],
    'an EC key object' => [static fn () => \openssl_pkey_get_private(DkimKit::fixture('ec-p256.pem')), null, 'not an RSA key (an EC key)'],
    'an Ed25519 PKCS#8 key' => [static fn () => DkimKit::fixture('ed25519-pkcs8.pem'), null, 'not an RSA key'],
    'a 512-bit key' => [static fn () => DkimKit::fixture('rsa512.pem'), null, 'has 512 bits: DKIM requires at least 1024'],
    'a PEM with a corrupt body' => [static fn () => \str_replace('MII', 'M!!', DkimKit::fixture('rsa2048.pem')), null, 'could not load the DKIM RSA key'],
    'truncated DER' => [static fn () => \substr(DkimKit::fixture('rsa2048.der'), 0, 300), null, 'could not load the DKIM RSA key'],
], function (\Closure $key, ?string $passphrase, string $message): void {
    $material = $key();
    $e = Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', 'rsa', $material, $passphrase), null, $message);
    Assert::same(null, $e->extension);
    foreach (\explode("\n", \is_string($material) ? $material : '') as $line) {
        if (\strlen($line) >= 40 && !\str_starts_with($line, '-----')) {
            Assert::notContains($line, $e->getMessage(), 'no key material in the message');
        }
    }
});

// ---------------------------------------------------------------------------------------------
// Ed25519 keys
// ---------------------------------------------------------------------------------------------

/** The Ed25519 fixture key as [seed, public key]. */
$edKey = static function (): array {
    DkimKit::needSodium();
    $seed = DkimKit::fixture('ed25519.seed');
    return [$seed, \sodium_crypto_sign_publickey(\sodium_crypto_sign_seed_keypair($seed))];
};

dataset('Dkim::ed25519 loads every key format', [
    'a 32-byte seed' => [static fn (string $seed, string $pk) => $seed],
    'a 64-byte secret key' => [static fn (string $seed, string $pk) => $seed . $pk],
    'base64 of the seed, with a trailing newline' => [static fn (string $seed, string $pk) => DkimKit::fixture('ed25519.b64')],
    'base64 of the secret key' => [static fn (string $seed, string $pk) => \base64_encode($seed . $pk)],
    'PKCS#8 PEM (RFC 8410)' => [static fn (string $seed, string $pk) => DkimKit::fixture('ed25519-pkcs8.pem')],
    'file:// raw seed' => [static fn (string $seed, string $pk) => 'file://' . DkimKit::path('ed25519.seed')],
    'file:// base64' => [static fn (string $seed, string $pk) => 'file://' . DkimKit::path('ed25519.b64')],
    'file:// PKCS#8' => [static fn (string $seed, string $pk) => 'file://' . DkimKit::path('ed25519-pkcs8.pem')],
    'a Secret holding the seed' => [static fn (string $seed, string $pk) => Secret::of($seed)],
], function (\Closure $key) use ($edKey, $verifies): void {
    [$seed, $pk] = $edKey();
    $material = $key($seed, $pk);
    $dkim = Dkim::ed25519('example.com', 'ed', $material);
    Assert::same('ed25519-sha256', $dkim->algorithm);
    Assert::same('v=DKIM1; k=ed25519; p=' . \base64_encode($pk), $dkim->dnsValue());
    Assert::same([], $dkim->warnings);
    Assert::true($verifies($dkim), 'the oracle verifies a signature made with it');
    if ($material instanceof Secret) {
        Assert::same($seed, $material->reveal(), "the caller's Secret is never wiped");
    }
});

test('Dkim::ed25519 never changes the caller\'s key string', function () use ($edKey): void {
    [$seed, $pk] = $edKey();
    $raw = $seed . $pk;
    $copy = $raw;
    Dkim::ed25519('example.com', 'ed', $raw);
    Assert::same($copy, $raw);
});

dataset('Dkim::ed25519 refuses bad keys with a ConfigException', [
    'an empty key' => [static fn (string $seed, string $pk) => '', 'the DKIM key is empty'],
    'a 64-byte key whose public half does not match' => [static fn (string $seed, string $pk) => $seed . \strrev($pk), 'its public half does not match its seed'],
    'a hex seed (64 characters)' => [static fn (string $seed, string $pk) => \bin2hex($seed), 'hex2bin()'],
    'base64 of 31 bytes' => [static fn (string $seed, string $pk) => \base64_encode(\substr($seed, 1)), 'must be a 32-byte seed'],
    'not base64' => [static fn (string $seed, string $pk) => 'this is not a key!', 'must be a 32-byte seed'],
    'an RSA PKCS#8 key' => [static fn (string $seed, string $pk) => DkimKit::fixture('rsa2048.pem'), 'not an Ed25519 PKCS#8 key'],
    'an RSA PKCS#1 key' => [static fn (string $seed, string $pk) => DkimKit::fixture('rsa2048-pkcs1.pem'), 'must be an unencrypted PKCS#8 "PRIVATE KEY"'],
    'an EC key' => [static fn (string $seed, string $pk) => DkimKit::fixture('ec-p256.pem'), 'not an Ed25519 PKCS#8 key'],
    'an OpenSSH key' => [static fn (string $seed, string $pk) => DkimKit::fixture('openssh-rsa.key'), 'OpenSSH format'],
    'a public key PEM' => [static fn (string $seed, string $pk) => DkimKit::fixture('rsa2048-public.pem'), 'pass the private key'],
    'a missing file' => [static fn (string $seed, string $pk) => 'file://' . DkimKit::path('no-such.seed'), 'does not exist or is not a file'],
], function (\Closure $key, string $message) use ($edKey): void {
    [$seed, $pk] = $edKey();
    $material = $key($seed, $pk);
    $e = Assert::throws(ConfigException::class, fn () => Dkim::ed25519('example.com', 'ed', $material), null, $message);
    Assert::notContains(\base64_encode($seed), $e->getMessage());
    Assert::notContains(\bin2hex($seed), $e->getMessage());
});

test('Dkim::ed25519 in this process: works with ext-sodium, else ConfigException(extension: "sodium") before any other check', function () use ($verifies): void {
    if (\extension_loaded('sodium')) {
        Assert::true($verifies(DkimKit::ed25519()));
        return;
    }
    $e = Assert::throws(ConfigException::class, fn () => Dkim::ed25519('not a domain', '', ''), null, 'needs ext-sodium');
    Assert::same('sodium', $e->extension);
});

test('Dkim without extensions (php -n): rsa() and ed25519() throw ConfigException naming openssl and sodium', function (): void {
    // "php -n" loads no php.ini, so the shared extensions (openssl and sodium on this build) are absent.
    $dir = Runner::tempDir('dkim-no-extensions');
    try {
        \file_put_contents("{$dir}/probe.php", <<<'PHP'
            <?php
            declare(strict_types=1);
            require $argv[1];
            $result = ['openssl' => extension_loaded('openssl'), 'sodium' => extension_loaded('sodium')];
            $calls = [
                'rsa' => static fn () => Tehsmtp\Dkim::rsa('bad domain', '', ''),
                'ed25519' => static fn () => Tehsmtp\Dkim::ed25519('bad domain', '', ''),
            ];
            foreach ($calls as $name => $call) {
                try {
                    $call();
                    $result[$name] = 'no exception';
                } catch (Tehsmtp\ConfigException $e) {
                    $result[$name] = [$e->extension, $e->getMessage()];
                }
            }
            echo json_encode($result);
            PHP);
        $command = [\PHP_BINARY, '-n', '-d', 'error_reporting=-1', '-d', 'display_errors=stderr', "{$dir}/probe.php", Runner::libFile()];
        $process = \proc_open($command, [1 => ['file', "{$dir}/out", 'w'], 2 => ['file', "{$dir}/err", 'w']], $pipes);
        Assert::true(\is_resource($process));
        $exit = \proc_close($process);
        $stderr = (string) \file_get_contents("{$dir}/err");
        Assert::same([0, ''], [$exit, $stderr]);
        $result = \json_decode((string) \file_get_contents("{$dir}/out"), true);
    } finally {
        Runner::removeTree($dir);
    }
    if ($result['openssl'] || $result['sodium']) {
        skip('this PHP build has openssl or sodium compiled in');
    }
    Assert::same('openssl', $result['rsa'][0]);
    Assert::contains('needs ext-openssl', $result['rsa'][1]);
    Assert::same('sodium', $result['ed25519'][0]);
    Assert::contains('needs ext-sodium', $result['ed25519'][1]);
});

// ---------------------------------------------------------------------------------------------
// d=, s=, c= and expiry
// ---------------------------------------------------------------------------------------------

test('Dkim: d= and s= are lower-cased; multi-label selectors are fine', function (): void {
    $dkim = Dkim::rsa('Mail.EXAMPLE.com', 'S2026.EU', DkimKit::fixture('rsa2048.pem'));
    Assert::same('mail.example.com', $dkim->domain);
    Assert::same('s2026.eu', $dkim->selector);
    Assert::same('s2026.eu._domainkey.mail.example.com', $dkim->dnsName());
    Assert::same('xn--bcher-kva.example', Dkim::rsa('xn--bcher-kva.example', 's', DkimKit::fixture('rsa2048.pem'))->domain);
});

dataset('Dkim: an invalid d= is a ConfigException', [
    'one label' => ['example', 'not valid'],
    'a trailing dot' => ['example.com.', 'not valid'],
    'an empty label' => ['a..example', 'not valid'],
    'a leading hyphen' => ['-a.example', 'not valid'],
    'a trailing hyphen' => ['a-.example', 'not valid'],
    'an underscore' => ['a_b.example', 'not valid'],
    'a space' => ['a b.example', 'not valid'],
    'CRLF' => ["example.com\r\nX: y", 'not valid'],
    'a 64-character label' => [\str_repeat('a', 64) . '.example', 'not valid'],
    'longer than 253' => [\implode('.', \array_fill(0, 64, 'abc')) . '.example', 'not valid'],
    'a U-label' => ["b\xC3\xBCcher.example", 'give the A-label (xn--...)'],
    'empty' => ['', 'not valid'],
], function (string $domain, string $message): void {
    Assert::throws(ConfigException::class, fn () => Dkim::rsa($domain, 's', DkimKit::fixture('rsa2048.pem')), null, $message);
});

dataset('Dkim: an invalid s= is a ConfigException', [
    'empty' => [''],
    'an underscore' => ['s_1'],
    'a trailing dot' => ['s1.'],
    'a leading dot' => ['.s1'],
    'a colon' => ['s:1'],
    'a semicolon' => ['s;1'],
    'non-ASCII' => ["s\xC3\xA9"],
], function (string $selector): void {
    Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', $selector, DkimKit::fixture('rsa2048.pem')), null, 'selector (s=)');
});

test('Dkim: a DNS name over 253 characters is a ConfigException', function (): void {
    $selector = \implode('.', \array_fill(0, 26, 'selector'));   // 233 characters; 256 with "._domainkey.example.com"
    Assert::throws(ConfigException::class, fn () => Dkim::rsa('example.com', $selector, DkimKit::fixture('rsa2048.pem')), null, 'longer than 253');
});

dataset('Dkim: canonicalization accepts the four pairs and the bare forms (RFC 6376 §3.5)', [
    'relaxed/relaxed' => ['relaxed/relaxed', 'relaxed/relaxed'],
    'relaxed/simple' => ['relaxed/simple', 'relaxed/simple'],
    'simple/relaxed' => ['simple/relaxed', 'simple/relaxed'],
    'simple/simple' => ['simple/simple', 'simple/simple'],
    'bare relaxed means relaxed/simple' => ['relaxed', 'relaxed/simple'],
    'bare simple' => ['simple', 'simple/simple'],
    'case-insensitive' => ['Relaxed/SIMPLE', 'relaxed/simple'],
], function (string $given, string $emitted) use ($verifies): void {
    $dkim = DkimKit::rsa(canonicalization: $given);
    Assert::same($emitted, $dkim->__debugInfo()['canonicalization']);
    Assert::same($emitted, DkimKit::tag(DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY), 'c'));
    Assert::true($verifies($dkim));
});

dataset('Dkim: an unknown canonicalization is a ConfigException', [
    [''], ['relaxed/'], ['/relaxed'], ['nofws'], ['relaxed/relaxed/relaxed'], ['relaxed / relaxed'],
], function (string $c): void {
    Assert::throws(ConfigException::class, fn () => DkimKit::rsa(canonicalization: $c), null, 'canonicalization');
});

test('Dkim: expireAfter sets x= = t= + expireAfter, and warns below 5 days', function (): void {
    $week = DkimKit::rsa(expireAfter: 7 * 86400);
    Assert::same([], $week->warnings);
    $field = DkimKit::sign($week, DkimKit::HEADERS, DkimKit::BODY);
    Assert::same((string) DkimKit::TIME, DkimKit::tag($field, 't'));
    Assert::same((string) (DkimKit::TIME + 7 * 86400), DkimKit::tag($field, 'x'));
    Assert::same([], DkimKit::rsa(expireAfter: 432000)->warnings, 'exactly 5 days');
    Assert::same(['dkim-short-expiry: x= is 3600 s after t=; under 5 days, a message still queued for retry can arrive with an expired signature'],
        DkimKit::rsa(expireAfter: 3600)->warnings);
    Assert::same(null, DkimKit::tag(DkimKit::sign(DkimKit::rsa(), DkimKit::HEADERS, DkimKit::BODY), 'x'), 'no x= by default');
});

dataset('Dkim: an expireAfter that is not 1 to 999999999999 seconds is a ConfigException', [[0], [-1], [1000000000000]], function (int $seconds): void {
    Assert::throws(ConfigException::class, fn () => DkimKit::rsa(expireAfter: $seconds), null, 'expireAfter');
});

test('Dkim: warnings combine (weak key and short expiry)', function (): void {
    Assert::same([
        'dkim-short-expiry: x= is 60 s after t=; under 5 days, a message still queued for retry can arrive with an expired signature',
        'dkim-weak-key: RSA 1024 bits < 2048 recommended',
    ], DkimKit::rsa('rsa1024.pem', expireAfter: 60)->warnings);
});
