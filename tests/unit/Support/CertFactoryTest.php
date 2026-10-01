<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * Self-tests of CertFactory (§9.3): the TLS integration tests trust its certificates and pins, so each
 * property they rely on is checked here with OpenSSL directly: the CA is a CA, the leaf chains to it (and
 * a rogue-signed leaf does not), the names and IP addresses are in the SAN, an "expired" leaf is expired, the
 * two pin formats are what the library computes, and the files a server needs exist. Skipped without ext-openssl.
 */

/** The subject alternative names of a PEM certificate, as OpenSSL prints them. */
$san = static fn (string $pem): string => (string) (\openssl_x509_parse($pem)['extensions']['subjectAltName'] ?? '');

test('CertFactory: the CA is a CA and signs the leaf; the rogue CA is a different one whose leaves do not verify against ours', function (): void {
    CertFactory::require();
    $ca = CertFactory::ca();
    $rogue = CertFactory::rogue();
    $leaf = CertFactory::leaf('localhost');
    $rogueLeaf = CertFactory::leaf('rogue-signed', issuer: $rogue);
    Assert::contains('CA:TRUE', \openssl_x509_parse($ca['pem'])['extensions']['basicConstraints']);
    Assert::same('tehsmtp test CA', \openssl_x509_parse($ca['pem'])['subject']['CN']);
    Assert::true($ca['sha256'] !== $rogue['sha256']);
    // openssl_x509_checkpurpose() gives true, false, or -1 on an error: only === true is a success.
    Assert::same(true, \openssl_x509_checkpurpose($leaf['pem'], \X509_PURPOSE_SSL_SERVER, [$ca['cert']]), 'the leaf chains to the CA');
    Assert::same(false, \openssl_x509_checkpurpose($rogueLeaf['pem'], \X509_PURPOSE_SSL_SERVER, [$ca['cert']]), 'a rogue-signed leaf does not');
    Assert::same(true, \openssl_x509_checkpurpose($rogueLeaf['pem'], \X509_PURPOSE_SSL_SERVER, [$rogue['cert']]), 'it chains to its own CA');
    while (\openssl_error_string() !== false) {
        // the checks above leave queue entries (G27)
    }
});

test('CertFactory: names, IP addresses and validity: the default leaf names localhost, 127.0.0.1 and ::1; days controls expiry', function () use ($san): void {
    CertFactory::require();
    $leaf = CertFactory::leaf('localhost');
    $names = $san($leaf['pem']);
    Assert::contains('DNS:localhost', $names);
    Assert::contains('IP Address:127.0.0.1', $names);
    Assert::true(\str_contains($names, 'IP Address:0:0:0:0:0:0:0:1') || \str_contains($names, 'IP Address:::1'), $names);
    Assert::same('localhost', \openssl_x509_parse($leaf['pem'])['subject']['CN']);
    $custom = CertFactory::leaf('custom-names', cn: 'mail.example.test', san: ['DNS:mail.example.test', 'DNS:smtp.example.test']);
    Assert::same('mail.example.test', \openssl_x509_parse($custom['pem'])['subject']['CN']);
    Assert::same('DNS:mail.example.test, DNS:smtp.example.test', $san($custom['pem']));
    $none = CertFactory::leaf('no-san', san: []);
    Assert::same('', $san($none['pem']));
    $fresh = \openssl_x509_parse($leaf['pem']);
    Assert::true($fresh['validTo_time_t'] - \time() > 25 * 86400, 'thirty days');
    $expired = CertFactory::leaf('expired', days: -1);
    Assert::true(\openssl_x509_parse($expired['pem'])['validTo_time_t'] <= \time(), 'an expired certificate');
    Assert::same($leaf['pem'], CertFactory::leaf('localhost')['pem'], 'the same label is the same certificate');
});

test('CertFactory: the pins are the SHA-256 of the certificate (hex) and of the SubjectPublicKeyInfo ("sha256/" + base64)', function (): void {
    CertFactory::require();
    $leaf = CertFactory::leaf('localhost');
    Assert::same(\openssl_x509_fingerprint($leaf['pem'], 'sha256'), $leaf['sha256']);
    Assert::matches('/\A[0-9a-f]{64}\z/', $leaf['sha256']);
    $details = \openssl_pkey_get_details(\openssl_pkey_get_public($leaf['pem']));
    $der = \base64_decode((string) \preg_replace('/-----[A-Z ]+-----|\s+/', '', $details['key']), true);
    Assert::same('sha256/' . \base64_encode(\hash('sha256', (string) $der, true)), $leaf['pin']);
    Assert::true($leaf['pin'] !== CertFactory::leaf('expired', days: -1)['pin']);
});

test('CertFactory: the files a server needs exist: a certificate, its key, and one file with both (local_cert)', function (): void {
    CertFactory::require();
    $leaf = CertFactory::leaf('localhost');
    foreach (['cert', 'key', 'both'] as $file) {
        Assert::true(\is_file($leaf[$file]), $file);
    }
    $both = (string) \file_get_contents($leaf['both']);
    Assert::contains('BEGIN CERTIFICATE', $both);
    Assert::true(\str_contains($both, 'PRIVATE KEY'));
    Assert::same(CertFactory::normalizePem($leaf['pem']), CertFactory::normalizePem((string) \file_get_contents($leaf['cert'])));
    Assert::true(\openssl_x509_check_private_key($leaf['pem'], (string) \file_get_contents($leaf['key'])), 'the key belongs to the certificate');
    Assert::true(\str_contains(Runner::relative($leaf['cert']), 'tests/.tmp/certs-'), 'generated under tests/.tmp');
    Assert::same("a\nb", CertFactory::normalizePem("a\r\nb\r\n"));
});
