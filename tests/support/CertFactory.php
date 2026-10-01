<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/**
 * Test certificates for the TLS integration tests (§9.3): one CA, plus leaf certificates with any
 * common name, DNS and IP subject alternative names, validity and issuing CA, all EC P-256 (fast:
 * about 20 ms each). Everything is generated on first use under tests/.tmp/ and removed when the
 * PHP process ends; ServerProcess and the examples read the files by path. Verification then runs
 * for real through `caFile`.
 *
 *     $ca   = CertFactory::ca();                               // ['cert' => path, 'key' => path, 'sha256' => hex]
 *     $leaf = CertFactory::leaf('localhost');                  // CN localhost, SAN DNS:localhost, IP:127.0.0.1, IP:::1
 *     $leaf['both'];                                           // PEM file with certificate and key: a server's local_cert
 *     $leaf['sha256'];                                         // pin: SHA-256 of the certificate (hex)
 *     $leaf['pin'];                                            // pin: "sha256/<base64 SHA-256 of the SPKI>"
 *     CertFactory::leaf('expired', days: -1);                  // already expired
 *     CertFactory::leaf('rogue', issuer: CertFactory::rogue()) // signed by a CA nobody trusts
 *
 * The OpenSSL configuration is a minimal file passed as 'config': Windows has no default
 * openssl.cnf, and every openssl_pkey_new(), openssl_csr_new(), openssl_csr_sign() and
 * openssl_pkey_export() call needs it there (G27). The OpenSSL error queue is drained after each
 * generation so stale entries cannot confuse a later diagnostic.
 */
final class CertFactory
{
    /** @var array<string, array{cert: string, key: string, both: string, sha256: string, pin: string, pem: string, object: \OpenSSLCertificate, keyObject: \OpenSSLAsymmetricKey}> */
    private static array $issued = [];

    /** @var array<string, string> the arguments each leaf label was made with: a label names ONE certificate */
    private static array $arguments = [];

    private static ?string $dir = null;
    private static ?string $config = null;

    /** True when ext-openssl is loaded (every TLS test skips otherwise). */
    public static function available(): bool
    {
        return \extension_loaded('openssl');
    }

    /** Skips the current test without ext-openssl. */
    public static function require(): void
    {
        if (!self::available()) {
            skip('ext-openssl is not loaded');
        }
    }

    /**
     * The trusted CA: give 'cert' to Mailer(caFile: ...).
     *
     * @return array{cert: string, key: string, both: string, sha256: string, pin: string, pem: string, object: \OpenSSLCertificate, keyObject: \OpenSSLAsymmetricKey}
     */
    public static function ca(): array
    {
        return self::authority('ca', 'tehsmtp test CA');
    }

    /** A second CA that signs certificates nobody trusts (a rogue or intercepting CA). */
    public static function rogue(): array
    {
        return self::authority('rogue', 'tehsmtp rogue CA');
    }

    /**
     * A leaf certificate signed by the trusted CA (or $issuer).
     *
     * @param string       $label   file name stem; the same label returns the same certificate
     * @param string|null  $cn      common name (default: $label)
     * @param list<string> $san     subject alternative names as "DNS:name" or "IP:addr" (default: DNS:localhost,
     *                              IP:127.0.0.1, IP:::1); [] for none
     * @param int          $days    validity from now; negative: expired that many days ago
     * @param array|null   $issuer  a ca() or rogue() result
     * @return array{cert: string, key: string, both: string, sha256: string, pin: string, pem: string, object: \OpenSSLCertificate, keyObject: \OpenSSLAsymmetricKey}
     */
    public static function leaf(string $label, ?string $cn = null, ?array $san = null, int $days = 30, ?array $issuer = null): array
    {
        self::require();
        $key = "leaf:{$label}";
        $arguments = \serialize([$cn, $san, $days, $issuer['sha256'] ?? null]);
        if (isset(self::$issued[$key])) {
            if (self::$arguments[$key] !== $arguments) {
                throw new \LogicException("CertFactory::leaf('{$label}') was made with other arguments before: use a label per certificate");
            }
            return self::$issued[$key];
        }
        self::$arguments[$key] = $arguments;
        $san ??= ['DNS:localhost', 'IP:127.0.0.1', 'IP:::1'];
        $issuer ??= self::ca();
        $extensions = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
            . ($san === [] ? '' : 'subjectAltName=' . \implode(',', $san) . "\n") . "authorityKeyIdentifier=keyid\n";
        [$options, $cnf] = self::options("[v3_leaf]\n{$extensions}");
        $leafKey = self::check(\openssl_pkey_new($options), 'leaf key');
        $csr = self::check(\openssl_csr_new(['commonName' => $cn ?? $label], $leafKey, $options), 'csr');
        // A negative $days makes a certificate that expired: valid from 10 days before its notAfter.
        $certificate = self::sign($csr, $issuer, $options + ['x509_extensions' => 'v3_leaf'], $days, 100 + \count(self::$issued));
        return self::$issued[$key] = self::store($label, $certificate, $leafKey, $cnf);
    }

    /**
     * The PEM of a certificate without line-ending or trailing-whitespace differences, for comparing the PEM
     * strings verifyPeer receives with a file.
     */
    public static function normalizePem(string $pem): string
    {
        return \trim(\str_replace("\r\n", "\n", $pem));
    }

    // ---- internals -----------------------------------------------------------------------------

    private static function authority(string $label, string $cn): array
    {
        self::require();
        $key = "ca:{$label}";
        if (isset(self::$issued[$key])) {
            return self::$issued[$key];
        }
        [$options, $cnf] = self::options("[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            . "subjectKeyIdentifier=hash\n");
        $caKey = self::check(\openssl_pkey_new($options), 'CA key');
        $csr = self::check(\openssl_csr_new(['commonName' => $cn], $caKey, $options), 'CA csr');
        $certificate = self::check(\openssl_csr_sign($csr, null, $caKey, 365, $options + ['x509_extensions' => 'v3_ca'],
            \count(self::$issued) + 1), 'CA certificate');
        return self::$issued[$key] = self::store($label, $certificate, $caKey, $cnf);
    }

    /**
     * Signs $csr with $issuer. PHP's openssl_csr_sign() takes a validity in days and starts it now,
     * so a negative $days (an expired certificate) is a validity of 0 days: notBefore equals
     * notAfter, and OpenSSL's verifier treats a certificate whose notAfter is not after the
     * current time as expired (checked by TlsTest's expired-certificate case).
     */
    private static function sign(\OpenSSLCertificateSigningRequest|string $csr, array $issuer, array $options, int $days, int $serial): \OpenSSLCertificate
    {
        return self::check(\openssl_csr_sign($csr, $issuer['object'], $issuer['keyObject'], \max(0, $days), $options, $serial),
            'leaf certificate');
    }

    /**
     * @return array{array<string, mixed>, string} the openssl_* options and the config file path
     */
    private static function options(string $sections): array
    {
        $cnf = self::directory() . '/openssl-' . \md5($sections) . '.cnf';
        if (!\is_file($cnf)) {
            \file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n{$sections}");
        }
        // private_key_bits means nothing for an EC key, but PHP checks it against 384 for every key type.
        return [['config' => $cnf, 'digest_alg' => 'sha256', 'private_key_type' => \OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1',
            'private_key_bits' => 2048], $cnf];
    }

    /**
     * Writes the files of one certificate and computes its pins.
     *
     * @return array{cert: string, key: string, both: string, sha256: string, pin: string, pem: string, object: \OpenSSLCertificate, keyObject: \OpenSSLAsymmetricKey}
     */
    private static function store(string $label, \OpenSSLCertificate $certificate, \OpenSSLAsymmetricKey $key, string $cnf): array
    {
        if (!\openssl_x509_export($certificate, $pem) || !\openssl_pkey_export($key, $keyPem, null, ['config' => $cnf])) {
            Assert::fail("exporting the {$label} certificate failed");
        }
        $details = \openssl_pkey_get_details(self::check(\openssl_pkey_get_public($pem), 'public key'));
        $spki = \base64_decode((string) \preg_replace('/-----[A-Z ]+-----|\s+/', '', (string) ($details['key'] ?? '')), true);
        $der = \base64_decode((string) \preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), true);
        if ($spki === false || $der === false) {
            Assert::fail("the {$label} certificate PEM is malformed");
        }
        $dir = self::directory();
        $paths = ['cert' => "{$dir}/{$label}.crt", 'key' => "{$dir}/{$label}.key", 'both' => "{$dir}/{$label}.pem"];
        \file_put_contents($paths['cert'], $pem);
        \file_put_contents($paths['key'], $keyPem);
        \file_put_contents($paths['both'], $pem . $keyPem);
        while (\openssl_error_string() !== false) {
            // stale entries from the config lookups; they would confuse later diagnostics (G27)
        }
        return $paths + ['sha256' => \hash('sha256', $der), 'pin' => 'sha256/' . \base64_encode(\hash('sha256', $spki, true)),
            'pem' => $pem, 'object' => $certificate, 'keyObject' => $key];
    }

    /** @template T @param T|false $value @return T */
    private static function check(mixed $value, string $what): mixed
    {
        if ($value === false) {
            $errors = [];
            while (($error = \openssl_error_string()) !== false) {
                $errors[] = $error;
            }
            Assert::fail("CertFactory: generating the {$what} failed: " . \implode('; ', $errors));
        }
        return $value;
    }

    /** The scratch directory, created on first use and removed at shutdown. */
    private static function directory(): string
    {
        if (self::$dir === null) {
            self::$dir = Runner::tempDir('certs');
            $dir = self::$dir;
            \register_shutdown_function(static function () use ($dir): void {
                Runner::removeTree($dir);
            });
        }
        return self::$dir;
    }
}
