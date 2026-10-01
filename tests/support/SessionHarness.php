<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Rendered;
use Tehsmtp\Session;
use Tehsmtp\Spool;
use Tehsmtp\Timeouts;

/**
 * Builds Sessions over ScriptedStreams for the Session, SASL, STARTTLS and epoch tests (§9.3):
 * the real Wire and Session run on top of the script, with a FixedClock and a logger that records
 * every line. Also a Rendered message and a test certificate for the pin and verifyPeer cases.
 *
 * A typical case:
 *
 *     [$s, $io, $log] = SessionHarness::ready(['C: RSET', 'S: 250 ok'], ['PIPELINING']);
 *     $s->reset();
 *     $io->assertDone();
 *
 * ready() plays the greeting and the EHLO exchange first ("S: 220 mx.test ESMTP",
 * "C: EHLO client.test", the 250 reply with the given extensions) and leaves the session Ready.
 */
final class SessionHarness
{
    public const HOST = 'mx.test';
    public const NAME = 'client.test';

    /** The verified TLS context a Mailer builds for Tls::StartTls and Tls::Implicit (§4.3). */
    public const VERIFIED = [
        'verify_peer' => true, 'verify_peer_name' => true, 'allow_self_signed' => false, 'peer_name' => self::HOST,
        'SNI_enabled' => true, 'disable_compression' => true, 'capture_peer_cert' => true,
    ];

    /** Opportunistic TLS: encryption without authentication (§4.1). */
    public const UNVERIFIED = ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true,
        'capture_peer_cert' => true];

    /** @var array{\OpenSSLCertificate, \OpenSSLCertificate, string, string}|null cached by certificates() */
    private static ?array $certificates = null;

    /**
     * A Session on one scripted connection, not yet opened.
     *
     * @param string|list<string>|ScriptedStream $script
     * @param array{timeouts?: Timeouts, verifyPeer?: ?\Closure, pins?: list<string>, clock?: FixedClock,
     *              local?: ?string, peer?: ?string, logger?: bool} $options logger false: no logger at all
     * @return array{Session, ScriptedStream, \ArrayObject<int, string>} the session, the stream and the logged lines
     */
    public static function session(string|array|ScriptedStream $script, array $options = []): array
    {
        $clock = $options['clock'] ?? ($script instanceof ScriptedStream ? $script->clock() : new FixedClock(step: 0.001));
        $io = $script instanceof ScriptedStream ? $script
            : new ScriptedStream($script, $clock, \array_key_exists('local', $options) ? $options['local'] : '192.0.2.1:50123',
                \array_key_exists('peer', $options) ? $options['peer'] : '192.0.2.25:25');
        $log = new \ArrayObject();
        $logger = ($options['logger'] ?? true) ? static function (string $line) use ($log): void {
            $log[] = $line;
        } : null;
        $session = new Session(new ScriptedConnector([$io], $clock), $options['timeouts'] ?? new Timeouts(), $clock, $logger,
            $options['verifyPeer'] ?? null, $options['pins'] ?? []);
        return [$session, $io, $log];
    }

    /**
     * open() with the usual test arguments; $options adds: port, implicit, ssl, crypto, requireTls,
     * requireAuth.
     */
    public static function open(Session $session, array $options = []): \Tehsmtp\Reply
    {
        return $session->open(self::HOST, $options['dial'] ?? self::HOST, $options['port'] ?? 25, $options['implicit'] ?? false,
            $options['ssl'] ?? [], $options['crypto'] ?? 0, null, $options['requireTls'] ?? false, $options['requireAuth'] ?? false);
    }

    /**
     * A Ready session: greeting and EHLO (with $extensions) are played before $script.
     *
     * @param list<string> $script
     * @param list<string> $extensions EHLO keyword lines, e.g. ['PIPELINING', 'SIZE 1000', 'AUTH PLAIN']
     * @return array{Session, ScriptedStream, \ArrayObject<int, string>}
     */
    public static function ready(array $script, array $extensions = ['PIPELINING', 'ENHANCEDSTATUSCODES'], array $options = []): array
    {
        [$session, $io, $log] = self::session(\array_merge(self::greeting(), self::ehlo($extensions), $script), $options);
        self::open($session, $options);
        $session->hello(self::NAME, $options['allowHelo'] ?? true);
        return [$session, $io, $log];
    }

    /** @return list<string> */
    public static function greeting(): array
    {
        return ['S: 220 mx.test ESMTP ready'];
    }

    /**
     * "C: EHLO client.test" and its 250 reply advertising $extensions.
     *
     * @param list<string> $extensions
     * @return list<string>
     */
    public static function ehlo(array $extensions): array
    {
        $lines = ['C: EHLO ' . self::NAME];
        $all = \array_merge(['mx.test greets client.test'], $extensions);
        foreach ($all as $i => $text) {
            $lines[] = 'S: 250' . ($i === \count($all) - 1 ? ' ' : '-') . $text;
        }
        return $lines;
    }

    /**
     * A rendered message (§6.1) in a php://temp spool. Skips while Rendered and Spool are not in
     * the library under test.
     */
    public static function rendered(
        string $body = "Hello\r\n",
        string $headers = "From: <a@example.test>\r\nTo: <b@example.test>\r\nSubject: test\r\n",
    ): Rendered {
        if (!\class_exists(Rendered::class) || !\class_exists(Spool::class)) {
            skip('Rendered and Spool are not in the library yet (src/Message.php)');
        }
        $spool = Spool::open(null, 1 << 20);
        if ($body !== '') {
            $spool->write($body);
        }
        return new Rendered($headers, $spool, \strlen($body), false, '<test@example.test>', []);
    }

    /**
     * A leaf certificate and its CA (EC P-256), made once per run, with the leaf's certificate
     * SHA-256 (hex) and SPKI SHA-256 (base64) for pins. Skips without ext-openssl.
     *
     * @return array{\OpenSSLCertificate, \OpenSSLCertificate, string, string} leaf, ca, sha256 hex, spki base64
     */
    public static function certificates(): array
    {
        if (!\extension_loaded('openssl')) {
            skip('ext-openssl is not loaded');
        }
        if (self::$certificates !== null) {
            return self::$certificates;
        }
        $dir = Runner::tempDir('session-certs');
        try {
            $cnf = "{$dir}/openssl.cnf";   // Windows has no default openssl.cnf (G27)
            \file_put_contents($cnf, "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\n"
                . "[v3_leaf]\nbasicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:mx.test\n");
            // private_key_bits means nothing for an EC key, but PHP checks it against 384 for every key type.
            $options = ['config' => $cnf, 'digest_alg' => 'sha256', 'private_key_type' => \OPENSSL_KEYTYPE_EC,
                'curve_name' => 'prime256v1', 'private_key_bits' => 2048];
            $caKey = \openssl_pkey_new($options);
            $ca = \openssl_csr_sign(\openssl_csr_new(['commonName' => 'tehsmtp session CA'], $caKey, $options), null, $caKey, 1,
                $options + ['x509_extensions' => 'v3_ca'], 1);
            $leafKey = \openssl_pkey_new($options);
            $leaf = \openssl_csr_sign(\openssl_csr_new(['commonName' => 'mx.test'], $leafKey, $options), $ca, $caKey, 1,
                $options + ['x509_extensions' => 'v3_leaf'], 2);
            if (!$ca instanceof \OpenSSLCertificate || !$leaf instanceof \OpenSSLCertificate) {
                Assert::fail('certificate generation failed');
            }
            while (\openssl_error_string() !== false) {
                // stale entries from the config lookups (G27)
            }
        } finally {
            Runner::removeTree($dir);
        }
        // The SPKI DER built by hand from the EC point (RFC 5480 §2), independent of the PEM path the
        // library takes: SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING 04 || X || Y }.
        $ec = \openssl_pkey_get_details(\openssl_pkey_get_public($leaf))['ec'];
        $point = "\x04" . \str_pad($ec['x'], 32, "\0", \STR_PAD_LEFT) . \str_pad($ec['y'], 32, "\0", \STR_PAD_LEFT);
        $der = \hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200') . $point;
        return self::$certificates = [$leaf, $ca, \hash('sha256', self::der($leaf)), \base64_encode(\hash('sha256', $der, true))];
    }

    /** The certificate's DER, from its PEM: what openssl_x509_fingerprint() hashes. */
    private static function der(\OpenSSLCertificate $certificate): string
    {
        \openssl_x509_export($certificate, $pem);
        return (string) \base64_decode((string) \preg_replace('/-----[A-Z ]+-----|\s+/', '', $pem), true);
    }

    /** Every logged line joined with "\n", for redaction checks. */
    public static function logText(\ArrayObject $log): string
    {
        return \implode("\n", $log->getArrayCopy());
    }
}
