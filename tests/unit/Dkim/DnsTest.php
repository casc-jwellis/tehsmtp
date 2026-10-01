<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Dkim;

require_once __DIR__ . '/DkimKit.php';

/*
 * The DNS helper and the alignment warning (§7.9): dnsName(), dnsValue() (RSA: base64 of the
 * SubjectPublicKeyInfo DER; Ed25519: base64 of the raw 32-byte key, RFC 8463 §4), dnsRecord()
 * (TXT strings of at most 255 characters, RFC 1035 §3.3.14), and "dkim-misaligned" when d= does
 * not relaxed-align with the From domain (RFC 7489 §3.1).
 */

/** The strings of a dnsRecord() line, in order. */
$txtStrings = static function (string $record): array {
    Assert::matches('/\A[a-z0-9._-]+\. IN TXT \( "[^"]+"(?: "[^"]+")* \)\z/', $record);
    \preg_match_all('/"([^"]*)"/', $record, $m);
    return $m[1];
};

dataset('DNS: dnsValue() and dnsRecord() for each key type', [
    'rsa 1024' => ['rsa1024.pem', 1],
    'rsa 2048' => ['rsa2048.pem', 2],
    'ed25519' => ['ed25519.b64', 1],
], function (string $keyFile, int $strings) use ($txtStrings): void {
    $dkim = $keyFile === 'ed25519.b64' ? DkimKit::ed25519() : DkimKit::rsa($keyFile);
    $value = $dkim->dnsValue();
    if ($keyFile === 'ed25519.b64') {
        $seed = DkimKit::fixture('ed25519.seed');
        Assert::same('v=DKIM1; k=ed25519; p=' . \base64_encode(\sodium_crypto_sign_publickey(\sodium_crypto_sign_seed_keypair($seed))), $value);
        Assert::same(32, \strlen((string) \base64_decode(\substr($value, 22), true)), 'the raw key, not SPKI DER (message pitfall 10)');
    } else {
        $der = (string) \base64_decode(\substr($value, 18), true);
        Assert::same("\x30", $der[0], 'SubjectPublicKeyInfo DER');
        $pem = "-----BEGIN PUBLIC KEY-----\n" . \wordwrap(\substr($value, 18), 64, "\n", true) . "\n-----END PUBLIC KEY-----\n";
        $public = \openssl_pkey_get_public($pem);
        Assert::true($public instanceof \OpenSSLAsymmetricKey, 'the p= value loads as a public key');
        $expected = \openssl_pkey_get_details(\openssl_pkey_get_private(DkimKit::fixture($keyFile)))['key'];
        Assert::same($expected, \openssl_pkey_get_details($public)['key']);
    }
    $record = $dkim->dnsRecord();
    Assert::true(\str_starts_with($record, $dkim->dnsName() . '. IN TXT ( "'));
    $parts = $txtStrings($record);
    Assert::count($strings, $parts);
    foreach ($parts as $part) {
        Assert::true(\strlen($part) <= 255, 'each TXT string is at most 255 characters');
    }
    Assert::same($value, \implode('', $parts), 'the strings concatenate to the value');
});

test('DNS: dnsName() is "<selector>._domainkey.<domain>", lower-cased', function (): void {
    Assert::same('rsa._domainkey.example.com', DkimKit::rsa()->dnsName());
    Assert::same('s2026._domainkey.mail.example.com', Dkim::rsa('Mail.Example.COM', 'S2026', DkimKit::fixture('rsa2048.pem'))->dnsName());
});

dataset('DNS: dkim-misaligned when d= does not relaxed-align with the From domain', [
    'same domain' => ['example.com', 'example.com', true],
    'case and a trailing dot' => ['example.com', 'EXAMPLE.com.', true],
    'From in a subdomain of d=' => ['example.com', 'mail.example.com', true],
    'd= in a subdomain of From' => ['mail.example.com', 'example.com', true],
    'another domain' => ['example.com', 'example.org', false],
    'a suffix that is not a parent' => ['example.com', 'badexample.com', false],
    'sibling subdomains (no public-suffix list: warned)' => ['a.example.com', 'b.example.com', false],
    'an empty From domain' => ['example.com', '', false],
], function (string $d, string $from, bool $aligned): void {
    $dkim = Dkim::rsa($d, 's', DkimKit::fixture('rsa2048.pem'));
    Assert::same($aligned, Dkim::aligned($d, $from));
    Assert::same($aligned, Dkim::aligned($from, $d), 'symmetric');
    $warning = $dkim->misalignment($from);
    if ($aligned) {
        Assert::same(null, $warning);
    } else {
        Assert::true(\str_starts_with((string) $warning, "dkim-misaligned: d={$d} does not align with the From domain"), (string) $warning);
    }
});

test('DNS: the misalignment warning shows a hostile From domain sanitised', function (): void {
    $warning = DkimKit::rsa()->misalignment("evil.example\r\nX-Injected: 1\x1B[31m");
    Assert::notContains("\r", (string) $warning);
    Assert::notContains("\x1B", (string) $warning);
    Assert::contains('evil.example\x0D\x0AX-Injected: 1\x1B[31m', (string) $warning);
});
