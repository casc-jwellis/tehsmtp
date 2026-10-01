<?php
/**
 * Example 4: a DKIM-signed message (DESIGN §1d, §7).
 *
 *     SMTP_PASSWORD='...' DKIM_ED25519_SEED_B64='...' php examples/04-dkim.php
 *
 * Every message is rendered once, signed, self-verified and then sent byte for byte, so the
 * signature survives the trip. Two signers are listed here: Ed25519 (needs ext-sodium) and RSA
 * (needs ext-openssl); the first in the list ends up on top of the message. Without ext-sodium this
 * example signs with RSA only. The example also prints the DNS record each selector needs:
 * publish those TXT records at the names shown before you send real mail.
 *
 * Relays that rewrite Message-ID or Sender, or append a footer, break signatures (README, "DKIM").
 * The TEHSMTP_EXAMPLE_* lines are hooks for the test suite (see 01-simple.php), plus DKIM_KEY (a
 * path or "file://..." of the RSA key) and DKIM_ED25519 (the base64 seed); ignore them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

use Tehsmtp\Dkim;
use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Tls;

// ---- test hooks (ignore) ---------------------------------------------------------------------------
$env = static fn (string $name): ?string => (getenv('TEHSMTP_EXAMPLE_' . $name) ?: null);
$target = array_filter([
    'host' => $env('HOST'),
    'port' => $env('PORT') === null ? null : (int) $env('PORT'),
    'tls' => $env('TLS') === null ? null : Tls::from($env('TLS')),
    'caFile' => $env('CAFILE'),
    'username' => $env('USER'),
    'password' => $env('PASSWORD'),
], static fn (mixed $value): bool => $value !== null);
// ----------------------------------------------------------------------------------------------------

$rsa = Dkim::rsa('example.com', 's2026', $env('DKIM_KEY') ?? 'file:///etc/dkim/s2026.pem');   // rsa-sha256, relaxed/relaxed
$signers = [$rsa];
$ed = null;
if (extension_loaded('sodium')) {
    $ed = Dkim::ed25519('example.com', 'ed2026', $env('DKIM_ED25519') ?? (string) getenv('DKIM_ED25519_SEED_B64'));
    $signers = [$ed, $rsa];
}

$mailer = new Mailer(...($target + [
    'host' => 'smtp.example.com',
    'username' => 'me@example.com',
    'password' => getenv('SMTP_PASSWORD') ?: null,
    'dkim' => $signers,
]));

$result = $mailer->send((new Message)
    ->from('Me <me@example.com>')
    ->to('you@example.org')
    ->subject('Signed')
    ->text("This message carries one DKIM signature per signer.\n"));

echo 'Sent ', $result->messageId, ' with ', count($signers), " DKIM signature(s)\n";
foreach ($result->warnings as $w) {
    echo "warning: {$w}\n";                                   // e.g. "dkim-weak-key: ..." or "dkim-misaligned: ..."
}

foreach ($signers as $signer) {
    echo "\n", $signer->dnsRecord(), "\n";                     // s2026._domainkey.example.com. IN TXT ( "v=DKIM1; k=rsa; p=MIIB..." "..." )
}
