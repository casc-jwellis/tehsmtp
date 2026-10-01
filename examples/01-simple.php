<?php
/**
 * Example 1: a simple text email (README quick start; DESIGN §1a).
 *
 *     SMTP_PASSWORD='...' php examples/01-simple.php
 *
 * The defaults do the safe thing: port 587 with STARTTLS (required; if the server does not offer it,
 * nothing is sent), the certificate chain and the name smtp.example.com verified, AUTH (PLAIN, else
 * LOGIN) only inside verified TLS, a fresh connection closed at the end.
 *
 * The TEHSMTP_EXAMPLE_* lines exist so the test suite can run this very file against its fake
 * server (tests/integration/ExamplesTest.php): HOST, PORT, TLS (none, starttls, implicit or
 * opportunistic), CAFILE, USER, PASSWORD. Leave them unset; the README shows the example without them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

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

$mailer = new Mailer(...($target + [
    'host' => 'smtp.example.com',
    'username' => 'me@example.com',
    'password' => getenv('SMTP_PASSWORD') ?: null,
]));

$result = $mailer->send((new Message)
    ->from('Me <me@example.com>')
    ->to('you@example.org')                 // a string is exactly ONE mailbox
    ->subject('Hello')
    ->text("Hi!\nBye."));                   // LF is fine; normalised to CRLF when rendered

echo $result->messageId, "\n";
