<?php
/**
 * Example 6: a local development relay (Mailpit, MailHog, smtp4dev; DESIGN §1 "Local development relay").
 *
 *     php examples/06-local-dev-relay.php
 *
 * Start a catch-all SMTP server on 127.0.0.1:1025 (for example `mailpit`), run this file, and read the
 * message in the relay's web page. Tls::None talks plaintext, which is fine to the loopback and nowhere
 * else. If your relay wants AUTH, add the last two options of the commented Mailer below:
 * plaintextAuth: PlaintextAuth::LoopbackOnly allows credentials in plaintext only when the CONNECTED peer
 * address is 127.0.0.0/8 or ::1, judged by the IP the kernel reports and never by the host name.
 *
 * The TEHSMTP_EXAMPLE_* lines are hooks for the test suite (see 01-simple.php): HOST, PORT, USER and
 * PASSWORD (set together they switch on the AUTH variant). Ignore them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Tls;

// ---- test hooks (ignore) ---------------------------------------------------------------------------
$env = static fn (string $name): ?string => (getenv('TEHSMTP_EXAMPLE_' . $name) ?: null);
$target = array_filter([
    'host' => $env('HOST'),
    'port' => $env('PORT') === null ? null : (int) $env('PORT'),
    'username' => $env('USER'),
    'password' => $env('PASSWORD'),
], static fn (mixed $value): bool => $value !== null);
if (isset($target['username'])) {
    $target['plaintextAuth'] = PlaintextAuth::LoopbackOnly;
}
// ----------------------------------------------------------------------------------------------------

$mailer = new Mailer(...($target + ['host' => '127.0.0.1', 'port' => 1025, 'tls' => Tls::None]));
// With a relay that wants AUTH:
// $mailer = new Mailer('127.0.0.1', port: 1025, tls: Tls::None, username: 'dev', password: 'dev',
//                      plaintextAuth: PlaintextAuth::LoopbackOnly);

$result = $mailer->send((new Message)
    ->from('dev@example.test')
    ->to('inbox@example.test')
    ->subject('Hello from the dev relay')
    ->text("It works.\n"));

echo 'Delivered to the relay: ', $result->messageId, "\n";
$mailer->close();
