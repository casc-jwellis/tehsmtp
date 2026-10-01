<?php
/**
 * Example 2: HTML, attachments and an inline image (DESIGN §1b).
 *
 *     SMTP_PASSWORD='...' php examples/02-html-attachments.php
 *
 * What it shows: several recipients (To, Cc, and a Bcc that only the envelope knows), RFC 2047
 * for the non-ASCII subject, an inline image referenced from the HTML through its "cid:" URL, files
 * streamed from disk (never read whole into memory), a file name with a non-ASCII character
 * (RFC 2231 filename*), attachData() for bytes you already hold, and how to read the per-recipient
 * result and the warnings.
 *
 * The TEHSMTP_EXAMPLE_* lines are hooks for the test suite (see 01-simple.php); ignore them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

use Tehsmtp\Address;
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
    'username' => 'shop@example.com',
    'password' => getenv('SMTP_PASSWORD') ?: null,
]));

$trustedHeaderValue = 'Carla <carla@example.org>, dave@example.org';   // a list, from a header YOU trust
$csv = "sku,qty\nA-100,2\nB-200,1\n";

$msg = (new Message)                                       // new Message(random: $rng) for reproducible CIDs
    ->from('Shop <orders@example.com>')
    ->to('Ann Lee <ann@example.org>', 'bob@example.net')   // variadic; each string = one mailbox
    ->cc(...Address::parseList($trustedHeaderValue))       // lists ONLY through the explicit parser
    ->bcc('audit@example.com')                             // envelope only; never rendered
    ->subject('Your invoice №1042 ✔');                     // RFC 2047 applied automatically

$logo = $msg->embed(__DIR__ . '/assets/logo.png');         // "cid:<32 hex>@cid.invalid"
$msg->html("<p>Hello Ann,</p><img src=\"$logo\" alt=\"Shop\">")
    ->text("Hello Ann,\nyour invoice is attached.")        // text/plain first in the alternative
    ->attach(__DIR__ . '/assets/invoice-1042.pdf')         // streamed while rendering, never read whole
    ->attach(__DIR__ . '/assets/ueberweisung.pdf', name: 'Überweisung.pdf', type: 'application/pdf')   // RFC 2231 filename*
    ->attachData($csv, 'items.csv', 'text/csv');

$result = $mailer->send($msg);

echo 'Sent ', $result->messageId, ' (', count($result->accepted()), " accepted)\n";
foreach ($result->rejected() as $r) {
    echo "{$r->address->email} rejected: {$r->reply}\n";
}
foreach ($result->warnings as $w) {
    echo "warning: {$w}\n";                               // e.g. "cid-unreferenced: ..."
}
