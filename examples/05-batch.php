<?php
/**
 * Example 5: several messages on one connection (DESIGN §1e, §3.8, §8.1).
 *
 *     SMTP_PASSWORD='...' php examples/05-batch.php
 *
 * One Mailer keeps one connection: it is opened lazily (or by connect(), to fail fast on TLS or
 * AUTH), probed with RSET after idle time, and replaced by a new one when the server hung up,
 * at most once per send() and only before anything was committed. What each send() can do:
 *
 *   returns a Result      at least one recipient succeeded, none is Unknown
 *   SmtpException         a definite failure: isTransient() says retry later, else fix or drop
 *   DeliveryUnknownException   the connection died after the message's final "." was sent: the
 *                         message MAY have been delivered. It is a sibling class, so `catch
 *                         (SmtpException)` can never catch it by accident. NEVER re-send it
 *                         automatically; a person decides.
 *
 * The logger gets every protocol line, already redacted (passwords are never in it).
 * The TEHSMTP_EXAMPLE_* lines are hooks for the test suite (see 01-simple.php); ignore them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Result;
use Tehsmtp\SmtpException;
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

// Stand-ins for your application: the list, the page for one subscriber, and what to do with an outcome.
$subscribers = [
    ['email' => 'ann@example.org', 'name' => 'Ann'],
    ['email' => 'bounce@example.org', 'name' => 'Bob'],      // the server will refuse this mailbox
    ['email' => 'later@example.org', 'name' => 'Carol'],     // the server will defer this one
    ['email' => 'review@example.org', 'name' => 'Dave'],     // the connection dies after "." for this one
    ['email' => 'erin@example.org', 'name' => 'Erin'],
];
$page = static fn (array $s): string => "<h1>September news</h1><p>Hello {$s['name']}!</p>";
$plain = static fn (array $s): string => "September news\n\nHello {$s['name']}!\n";
$markSent = static fn (array $s, string $id) => print("sent {$s['email']} {$id}\n");
$markNeedsReview = static fn (array $s, Result $r) => print("needs review {$s['email']} ({$r->unknown()[0]->address->email} is unknown)\n");
$requeueLater = static fn (array $s) => print("requeue {$s['email']}\n");
$markBounced = static fn (array $s, string $reply) => print("bounced {$s['email']} {$reply}\n");

$mailer = new Mailer(...($target + [
    'host' => 'smtp.example.com',
    'username' => 'news@example.com',
    'password' => getenv('SMTP_PASSWORD') ?: null,
    'logger' => static fn (string $line) => error_log($line),      // already redacted and sanitised
]));
$mailer->connect();                                                 // optional: fail fast on TLS or AUTH
$template = (new Message)->from('News <news@example.com>')->subject('September news');

foreach ($subscribers as $s) {
    $msg = (clone $template)->to($s['email'])->html($page($s))->text($plain($s));   // new Date, Message-ID, CIDs
    try {
        $r = $mailer->send($msg);                         // reused session: probe, RSET after idle, reconnect
        $markSent($s, $r->messageId);
    } catch (DeliveryUnknownException $e) {               // timeout or EOF after "." - POSSIBLY delivered
        $markNeedsReview($s, $e->result);                 // never re-send automatically
    } catch (SmtpException $e) {                          // can never be Unknown
        $e->isTransient() ? $requeueLater($s) : $markBounced($s, (string) $e->reply);
    }
}
$mailer->close();                                         // QUIT, then 221; never throws
