<?php
/**
 * Example 3: XOAUTH2 through Gmail with STARTTLS (DESIGN §1c).
 *
 *     php examples/03-gmail-xoauth2.php
 *
 * Setting oauthToken selects XOAUTH2. tehsmtp never talks to an OAuth server: it asks YOUR code
 * for a token with a closure, fn (bool $forceRefresh): string. The closure runs at every AUTH with
 * false, and once more with true after the server answers with a JSON status 401 (an expired or
 * revoked token); if it throws, the send fails with Reason::Auth and nothing was sent. Tokens of
 * Microsoft size do not fit the 512-octet line of "AUTH XOAUTH2 <token>": authInitialResponse
 * 'auto' (the default) then uses the two-step form.
 *
 * TokenStore below is a stand-in for your OAuth client (google/apiclient, league/oauth2-client,
 * your own refresh-token call). The TEHSMTP_EXAMPLE_* lines are hooks for the test suite (see
 * 01-simple.php), TOKEN being the access token; ignore them.
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/tehsmtp.php';

use Tehsmtp\Mailer;
use Tehsmtp\Message;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Tls;

/** Replace with your OAuth library: a cached access token, or a fresh one when $forceRefresh is true. */
final class TokenStore
{
    public function __construct(private ?string $token)
    {
    }

    public function accessToken(bool $forceRefresh): string
    {
        // Real code: if ($forceRefresh || expired) { exchange the refresh token at the token endpoint }.
        return $this->token ?? throw new RuntimeException('no access token: set TEHSMTP_EXAMPLE_TOKEN or plug in your OAuth client');
    }
}

// ---- test hooks (ignore) ---------------------------------------------------------------------------
$env = static fn (string $name): ?string => (getenv('TEHSMTP_EXAMPLE_' . $name) ?: null);
$target = array_filter([
    'host' => $env('HOST'),
    'port' => $env('PORT') === null ? null : (int) $env('PORT'),
    'tls' => $env('TLS') === null ? null : Tls::from($env('TLS')),
    'caFile' => $env('CAFILE'),
    'username' => $env('USER'),
], static fn (mixed $value): bool => $value !== null);
$tokens = new TokenStore($env('TOKEN'));
// ----------------------------------------------------------------------------------------------------

$msg = (new Message)
    ->from('me@gmail.com')
    ->to('you@example.org')
    ->subject('Sent with XOAUTH2')
    ->text('Hello from tehsmtp.');

$mailer = new Mailer(...($target + [
    'host' => 'smtp.gmail.com',                            // 587 + required STARTTLS
    'username' => 'me@gmail.com',
    'oauthToken' => fn (bool $forceRefresh): string => $tokens->accessToken($forceRefresh),
]));

try {
    $result = $mailer->send($msg);
    echo $result->messageId, "\n";
} catch (SmtpException $e) {
    if ($e->reason === Reason::Auth) {
        $status = $e->details['oauthError']['status'] ?? null;   // "401" even after the one automatic refresh
        echo "authentication failed (OAuth status {$status}): {$e->getMessage()}\n";
        exit(1);
    }
    throw $e;
}
