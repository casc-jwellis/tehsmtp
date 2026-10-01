<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Secret;
use Tehsmtp\Session;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Timeouts;

/*
 * Session::auth (§5.2, §5.3): one attempt; the reply classification, which session survives it
 * (connectionUsable), the XOAUTH2 oauthError detail the Mailer's one refresh needs, and the
 * FakeSmtpServer's test accounts for every mechanism and initial-response mode.
 */

const SESSION_AUTH_EXT = ['PIPELINING', 'ENHANCEDSTATUSCODES', 'AUTH PLAIN LOGIN XOAUTH2'];

$plainLine = static fn (string $user, string $password): string => 'AUTH PLAIN ' . \base64_encode("\0{$user}\0{$password}");

test('auth: 235 authenticates; the session stays Ready and the AUTH line is redacted', function () use ($plainLine): void {
    [$s, $io, $log] = SessionHarness::ready(['C: ' . $plainLine('ann', 'pw'), 'S: 235 2.7.0 ok'], SESSION_AUTH_EXT);
    Assert::false($s->authenticated());
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::true($s->authenticated());
    Assert::same(State::Ready, $s->state());
    Assert::same(['C: AUTH PLAIN [redacted]', 'S: 235 2.7.0 ok'], \array_slice($log->getArrayCopy(), -2));
    $io->assertDone();
});

test('auth: each step is read within Timeouts->command', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$', 'S: 235 ok'], SESSION_AUTH_EXT,
        ['timeouts' => new Timeouts(command: 21.0)]);
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never');
    Assert::same([21.0, 21.0], \array_map(static fn (array $r): float => \round($r[1], 1), \array_slice($io->reads(), -2)));
});

dataset('auth: the reply table (§5.2); the session stays Ready unless it is a 421 or another 2yz', [
    '504' => ['504 5.5.4 not supported', Reason::Capability, Outcome::Permanent, true],
    '534' => ['534 5.7.9 mechanism too weak', Reason::Auth, Outcome::Permanent, true],
    '535' => ['535 5.7.8 bad credentials', Reason::Auth, Outcome::Permanent, true],
    '535 5.7.139' => ['535 5.7.139 Authentication unsuccessful, SmtpClientAuthentication is disabled', Reason::Auth, Outcome::Permanent, true],
    '530' => ['530 5.7.0 authentication required', Reason::Auth, Outcome::Permanent, true],
    '538' => ['538 5.7.11 encryption required', Reason::Auth, Outcome::Permanent, true],
    '550' => ['550 5.7.1 no', Reason::Auth, Outcome::Permanent, true],
    '432' => ['432 4.7.12 password transition needed', Reason::Auth, Outcome::Transient, true],
    '454' => ['454 4.7.0 temporary failure', Reason::Auth, Outcome::Transient, true],
    '451' => ['451 4.3.0 later', Reason::Auth, Outcome::Transient, true],
    '421' => ['421 4.7.0 closing', Reason::Auth, Outcome::Transient, false],
    '250' => ['250 2.0.0 ok?', Reason::Protocol, Outcome::Transient, false],
], function (string $reply, Reason $reason, Outcome $outcome, bool $usable) use ($plainLine): void {
    [$s, $io] = SessionHarness::ready(['C: ' . $plainLine('ann', 'pw'), "S: {$reply}"], SESSION_AUTH_EXT);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'), $reason);
    Assert::same($outcome, $e->outcome);
    Assert::same(Stage::Auth, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same('AUTH PLAIN [redacted]', $e->command);
    Assert::same($reply, (string) $e->reply);
    Assert::same($outcome === Outcome::Transient, $e->retrySafe);
    Assert::same($usable, $e->connectionUsable);
    Assert::same($usable ? State::Ready : State::Broken, $s->state());
    Assert::false($s->authenticated());
    Assert::same(\str_starts_with($reply, '432') ? 'password change required' : null, $e->details['hint'] ?? null);
    $io->assertDone();
});

test('auth: after a failure on a Ready session another attempt may follow (the Mailer\'s fallback and refresh)', function () use ($plainLine): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH XOAUTH2', 'S: 504 5.5.4 not really', 'C: ' . $plainLine('ann', 'pw'), 'S: 235 ok'], SESSION_AUTH_EXT);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::XOAuth2, 'ann', Secret::of('tok'), 'never'), Reason::Capability);
    Assert::true($e->connectionUsable);
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::true($s->authenticated());
    $io->assertDone();
});

test('auth: the XOAUTH2 JSON status reaches details[oauthError], and a refreshed token can retry (§5.2)', function (): void {
    $cred = static fn (string $token): string => \base64_encode("user=me@x.test\x01auth=Bearer {$token}\x01\x01");
    $json = \base64_encode('{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}');
    [$s, $io] = SessionHarness::ready(['C: AUTH XOAUTH2 ' . $cred('old'), "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 not accepted',
        'C: AUTH XOAUTH2 ' . $cred('fresh'), 'S: 235 2.7.0 Accepted'], SESSION_AUTH_EXT);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::XOAuth2, 'me@x.test', Secret::of('old'), 'auto'), Reason::Auth);
    Assert::same(['status' => '401', 'schemes' => 'bearer', 'scope' => 'https://mail.google.com/'], $e->details['oauthError']);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::true($e->connectionUsable);
    $s->auth(AuthMethod::XOAuth2, 'me@x.test', Secret::of('fresh'), 'auto');
    Assert::true($s->authenticated());
    $io->assertDone();
});

test('auth: a broken exchange (a cancelled challenge) breaks the session', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH PLAIN', 'S: 334 Y2hhbGxlbmdl', 'C: *', 'S: 501 cancelled'], SESSION_AUTH_EXT);
    Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'never'), Reason::Protocol);
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('auth: a third LOGIN challenge leaves the session Ready (Auth, Permanent)', function (): void {
    [$s, $io] = SessionHarness::ready(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: YW5u', 'S: 334 UGFzc3dvcmQ6', 'C: cHc=',
        'S: 334 T1RQOg==', 'C: *', 'S: 501 cancelled'], SESSION_AUTH_EXT);
    Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'), Reason::Auth);
    Assert::same(State::Ready, $s->state());
    $io->assertDone();
});

test('auth: EOF in the middle of the exchange is ConnectionLost with the AUTH command; Broken', function (): void {
    [$s] = SessionHarness::ready(['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C: YW5u', '!eof'], SESSION_AUTH_EXT);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'), Reason::ConnectionLost);
    Assert::same('AUTH LOGIN', $e->command);
    Assert::same(State::Broken, $s->state());
});

test('auth: the quiescence check comes first; an unsolicited 421 means no AUTH byte is written', function (): void {
    [$s, $io] = SessionHarness::ready(['!readable', 'S: 421 4.4.2 timeout'], SESSION_AUTH_EXT);
    Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'), Reason::ConnectionLost);
    Assert::count(1, $io->writes());
});

test('auth: the exchange\'s warnings reach takeWarnings()', function (): void {
    $token = \str_repeat('t', 600);
    [$s] = SessionHarness::ready(['C~ ^AUTH XOAUTH2 \S+$', 'S: 235 ok'], SESSION_AUTH_EXT);
    $s->auth(AuthMethod::XOAuth2, 'me@x.test', Secret::of($token), 'always');
    Assert::matches('/\Aauth-long-initial-response: /', $s->takeWarnings()[0]);
});

test('auth: misuse is a library bug that writes nothing', function () use ($plainLine): void {
    [$s, $io] = SessionHarness::ready(['C: ' . $plainLine('ann', 'pw'), 'S: 235 ok'], ['AUTH PLAIN']);
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Login, 'ann', Secret::of('pw'), 'auto'), null, 'advertised');
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'), null, 'once');
    $io->assertDone();

    [$s] = SessionHarness::session(['S: 220 mx.test']);
    SessionHarness::open($s);
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'));
});

dataset('auth: every mechanism and initial-response mode against the FakeSmtpServer accounts', (static function (): \Generator {
    foreach (['PLAIN' => AuthMethod::Plain, 'LOGIN' => AuthMethod::Login, 'XOAUTH2' => AuthMethod::XOAuth2] as $name => $method) {
        foreach (['auto', 'never', 'always'] as $mode) {
            yield "{$name} {$mode}" => [$method, $mode];
        }
    }
})(), function (AuthMethod $method, string $mode): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock(step: 0.001);
    $secret = $method === AuthMethod::XOAuth2 ? FakeSmtpServer::TOKEN : FakeSmtpServer::PASSWORD;
    $s = new Session($server->connector($clock), new Timeouts(), $clock, null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, false);
    $s->auth($method, FakeSmtpServer::USER, Secret::of($secret), $mode);
    Assert::true($s->authenticated());
    Assert::same([['connection' => 1, 'mechanism' => $method->value, 'user' => FakeSmtpServer::USER, 'ok' => true,
        'initial' => $method !== AuthMethod::Login && $mode !== 'never']], $server->auths());
    $s->quit();
    $server->assertClean();
});

test('auth: a wrong password against the FakeSmtpServer is 535 and the session stays Ready', function (): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock(step: 0.001);
    $s = new Session($server->connector($clock), new Timeouts(), $clock, null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, false);
    $e = Assert::throws(SmtpException::class, fn () => $s->auth(AuthMethod::Login, FakeSmtpServer::USER, Secret::of('wrong'), 'auto'),
        Reason::Auth);
    Assert::same(535, $e->reply?->code);
    Assert::same(State::Ready, $s->state());
    $server->assertClean();
});

test('auth: the FakeSmtpServer XOAUTH2 JSON failure, then a refresh, in one session (§9.3)', function (): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock(step: 0.001);
    $s = new Session($server->connector($clock), new Timeouts(), $clock, null, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, false);
    $e = Assert::throws(SmtpException::class,
        fn () => $s->auth(AuthMethod::XOAuth2, FakeSmtpServer::USER, Secret::of(FakeSmtpServer::EXPIRED_TOKEN), 'never'), Reason::Auth);
    Assert::same(FakeSmtpServer::OAUTH_ERROR, $e->details['oauthError']);
    $s->auth(AuthMethod::XOAuth2, FakeSmtpServer::USER, Secret::of(FakeSmtpServer::TOKEN), 'never');
    Assert::true($s->authenticated());
    Assert::same([false, true], \array_column($server->auths(), 'ok'));
    $server->assertClean();
});
