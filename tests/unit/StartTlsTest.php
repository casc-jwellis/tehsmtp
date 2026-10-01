<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Outcome;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\State;
use Tehsmtp\Wire;

/*
 * I2 (§4.4, §4.1, P1, P2, P4): in Tls::StartTls only EHLO, STARTTLS and QUIT are sent before TLS,
 * and no byte received before TLS is interpreted after it. The STARTTLS reply table for both
 * modes, the injection checks around the 220, EHLO right after the handshake (never a wait for
 * 220), the TLS 1.3 ticket, and the refusals (QUIT over TLS).
 */

const STARTTLS_OFFERED = ['PIPELINING', 'STARTTLS', 'AUTH PLAIN LOGIN'];

/**
 * A plaintext session that advertised STARTTLS and is Ready; $script follows the first EHLO.
 *
 * @return array{\Tehsmtp\Session, ScriptedStream, \ArrayObject}
 */
$offered = static function (array $script, array $options = []): array {
    [$s, $io, $log] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(STARTTLS_OFFERED), $script), $options);
    if (isset($options['certs'])) {
        $io->setPeer($options['certs'][0], $options['certs'][1] ?? []);
    }
    SessionHarness::open($s, ['ssl' => $options['ssl'] ?? SessionHarness::VERIFIED, 'crypto' => 97, 'port' => 587,
        'requireTls' => true, 'requireAuth' => true]);
    $s->hello(SessionHarness::NAME, false);
    return [$s, $io, $log];
};

test('I2: EHLO, STARTTLS, the handshake, then EHLO at once with nothing read in between', function () use ($offered): void {
    [$s, $io, $log] = $offered(['C: STARTTLS', 'S: 220 2.0.0 Ready to start TLS', '!tls ok', ...SessionHarness::ehlo(['PIPELINING',
        'AUTH PLAIN LOGIN', 'STARTTLS'])]);
    Assert::same(0, $s->epoch());
    Assert::true($s->startTls(false));
    Assert::same(State::NeedEhlo, $s->state());
    Assert::same(1, $s->epoch());
    Assert::same(null, $s->caps());
    Assert::true($s->tls());
    Assert::true($s->verified());
    $readsBefore = \count($io->reads());
    $caps = $s->hello(SessionHarness::NAME, false);
    Assert::same("EHLO client.test\r\n", $io->writes()[2]);
    Assert::true(\count($io->reads()) > $readsBefore);
    Assert::same(1, $caps->epoch());
    Assert::true($caps->tls());
    Assert::false($caps->has('STARTTLS'), 'STARTTLS advertised under TLS is ignored (RFC 3207 §4.2)');
    Assert::same(["EHLO client.test\r\n", "STARTTLS\r\n"], \array_slice($io->writes(), 0, 2), 'only EHLO and STARTTLS before TLS');
    Assert::same([[SessionHarness::VERIFIED, 97]], $io->tlsCalls());
    Assert::same('*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 verified', $log[\array_search('S: 220 2.0.0 Ready to start TLS', $log->getArrayCopy(), true) + 1]);
    $io->assertDone();
});

test('I2: the reads around the 220 are the ordinary ones; the injection probe waits only when the socket is readable', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok']);
    $before = \count($io->reads());
    $s->startTls(false);
    Assert::same(1, \count($io->reads()) - $before, 'the 220 only: no probe read on a quiet socket');
    Assert::true($io->reads()[$before][1] > 1.0, 'the 220 was read within Timeouts->command, not PROBE');
});

test('I2: before TLS, MAIL and AUTH are library bugs in StartTls mode (the gates, §3.1)', function () use ($offered): void {
    [$s, $io] = $offered([]);
    Assert::throws(\LogicException::class, fn () => $s->transaction(SessionHarness::rendered(), 'a@x.test', [], ['b@x.test']));
    Assert::count(1, $io->writes());
});

test('I2: a forged EHLO 502 before TLS cannot strip STARTTLS: no HELO, QUIT, Capability (P1, D29)', function (): void {
    [$s, $io] = SessionHarness::session(\array_merge(SessionHarness::greeting(), ['C: EHLO client.test', 'S: 502 5.5.1 no EHLO',
        'C: QUIT', 'S: 221 bye']));
    SessionHarness::open($s, ['port' => 587]);
    Assert::throws(SmtpException::class, fn () => $s->hello(SessionHarness::NAME, false), Reason::Capability);
    Assert::same(["EHLO client.test\r\n", "QUIT\r\n"], $io->writes());
    $io->assertDone();
});

dataset('I2: bytes after the 220 and before the handshake are an injection: Permanent, no handshake, no QUIT (P2)', [
    'in the same read as the 220' => [['S| 220 go ahead\r\n250-PIPELINING\r\n250 AUTH PLAIN\r\n']],
    'left in PHP\'s buffer (unread_bytes)' => [['S: 220 go ahead', '!pending 14']],
    'arriving at once after the 220' => [['S: 220 go ahead', '!readable', 'S: 250 injected']],
], function (array $reply) use ($offered): void {
    [$s, $io] = $offered(\array_merge(['C: STARTTLS'], $reply));
    $e = Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::Injection);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::same(Stage::StartTls, $e->stage);
    Assert::same('STARTTLS', $e->command);
    Assert::false($e->retrySafe);
    Assert::contains('possible STARTTLS command injection', $e->getMessage());
    Assert::same([], $io->tlsCalls(), 'no handshake');
    Assert::same(["EHLO client.test\r\n", "STARTTLS\r\n"], $io->writes(), 'no QUIT either');
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    Assert::same(0, $s->epoch());
    $io->assertDone();
});

test('I2: an EOF right after the 220 is ConnectionLost, never taken as benign', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!readable', '!eof']);
    Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::ConnectionLost);
    Assert::same([], $io->tlsCalls());
});

test('I2: a probe that times out is benign; the handshake follows (V9)', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!ticket-after-tls', '!tls ok']);
    Assert::true($s->startTls(false));
    $probe = $io->reads()[\count($io->reads()) - 1];
    Assert::same([Wire::READ_CHUNK, Wire::PROBE], [$probe[0], \round($probe[1], 3)], 'the probe reads READ_CHUNK (V8)');
    $io->assertDone();
});

test('I2: bytes waiting after the handshake are never read as the EHLO reply: Protocol before EHLO is written', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', '!pending 9']);
    $s->startTls(false);
    $e = Assert::throws(SmtpException::class, fn () => $s->hello(SessionHarness::NAME, false), Reason::Protocol);
    Assert::contains('right after the TLS handshake', $e->getMessage());
    Assert::count(2, $io->writes(), 'no EHLO');
    Assert::same(State::Broken, $s->state());
});

test('I2: a TLS 1.3 session ticket does not delay the EHLO; a later quiescence probe absorbs it (X1, V9)', function () use ($offered): void {
    // A ticket right after the handshake is absorbed by the EHLO reply's read; one still pending
    // before AUTH makes the socket readable, and the probe's Timeout is benign.
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: EHLO client.test', '!ticket-after-tls', 'S: 250-mx.test',
        'S: 250 AUTH PLAIN', '!ticket-after-tls', 'C~ ^AUTH PLAIN \S+$', 'S: 235 ok']);
    $s->startTls(false);
    $reads = \count($io->reads());
    $s->hello(SessionHarness::NAME, false);
    $during = \array_slice($io->reads(), $reads);
    Assert::count(2, $during, 'the EHLO reply only: no probe before the first EHLO after TLS');
    $reads = \count($io->reads());
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::same([Wire::READ_CHUNK, Wire::PROBE], [$io->reads()[$reads][0], \round($io->reads()[$reads][1], 3)],
        'the quiescence probe before AUTH met the ticket and timed out');
    Assert::true($s->authenticated());
    $io->assertDone();
});

dataset('STARTTLS mode: refusals fail closed (§4.1)', [
    '454' => ['454 4.7.0 TLS not available', Reason::Tls, Outcome::Transient, true],
    '554' => ['554 5.7.3 no TLS for you', Reason::Tls, Outcome::Transient, true],
    '450' => ['450 4.7.0 later', Reason::Tls, Outcome::Transient, true],
    '501' => ['501 5.5.4 syntax', Reason::Protocol, Outcome::Permanent, true],
    '421' => ['421 4.7.0 bye', Reason::Tls, Outcome::Transient, false],
    '250' => ['250 ok?', Reason::Protocol, Outcome::Transient, false],
], function (string $reply, Reason $reason, Outcome $outcome, bool $quit) use ($offered): void {
    [$s, $io] = $offered(\array_merge(['C: STARTTLS', "S: {$reply}"], $quit ? ['C: QUIT', 'S: 221 bye'] : []));
    $e = Assert::throws(SmtpException::class, fn () => $s->startTls(false), $reason);
    Assert::same($outcome, $e->outcome);
    Assert::same(Stage::StartTls, $e->stage);
    Assert::same(Scope::Session, $e->scope);
    Assert::same('STARTTLS', $e->command);
    Assert::same($reply, (string) $e->reply);
    Assert::same([], $io->tlsCalls());
    Assert::same($quit ? State::Closed : State::Broken, $s->state());
    Assert::false($s->tls());
    $io->assertDone();
});

dataset('STARTTLS mode: timeouts and EOF waiting for the reply are Transient and retrySafe', [
    'timeout' => ['!timeout', Reason::Timeout], 'EOF' => ['!eof', Reason::ConnectionLost],
], function (string $step, Reason $reason) use ($offered): void {
    [$s] = $offered(['C: STARTTLS', $step]);
    $e = Assert::throws(SmtpException::class, fn () => $s->startTls(false), $reason);
    Assert::true($e->retrySafe);
    Assert::same(State::Broken, $s->state());
});

dataset('Opportunistic: any other 4yz/5yz continues in plaintext in the same epoch, warning plaintext-session', [
    '454' => ['454 4.7.0 TLS not available'], '554' => ['554 5.7.3 no'], '550' => ['550 no'],
], function (string $reply) use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', "S: {$reply}", 'C: NOOP', 'S: 250 ok'], ['ssl' => SessionHarness::UNVERIFIED]);
    $caps = $s->caps();
    Assert::false($s->startTls(true));
    Assert::same(State::Ready, $s->state());
    Assert::same(0, $s->epoch());
    Assert::same($caps, $s->caps(), 'the same capabilities: nothing new was learned');
    Assert::false($s->tls());
    $warnings = $s->takeWarnings();
    Assert::same(['plaintext-session: STARTTLS refused (' . \substr($reply, 0, 3) . '); the session continues without TLS'], $warnings);
    Assert::true($s->noop());
    $io->assertDone();
});

dataset('Opportunistic: 421, 501 and another 2yz are still failures', [
    '421' => ['421 bye', Reason::Tls], '501' => ['501 syntax', Reason::Protocol], '220-ish 250' => ['250 hm', Reason::Protocol],
], function (string $reply, Reason $reason) use ($offered): void {
    [$s] = $offered(\array_merge(['C: STARTTLS', "S: {$reply}"], \str_starts_with($reply, '501') ? ['C: QUIT', 'S: 221 bye'] : []),
        ['ssl' => SessionHarness::UNVERIFIED]);
    Assert::throws(SmtpException::class, fn () => $s->startTls(true), $reason);
    Assert::false($s->tls());
});

test('Opportunistic: TLS up is encryption without authentication: NOT VERIFIED, warning tls-unauthenticated', function () use ($offered): void {
    [$s, , $log] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok'], ['ssl' => SessionHarness::UNVERIFIED]);
    Assert::true($s->startTls(true));
    Assert::false($s->verified());
    Assert::contains('*  TLS TLSv1.3 TLS_AES_256_GCM_SHA384 NOT VERIFIED', $log->getArrayCopy());
    Assert::matches('/\Atls-unauthenticated: /', $s->takeWarnings()[0]);
});

dataset('a handshake failure after STARTTLS closes at once: no plaintext QUIT, no plaintext retry (P5)', [
    'StartTls' => [false, SessionHarness::VERIFIED], 'Opportunistic' => [true, SessionHarness::UNVERIFIED],
], function (bool $opportunistic, array $ssl) use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls fail:SSL operation failed with code 1'], ['ssl' => $ssl]);
    Assert::throws(SmtpException::class, fn () => $s->startTls($opportunistic), Reason::Tls);
    Assert::same("STARTTLS\r\n", $io->writes()[\count($io->writes()) - 1]);
    Assert::same(State::Broken, $s->state());
    Assert::true($io->closed());
    $io->assertDone();
});

test('a certificate failure after STARTTLS is TlsVerify, Permanent', function () use ($offered): void {
    [$s] = $offered(['C: STARTTLS', 'S: 220 go', '!tls fail:certificate verify failed']);
    $e = Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::TlsVerify);
    Assert::same(Outcome::Permanent, $e->outcome);
    Assert::true(isset($e->details['tlsDiagnostics']));
});

test('a pin mismatch after STARTTLS sends QUIT over TLS, then TlsVerify (§4.3)', function () use ($offered): void {
    [$leaf, $ca] = SessionHarness::certificates();
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: QUIT', 'S: 221 bye'],
        ['certs' => [$leaf, [$leaf, $ca]], 'pins' => [\str_repeat('b', 64)]]);
    $e = Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::TlsVerify);
    Assert::contains('C: QUIT', $e->transcript);
    Assert::same(State::Closed, $s->state());
    Assert::same(1, \count($io->tlsCalls()), 'the QUIT went after the handshake, over TLS');
    Assert::false($s->verified());
    $io->assertDone();
});

test('a verifyPeer refusal after STARTTLS sends QUIT over TLS (§4.3)', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: QUIT', 'S: 221 bye'],
        ['verifyPeer' => static fn (): bool => false]);
    Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::TlsVerify);
    $io->assertDone();
});

test('a verifyPeer that throws a UsageException after STARTTLS: QUIT over TLS, then that UsageException, not TlsVerify (§4.3, §8.1)', function () use ($offered): void {
    $misuse = new \Tehsmtp\UsageException('re-entrant call: this Mailer is busy');
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: QUIT', 'S: 221 bye'],
        ['verifyPeer' => static function () use ($misuse): bool {
            throw $misuse;
        }]);
    $thrown = Assert::throws(\Tehsmtp\UsageException::class, fn () => $s->startTls(false));
    Assert::same($misuse, $thrown);
    Assert::same(State::Closed, $s->state());
    Assert::same(1, \count($io->tlsCalls()), 'the QUIT went after the handshake, over TLS');
    Assert::false($s->verified());
    $io->assertDone();
});

test('an unsolicited 421 before STARTTLS is caught by the quiescence check; STARTTLS is never written', function () use ($offered): void {
    [$s, $io] = $offered(['!readable', 'S: 421 4.4.2 bye']);
    Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::ConnectionLost);
    Assert::count(1, $io->writes());
});

test('startTls: only once, before AUTH, when advertised in this epoch, and never under implicit TLS', function () use ($offered): void {
    [$s] = SessionHarness::ready([], ['PIPELINING']);
    Assert::throws(\LogicException::class, fn () => $s->startTls(false), null, 'advertised');

    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', ...SessionHarness::ehlo(['STARTTLS'])]);
    $s->startTls(false);
    Assert::throws(\LogicException::class, fn () => $s->startTls(false), null, 'Ready');
    $s->hello(SessionHarness::NAME, false);
    Assert::throws(\LogicException::class, fn () => $s->startTls(false), null, 'once');

    [$s, $io] = $offered(['C~ ^AUTH PLAIN \S+$', 'S: 235 ok']);
    $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto');
    Assert::throws(\LogicException::class, fn () => $s->startTls(false), null, 'before AUTH');

    [$s] = SessionHarness::session(['!tls ok', 'S: 220 mx.test', ...SessionHarness::ehlo(['STARTTLS'])]);
    SessionHarness::open($s, ['implicit' => true, 'ssl' => SessionHarness::VERIFIED]);
    Assert::false($s->hello(SessionHarness::NAME, false)->has('STARTTLS'));
    Assert::throws(\LogicException::class, fn () => $s->startTls(false));
});

test('after TLS, an EHLO 502 falls back to HELO only when allowed (D29: in every epoch)', function () use ($offered): void {
    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: EHLO client.test', 'S: 502 no', 'C: HELO client.test', 'S: 250 ok']);
    $s->startTls(false);
    $caps = $s->hello(SessionHarness::NAME, true);
    Assert::true($caps->viaHelo());
    Assert::same(1, $caps->epoch());
    $io->assertDone();

    [$s, $io] = $offered(['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: EHLO client.test', 'S: 554 5.7.1 no', 'C: QUIT', 'S: 221 bye']);
    $s->startTls(false);
    Assert::throws(SmtpException::class, fn () => $s->hello(SessionHarness::NAME, true), Reason::Rejected);
    Assert::notContains("HELO client.test\r\n", $io->writes(), 'a post-TLS 554 is a real rejection: no HELO');
    $io->assertDone();
});

test('I2 end to end against the FakeSmtpServer: injection after the 220 is caught with no handshake', function (): void {
    $server = new FakeSmtpServer(['starttls' => true, 'injectAfterStartTls' => "250 AUTH PLAIN\r\n"]);
    $clock = new FixedClock(step: 0.001);
    $s = new \Tehsmtp\Session($server->connector($clock), new \Tehsmtp\Timeouts(), $clock, null, null, []);
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    $s->hello(SessionHarness::NAME, false);
    Assert::throws(SmtpException::class, fn () => $s->startTls(false), Reason::Injection);
    Assert::true($server->tlsPending(), 'the server is still waiting for a handshake that never came');

    $server = new FakeSmtpServer(['starttls' => true, 'tlsExtensions' => ['PIPELINING', 'AUTH PLAIN']]);
    $s = new \Tehsmtp\Session($server->connector($clock), new \Tehsmtp\Timeouts(), $clock, null, null, []);
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    Assert::true($s->hello(SessionHarness::NAME, false)->has('STARTTLS'));
    Assert::true($s->startTls(false));
    Assert::same(['PLAIN'], $s->hello(SessionHarness::NAME, false)->authMechanisms());
    $s->auth(AuthMethod::Plain, FakeSmtpServer::USER, Secret::of(FakeSmtpServer::PASSWORD), 'auto');
    $s->quit();
    $server->assertClean();
    Assert::same(['EHLO', 'STARTTLS', 'EHLO', 'AUTH', 'QUIT'],
        \array_map(static fn (array $c): string => \explode(' ', $c['line'])[0], $server->commands()));
});
