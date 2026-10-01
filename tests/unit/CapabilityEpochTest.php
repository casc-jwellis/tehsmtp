<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Capabilities;
use Tehsmtp\Outcome;
use Tehsmtp\Secret;
use Tehsmtp\Session;
use Tehsmtp\State;
use Tehsmtp\Timeouts;

/*
 * I11 (§3.4, P3, P37): capabilities belong to one connection and one TLS epoch and are checked by
 * epoch on every use. STARTTLS increments the epoch and discards them; nothing learned before TLS
 * (AUTH list, PIPELINING, SIZE, ENHANCEDSTATUSCODES) is ever used after it; a new connection
 * starts from nothing.
 */

/**
 * STARTTLS with $before advertised in plaintext; the post-TLS EHLO advertises $after.
 *
 * @return array{Session, ScriptedStream}
 */
$upgraded = static function (array $before, array $after, array $script = []): array {
    [$s, $io] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo([...$before, 'STARTTLS']),
        ['C: STARTTLS', 'S: 220 go', '!tls ok'], SessionHarness::ehlo($after), $script));
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    $s->hello(SessionHarness::NAME, false);
    $s->startTls(false);
    $s->hello(SessionHarness::NAME, false);
    return [$s, $io];
};

test('I11: STARTTLS moves to epoch 1 and discards the capabilities; the new ones carry epoch 1', function (): void {
    [$s] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['STARTTLS', 'AUTH PLAIN']),
        ['C: STARTTLS', 'S: 220 go', '!tls ok'], SessionHarness::ehlo(['AUTH XOAUTH2'])));
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    $plain = $s->hello(SessionHarness::NAME, false);
    Assert::same([0, 0, false], [$s->epoch(), $plain->epoch(), $plain->tls()]);
    $s->startTls(false);
    Assert::same([1, null, State::NeedEhlo], [$s->epoch(), $s->caps(), $s->state()]);
    $tls = $s->hello(SessionHarness::NAME, false);
    Assert::same([1, 1, true], [$s->epoch(), $tls->epoch(), $tls->tls()]);
    Assert::notSame($plain, $tls);
    Assert::same(['PLAIN'], $plain->authMechanisms(), 'the old object is untouched, and never consulted again');
    Assert::same(['XOAUTH2'], $s->caps()->authMechanisms());
});

test('I11: the pre-TLS AUTH list is never used: only mechanisms of the TLS epoch are allowed (P3)', function () use ($upgraded): void {
    [$s, $io] = $upgraded(['AUTH PLAIN LOGIN'], ['AUTH XOAUTH2'], ['C~ ^AUTH XOAUTH2 \S+$', 'S: 235 ok']);
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'), null, 'advertised');
    $s->auth(AuthMethod::XOAuth2, 'ann@x.test', Secret::of('token'), 'auto');
    Assert::true($s->authenticated());
    $io->assertDone();
});

test('I11: no AUTH, MAIL or STARTTLS between the handshake and the new EHLO', function (): void {
    [$s, $io] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['STARTTLS', 'AUTH PLAIN',
        'PIPELINING']), ['C: STARTTLS', 'S: 220 go', '!tls ok']));
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    $s->hello(SessionHarness::NAME, false);
    $s->startTls(false);
    $rendered = SessionHarness::rendered();
    Assert::throws(\LogicException::class, fn () => $s->auth(AuthMethod::Plain, 'ann', Secret::of('pw'), 'auto'));
    Assert::throws(\LogicException::class, fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test']));
    Assert::throws(\LogicException::class, fn () => $s->startTls(false));
    Assert::same(State::NeedEhlo, $s->state());
    Assert::count(2, $io->writes());
});

test('I11: PIPELINING learned before TLS is not used after it: the transaction goes serial', function () use ($upgraded): void {
    $rendered = SessionHarness::rendered();
    [$s, $io] = $upgraded(['PIPELINING'], [], ['C: MAIL FROM:<a@x.test>', 'S: 250 ok', 'C: RCPT TO:<b@x.test>', 'S: 250 ok',
        'C: RCPT TO:<c@x.test>', 'S: 250 ok', 'C: DATA', 'S: 354 go', '!body', 'C: .', 'S: 250 ok']);
    Assert::same(Outcome::Success, $s->transaction($rendered, 'a@x.test', [], ['b@x.test', 'c@x.test'])['outcome']);
    $io->assertDone();
});

test('I11: ENHANCEDSTATUSCODES follows the current epoch (Reply::$enhancedAdvertised)', function () use ($upgraded): void {
    $rendered = SessionHarness::rendered();
    [$s] = $upgraded(['ENHANCEDSTATUSCODES'], [], ['C: MAIL FROM:<a@x.test>', 'S: 250 2.1.0 ok', 'C: RCPT TO:<b@x.test>',
        'S: 250 2.1.5 ok', 'C: DATA', 'S: 354 go', '!body', 'C: .', 'S: 250 2.0.0 ok']);
    $tx = $s->transaction($rendered, 'a@x.test', [], ['b@x.test']);
    Assert::same('2.0.0', $tx['final']->enhanced, 'codes are still parsed when valid');
    Assert::false($tx['final']->enhancedAdvertised, 'but marked unadvertised: the TLS epoch did not offer it');
});

test('I11: every use checks the epoch: capabilities of another epoch are refused (the guard itself)', function (): void {
    [$s] = SessionHarness::ready([], ['PIPELINING', 'AUTH PLAIN', 'STARTTLS']);
    // Plant capabilities of epoch 0 into a session that is in epoch 1, as a bug might.
    (new \ReflectionProperty(Session::class, 'epoch'))->setValue($s, 1);
    $rendered = SessionHarness::rendered();
    foreach ([fn () => $s->auth(AuthMethod::Plain, 'a', Secret::of('b'), 'auto'), fn () => $s->startTls(false),
        fn () => $s->transaction($rendered, 'a@x.test', [], ['b@x.test'])] as $use) {
        $e = Assert::throws(\LogicException::class, $use);
        Assert::contains('I11', $e->getMessage());
    }
});

test('I11: under implicit TLS the first epoch is already TLS and STARTTLS is not offered to the session', function (): void {
    [$s] = SessionHarness::session(['!tls ok', 'S: 220 mx.test', ...SessionHarness::ehlo(['STARTTLS', 'AUTH PLAIN'])]);
    SessionHarness::open($s, ['implicit' => true, 'ssl' => SessionHarness::VERIFIED]);
    $caps = $s->hello(SessionHarness::NAME, false);
    Assert::same([0, true, false], [$caps->epoch(), $caps->tls(), $caps->has('STARTTLS')]);
});

test('I11: HELO capabilities belong to the epoch they were learned in', function (): void {
    [$s, $io] = SessionHarness::session(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['STARTTLS']),
        ['C: STARTTLS', 'S: 220 go', '!tls ok', 'C: EHLO client.test', 'S: 500 no', 'C: HELO client.test', 'S: 250 ok']));
    SessionHarness::open($s, ['ssl' => SessionHarness::VERIFIED]);
    $s->hello(SessionHarness::NAME, false);
    $s->startTls(false);
    $caps = $s->hello(SessionHarness::NAME, true);
    Assert::same([1, true, true], [$caps->epoch(), $caps->viaHelo(), $caps->tls()]);
    $io->assertDone();
});

test('I11: a new connection starts from nothing: no capabilities, epoch 0, not authenticated (P37)', function (): void {
    $server = new FakeSmtpServer();
    $clock = new FixedClock(step: 0.001);
    $connector = $server->connector($clock);
    $first = new Session($connector, new Timeouts(), $clock, null, null, []);
    SessionHarness::open($first);
    $first->hello(SessionHarness::NAME, false);
    $first->auth(AuthMethod::Plain, FakeSmtpServer::USER, Secret::of(FakeSmtpServer::PASSWORD), 'auto');
    $first->quit();
    $second = new Session($connector, new Timeouts(), $clock, null, null, []);
    Assert::same([null, 0, false, false], [$second->caps(), $second->epoch(), $second->authenticated(), $second->tls()]);
    SessionHarness::open($second);
    Assert::same(null, $second->caps());
    $caps = $second->hello(SessionHarness::NAME, false);
    Assert::instanceOf(Capabilities::class, $caps);
    Assert::false($second->authenticated());
    Assert::same(2, $server->connections());
    $server->assertClean();
});
