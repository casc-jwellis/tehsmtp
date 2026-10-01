<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\Secret;
use Tehsmtp\SmtpException;

/*
 * Redaction of the AUTH exchange (§5.3, §8.4, I13; §9.4 "Redaction"): for every flow, including
 * write failures, EOF, cancellations and 535s, the password, the token and their base64 forms
 * never appear in the logger output, the exception message, the transcript, the details, the
 * trace (arguments recorded: zend.exception_ignore_args=0) or serialize($e), which must succeed.
 */

const REDACTION_USER = 'ann@example.test';
const REDACTION_PASSWORD = 'Pa55-w0rd-R3dact';
const REDACTION_TOKEN = 'ya29.SECRET-token_value-R3dact';

/** Every form a leak could take. @return list<string> */
$forms = static function (): array {
    return [
        REDACTION_PASSWORD, REDACTION_TOKEN, \base64_encode(REDACTION_PASSWORD), \base64_encode(REDACTION_TOKEN),
        \base64_encode("\0" . REDACTION_USER . "\0" . REDACTION_PASSWORD),
        \base64_encode('user=' . REDACTION_USER . "\x01auth=Bearer " . REDACTION_TOKEN . "\x01\x01"),
        // the base64 of a longer message never contains the bare secret's base64, so check a core slice too
        \substr(\base64_encode("\0" . REDACTION_USER . "\0" . REDACTION_PASSWORD), 8, 16),
        \substr(\base64_encode('user=' . REDACTION_USER . "\x01auth=Bearer " . REDACTION_TOKEN), 20, 16),
    ];
};

$json = \base64_encode('{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}');
$flows = [
    'PLAIN inline, 235' => [AuthMethod::Plain, 'auto', ['C~ ^AUTH PLAIN \S+$', 'S: 235 ok'], false],
    'PLAIN inline, 535' => [AuthMethod::Plain, 'auto', ['C~ ^AUTH PLAIN \S+$', 'S: 535 5.7.8 no'], true],
    'PLAIN two steps, 535' => [AuthMethod::Plain, 'never', ['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$', 'S: 535 5.7.8 no'], true],
    'PLAIN inline, the write fails' => [AuthMethod::Plain, 'auto', ['!write-fail after=20'], true],
    'PLAIN two steps, the credential write fails' => [AuthMethod::Plain, 'never', ['C: AUTH PLAIN', 'S: 334 ', '!write-fail after=7'], true],
    'PLAIN, EOF after the credentials' => [AuthMethod::Plain, 'never', ['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$', '!eof'], true],
    'PLAIN, a challenge after the credentials' => [AuthMethod::Plain, 'auto', ['C~ ^AUTH PLAIN \S+$', 'S: 334 ', 'C: *', 'S: 501 no'], true],
    'LOGIN, 535' => [AuthMethod::Login, 'auto', ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C~ ^\S+$', 'S: 334 UGFzc3dvcmQ6', 'C~ ^\S+$',
        'S: 535 5.7.8 no'], true],
    'LOGIN, the password write fails' => [AuthMethod::Login, 'auto', ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C~ ^\S+$',
        'S: 334 UGFzc3dvcmQ6', '!write-fail after=3'], true],
    'LOGIN, a third challenge' => [AuthMethod::Login, 'auto', ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C~ ^\S+$', 'S: 334 UGFzc3dvcmQ6',
        'C~ ^\S+$', 'S: 334 T1RQOg==', 'C: *', 'S: 501 no'], true],
    'XOAUTH2 inline, 235' => [AuthMethod::XOAuth2, 'auto', ['C~ ^AUTH XOAUTH2 \S+$', 'S: 235 ok'], false],
    'XOAUTH2, the JSON step, 535' => [AuthMethod::XOAuth2, 'auto', ['C~ ^AUTH XOAUTH2 \S+$', "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 no'], true],
    'XOAUTH2 two steps, the JSON step, 535' => [AuthMethod::XOAuth2, 'never', ['C: AUTH XOAUTH2', 'S: 334 ', 'C~ ^\S+$', "S: 334 {$json}",
        'C: ', 'S: 535 5.7.8 no'], true],
    'XOAUTH2 inline, the write fails' => [AuthMethod::XOAuth2, 'always', ['!write-fail after=30'], true],
    'XOAUTH2, timeout after the credentials' => [AuthMethod::XOAuth2, 'auto', ['C~ ^AUTH XOAUTH2 \S+$', '!timeout'], true],
];

dataset('redaction: no credential form in the log, the exception, its trace or serialize($e)', $flows,
    function (AuthMethod $method, string $mode, array $script, bool $fails) use ($forms): void {
        [$s, $io, $log] = SessionHarness::ready($script, ['AUTH PLAIN LOGIN XOAUTH2', 'ENHANCEDSTATUSCODES']);
        $secret = Secret::of($method === AuthMethod::XOAuth2 ? REDACTION_TOKEN : REDACTION_PASSWORD);
        $e = null;
        try {
            $s->auth($method, REDACTION_USER, $secret, $mode);
        } catch (SmtpException $caught) {
            $e = $caught;
        }
        Assert::same($fails, $e !== null, 'the flow ' . ($fails ? 'fails' : 'succeeds'));
        $channels = ['the log' => SessionHarness::logText($log), 'the session transcript' => \implode("\n", $s->transcript())];
        if ($e !== null) {
            $serialized = \serialize($e);   // must not throw (V7)
            $channels += [
                'the message' => $e->getMessage(), 'the transcript' => \implode("\n", $e->transcript),
                'the details' => \var_export($e->details, true), 'the command' => (string) $e->command,
                'the trace (print_r)' => \print_r($e->getTrace(), true), 'the trace (var_export)' => \var_export($e->getTrace(), true),
                'serialize' => $serialized, 'the previous' => \print_r($e->getPrevious(), true),
            ];
            if ((bool) \ini_get('zend.exception_ignore_args') === false) {
                Assert::true(\str_contains($channels['the trace (print_r)'], 'Tehsmtp\Secret'), 'trace arguments are recorded');
            }
        }
        foreach ($channels as $name => $text) {
            foreach ($forms() as $form) {
                Assert::false(\str_contains($text, $form), "{$name} contains a credential form");
            }
        }
        Assert::same($method === AuthMethod::XOAuth2 ? REDACTION_TOKEN : REDACTION_PASSWORD, $secret->reveal(), 'the caller\'s Secret is not wiped');
        $io->assertDone();
    });

dataset('redaction: a logger that throws at a credential line never unwinds through a frame holding it (I13)', [
    'PLAIN inline' => [AuthMethod::Plain, 'auto', ['C~ ^AUTH PLAIN \S+$'], 'C: AUTH PLAIN [redacted]', 0],
    'PLAIN two steps' => [AuthMethod::Plain, 'never', ['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$'], 'C: [redacted', 0],
    'LOGIN, the password (after the user name line)' => [AuthMethod::Login, 'auto', ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C~ ^\S+$',
        'S: 334 UGFzc3dvcmQ6', 'C~ ^\S+$'], 'C: [redacted', 1],
    'XOAUTH2 inline' => [AuthMethod::XOAuth2, 'auto', ['C~ ^AUTH XOAUTH2 \S+$'], 'C: AUTH XOAUTH2 [redacted]', 0],
    'XOAUTH2 two steps' => [AuthMethod::XOAuth2, 'never', ['C: AUTH XOAUTH2', 'S: 334 ', 'C~ ^\S+$'], 'C: [redacted', 0],
], function (AuthMethod $method, string $mode, array $script, string $trigger, int $skip) use ($forms): void {
    $io = new ScriptedStream(\array_merge(SessionHarness::greeting(), SessionHarness::ehlo(['AUTH PLAIN LOGIN XOAUTH2']), $script),
        new FixedClock(step: 0.001));
    $logger = static function (string $line) use ($trigger, &$skip): void {
        if (\str_starts_with($line, $trigger) && $skip-- === 0) {
            throw new \RuntimeException('the application logger failed');
        }
    };
    $s = new \Tehsmtp\Session(new ScriptedConnector([$io], $io->clock()), new \Tehsmtp\Timeouts(), $io->clock(), $logger, null, []);
    SessionHarness::open($s);
    $s->hello(SessionHarness::NAME, false);
    $thrown = null;
    try {
        $s->auth($method, REDACTION_USER, Secret::of($method === AuthMethod::XOAuth2 ? REDACTION_TOKEN : REDACTION_PASSWORD), $mode);
    } catch (\RuntimeException $e) {
        $thrown = $e;
    }
    Assert::instanceOf(\RuntimeException::class, $thrown, 'the logger threw at the credential line');
    $trace = \print_r($thrown->getTrace(), true) . \var_export($thrown->getTrace(), true);
    foreach ($forms() as $form) {
        Assert::false(\str_contains($trace, $form), 'the trace of the logger\'s exception holds a credential form');
    }
    Assert::same(\Tehsmtp\State::Broken, $s->state());
});

test('redaction: the credential lines really carried the credentials (the checks above are not vacuous)', function (): void {
    [$s, $io] = SessionHarness::ready(['C~ ^AUTH PLAIN \S+$', 'S: 235 ok'], ['AUTH PLAIN']);
    $s->auth(AuthMethod::Plain, REDACTION_USER, Secret::of(REDACTION_PASSWORD), 'auto');
    Assert::same('AUTH PLAIN ' . \base64_encode("\0" . REDACTION_USER . "\0" . REDACTION_PASSWORD) . "\r\n", $io->writes()[1]);
});

test('redaction: a deprecation raised inside the credential write goes to the sink, never to a throwing handler (I13)', function (): void {
    [$s, $io] = SessionHarness::ready(['!deprecation something is deprecated', 'C~ ^AUTH PLAIN \S+$', 'S: 235 ok'], ['AUTH PLAIN']);
    $handlerCalls = 0;
    \set_error_handler(static function () use (&$handlerCalls): bool {
        $handlerCalls++;
        throw new \ErrorException('the application handler throws');
    });
    try {
        $s->auth(AuthMethod::Plain, REDACTION_USER, Secret::of(REDACTION_PASSWORD), 'auto');
    } finally {
        \restore_error_handler();
    }
    Assert::same(0, $handlerCalls);
    Assert::count(1, Runner::takeDeprecations());
    Assert::matches('/\Aphp-deprecation: something is deprecated/', $s->takeWarnings()[0]);
    $io->assertDone();
});
