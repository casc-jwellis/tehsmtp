<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\AuthMethod;
use Tehsmtp\ConfigException;
use Tehsmtp\Mailer;
use Tehsmtp\SmtpException;
use Tehsmtp\Tls;

/*
 * Redaction through the Mailer (§8.4, §8.5, I13; §9.4 "Redaction"): for every AUTH flow, the
 * successful ones and the failing ones (535s, write failures, EOF, timeouts, provider failures),
 * the password, the tokens and their base64 forms never appear in the logger output, the Result,
 * the Mailer's dumps, the exception message, transcript, details and command, its trace (with the
 * arguments recorded) or serialize($e), which must succeed. The flows run over implicit TLS, so
 * the §5.1 gate is open.
 */

const REDACT_USER = 'ann@example.test';
const REDACT_PASSWORD = 'Pa55-w0rd-R3dact-Mailer';
const REDACT_TOKEN = 'ya29.SECRET-mailer-token_R3dact';
const REDACT_REFRESHED = 'ya29.SECRET-refreshed-token_R3dact2';

/** Every form a leak could take. @return list<string> */
$forms = static function (): array {
    $forms = [];
    foreach ([REDACT_PASSWORD, REDACT_TOKEN, REDACT_REFRESHED] as $secret) {
        $plain = \base64_encode("\0" . REDACT_USER . "\0{$secret}");
        $xoauth2 = \base64_encode('user=' . REDACT_USER . "\x01auth=Bearer {$secret}\x01\x01");
        // A longer message's base64 never contains the bare secret's, so a core slice is checked too.
        \array_push($forms, $secret, \base64_encode($secret), $plain, \substr($plain, 8, 16), $xoauth2, \substr($xoauth2, 24, 16));
    }
    return $forms;
};

/** Fails when any channel holds any credential form. */
$clean = static function (array $channels) use ($forms): void {
    foreach ($channels as $name => $text) {
        foreach ($forms() as $form) {
            Assert::false(\str_contains($text, $form), "{$name} contains a credential form");
        }
    }
};

/** What var_dump() prints. */
$dump = static function (mixed $value): string {
    \ob_start();
    try {
        \var_dump($value);
    } finally {
        $out = (string) \ob_get_clean();
    }
    return $out;
};

$json = \base64_encode('{"status":"401","schemes":"bearer","scope":"https://mail.google.com/"}');
$plainLine = 'C~ ^AUTH PLAIN \S+$';
$login = ['C: AUTH LOGIN', 'S: 334 VXNlcm5hbWU6', 'C~ ^\S+$', 'S: 334 UGFzc3dvcmQ6'];
$send = [...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()];

/**
 * The Mailer options for a credential kind. The dataset cases name the kind only: a case's values
 * are arguments of the test closure's frame, so a credential (or a Closure) there would be in
 * every trace this test inspects (gotcha: keep case data free of secrets).
 */
$credentials = static fn (string $kind): array => match ($kind) {
    'password' => ['password' => REDACT_PASSWORD],
    'token' => ['oauthToken' => REDACT_TOKEN],
    // A provider handing out REDACT_TOKEN, and REDACT_REFRESHED when asked to refresh.
    'provider' => ['oauthToken' => static fn (bool $forceRefresh): string => $forceRefresh ? REDACT_REFRESHED : REDACT_TOKEN],
};
$password = ['password', []];
$fixedToken = ['token', []];
$providerToken = ['provider', []];

$flows = [
    'PLAIN inline, 235, then the message' => [$password, [$plainLine, 'S: 235 2.7.0 ok', ...$send], null],
    'PLAIN inline, 535' => [$password, [$plainLine, 'S: 535 5.7.8 bad credentials', ...MailerHarness::quit()], 'Auth'],
    'PLAIN two steps, 535' => [['password', ['authInitialResponse' => 'never']], ['C: AUTH PLAIN', 'S: 334 ', 'C~ ^\S+$',
        'S: 535 5.7.8 no', ...MailerHarness::quit()], 'Auth'],
    'PLAIN inline, the write fails' => [$password, ['!write-fail after=20'], 'ConnectionLost'],
    'PLAIN two steps, the credential write fails' => [['password', ['authInitialResponse' => 'never']],
        ['C: AUTH PLAIN', 'S: 334 ', '!write-fail after=9'], 'ConnectionLost'],
    'PLAIN, EOF after the credentials' => [$password, [$plainLine, '!eof'], 'ConnectionLost'],
    'LOGIN, 535' => [['password', ['authMethod' => AuthMethod::Login]], [...$login, 'C~ ^\S+$', 'S: 535 5.7.8 no', ...MailerHarness::quit()], 'Auth'],
    'LOGIN, the password write fails' => [['password', ['authMethod' => AuthMethod::Login]], [...$login, '!write-fail after=5'], 'ConnectionLost'],
    'XOAUTH2 fixed token, the JSON step, 535' => [$fixedToken, ['C~ ^AUTH XOAUTH2 \S+$', "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 no',
        ...MailerHarness::quit()], 'Auth'],
    'XOAUTH2 provider, 401, the refresh, 235, then the message' => [$providerToken, ['C~ ^AUTH XOAUTH2 \S+$', "S: 334 {$json}", 'C: ',
        'S: 535 5.7.8 no', 'C~ ^AUTH XOAUTH2 \S+$', 'S: 235 2.7.0 ok', ...$send], null],
    'XOAUTH2 provider, 401 after the refresh too' => [$providerToken, ['C~ ^AUTH XOAUTH2 \S+$', "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 no',
        'C~ ^AUTH XOAUTH2 \S+$', "S: 334 {$json}", 'C: ', 'S: 535 5.7.8 no', ...MailerHarness::quit()], 'Auth'],
    'XOAUTH2 two steps, the write fails' => [['token', ['authInitialResponse' => 'never']], ['C: AUTH XOAUTH2', 'S: 334 ',
        '!write-fail after=30'], 'ConnectionLost'],
    'XOAUTH2, a timeout after the credentials' => [$fixedToken, ['C~ ^AUTH XOAUTH2 \S+$', '!timeout'], 'Timeout'],
];

dataset('redaction (Mailer): no credential form in the log, the Result, the dumps, the exception, its trace or serialize($e)', $flows,
    function (array $kind, array $exchange, ?string $reason) use ($clean, $dump, $credentials): void {
        if (!\extension_loaded('openssl')) {
            skip('ext-openssl is not loaded');
        }
        [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup(['PIPELINING', 'AUTH PLAIN LOGIN XOAUTH2',
            'ENHANCEDSTATUSCODES']), ...$exchange]);
        [$mailer, $log] = MailerHarness::mailer($connector, $clock, $credentials($kind[0]) + $kind[1] + ['tls' => Tls::Implicit,
            'port' => 465, 'username' => REDACT_USER]);
        $e = null;
        $result = null;
        try {
            $result = $mailer->send(MailerHarness::message());
        } catch (SmtpException $caught) {
            $e = $caught;
        }
        Assert::same($reason, $e?->reason->name, 'the flow ends as expected');
        $channels = ['the log' => MailerHarness::logText($log), 'print_r($mailer)' => \print_r($mailer, true),
            'var_dump($mailer)' => $dump($mailer), 'info()' => \var_export($mailer->info(), true)];
        if ($result !== null) {
            $channels['the Result'] = \var_export($result, true) . \serialize($result);
        }
        if ($e !== null) {
            $channels += [
                'the message' => $e->getMessage(), 'the transcript' => \implode("\n", $e->transcript),
                'the details' => \var_export($e->details, true), 'the command' => (string) $e->command,
                'the trace (print_r)' => \print_r($e->getTrace(), true), 'the trace (var_export)' => \var_export($e->getTrace(), true),
                'the trace (string)' => $e->getTraceAsString(), 'serialize' => \serialize($e),   // must not throw (V7)
                'the previous' => \print_r($e->getPrevious(), true), 'the result' => \var_export($e->result, true),
            ];
            if ((bool) \ini_get('zend.exception_ignore_args') === false) {
                Assert::contains('Tehsmtp\Secret Object', $channels['the trace (print_r)'],
                    'the arguments are recorded, and the credential travels as a Secret');
            }
        }
        $clean($channels);
        $mailer->close();
        $clean(['the log after close()' => MailerHarness::logText($log)]);
        $connector->assertDone();
    });

dataset('redaction (Mailer): a failing token provider: nothing sent, the exception serialises, no token anywhere (§5.2)', [
    'an \Exception' => [static function (bool $refresh): string {
        throw new \RuntimeException('token endpoint down');
    }, 'Transient'],
    'a TypeError' => [static fn (bool $refresh): string => \strlen([]), 'Permanent'],
    'a malformed token' => [static fn (bool $refresh): string => REDACT_TOKEN . ' with spaces', 'Permanent'],
], function (\Closure $provider, string $outcome) use ($clean): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup(['AUTH XOAUTH2']), ...MailerHarness::quit()]);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465, 'username' => REDACT_USER,
        'oauthToken' => $provider]);
    unset($provider);
    $e = Assert::throws(SmtpException::class, fn () => $mailer->send(MailerHarness::message()), \Tehsmtp\Reason::Auth);
    Assert::same($outcome, $e->outcome->name);
    $clean(['the log' => MailerHarness::logText($log), 'the message' => $e->getMessage(), 'serialize' => \serialize($e),
        'the trace' => \print_r($e->getTrace(), true), 'the previous' => \print_r($e->getPrevious(), true)]);
    $connector->assertDone();
});

test('redaction (Mailer): a ConfigException from a Mailer built with a logger, verifyPeer and a token provider serialises (§9.4)', function () use ($clean): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        // Built inline: no helper frame holding a Closure may be on the stack (V7).
        new Mailer('mx.test', port: 70000, username: REDACT_USER, oauthToken: static fn (bool $refresh): string => REDACT_TOKEN,
            verifyPeer: static fn (): bool => true, logger: static function (string $line): void {
            }, clock: new FixedClock(), random: new SeededRandom(), connector: new ScriptedConnector([]));
        Assert::fail('nothing was thrown');
    } catch (ConfigException $e) {
        $frames = \array_values(\array_filter($e->getTrace(), static fn (array $f): bool => ($f['function'] ?? '') === '__construct'));
        $frame = $frames[0];
        Assert::same(Mailer::class, $frame['class'] ?? null);
        foreach ($frame['args'] as $arg) {
            Assert::false($arg instanceof \Closure || $arg instanceof ScriptedConnector || $arg instanceof FixedClock,
                'every Closure and injected object left the parameters before validation (§2.5)');
        }
        Assert::instanceOf(ConfigException::class, \unserialize(\serialize($e)));
        $clean(['the trace' => \print_r($e->getTrace(), true) . \var_export($e->getTrace(), true), 'serialize' => \serialize($e)]);
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('redaction (Mailer): a password given as a string or a Secret is never in a construction trace', function () use ($clean): void {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        foreach ([REDACT_PASSWORD, \Tehsmtp\Secret::of(REDACT_PASSWORD)] as $password) {
            try {
                new Mailer('bad host', port: 25, tls: Tls::None, username: REDACT_USER, password: $password,
                    plaintextAuth: \Tehsmtp\PlaintextAuth::LoopbackOnly);
                Assert::fail('nothing was thrown');
            } catch (ConfigException $e) {
                $clean(['the trace' => \print_r($e->getTrace(), true) . \var_export($e->getTrace(), true) . $e->getTraceAsString(),
                    'serialize' => \serialize($e), 'the message' => $e->getMessage()]);
            }
        }
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});
