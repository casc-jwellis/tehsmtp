<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ByteStream;
use Tehsmtp\ConfigException;
use Tehsmtp\Connector;
use Tehsmtp\DeliveryUnknownException;
use Tehsmtp\Mailer;
use Tehsmtp\Outcome;
use Tehsmtp\PlaintextAuth;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\Session;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Tls;
use Tehsmtp\Wire;

/*
 * I13 and §8.4 through the Mailer: no userland frame that can throw holds a revealed credential,
 * and no trace argument is a Closure, a certificate, a key, a resource or an object that reaches
 * the socket (Session, Wire, ByteStream, Connector), so serialize($e) succeeds and a dumped trace
 * shows nothing it should not (V2, V7). The Mailer constructor scrubs every such parameter before
 * it validates anything (§2.5), also under opcache (V11). A deprecation raised inside a Guard
 * frame never reaches the application's error handler, even one that throws (D35).
 *
 * The stream-level half of I13 (a closed resource gives IoEvent::Error, never a TypeError holding
 * the bytes) is in tests/stream/StreamByteStreamTest.php.
 */

const SCRUB_USER = 'ann@example.test';
const SCRUB_PASSWORD = 'Scrub-Pa55w0rd-9f3e';

/**
 * Every trace argument (of $e and its previous chain) that must not be there.
 *
 * @return list<string> where, and what
 */
$offenders = static function (\Throwable $e): array {
    $found = [];
    $walk = static function (mixed $value, string $where) use (&$walk, &$found): void {
        if ($value instanceof Session || $value instanceof Wire || $value instanceof ByteStream || $value instanceof Connector
            || $value instanceof \Closure || $value instanceof \OpenSSLCertificate || $value instanceof \OpenSSLAsymmetricKey
            || \is_resource($value)) {
            $found[] = "{$where}: " . \get_debug_type($value);
        } elseif (\is_array($value)) {
            foreach ($value as $key => $item) {
                $walk($item, "{$where}[{$key}]");
            }
        } elseif (\is_string($value) && (\str_contains($value, SCRUB_PASSWORD) || \str_contains($value, \base64_encode(SCRUB_PASSWORD)))) {
            $found[] = "{$where}: the password";
        }
    };
    for ($t = $e; $t !== null; $t = $t->getPrevious()) {
        foreach ($t->getTrace() as $frame) {
            foreach ($frame['args'] ?? [] as $i => $arg) {
                $walk($arg, ($frame['class'] ?? '') . ($frame['type'] ?? '') . $frame['function'] . "() argument {$i}");
            }
        }
    }
    return $found;
};

$needsTls = static function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
};

/**
 * The failures, by name: [scripts for the connector, Mailer options, the Message (a path to a
 * file that vanished, or null), what send() throws]. Built inside the test from the name, so the
 * case data (arguments of the test's own frame) holds no credential and no Closure.
 */
$failure = static function (string $name) use ($needsTls): array {
    $implicit = ['tls' => Tls::Implicit, 'port' => 465];
    $auth = $implicit + ['username' => SCRUB_USER, 'password' => SCRUB_PASSWORD];
    $send = [...MailerHarness::tx(true, MailerHarness::accepted()), 'C: DATA', 'S: 354 go ahead', '!body'];
    $tlsFirst = \in_array($name, ['a TLS certificate failure', 'verifyPeer throws', 'AUTH 535', 'the token provider throws'], true);
    if ($tlsFirst) {
        $needsTls();
    }
    return match ($name) {
        'connect refused' => [[new SmtpException('cannot connect', Reason::Connect, Outcome::Transient, Stage::Connect,
            Scope::Session, retrySafe: true)], [], SmtpException::class],
        'the greeting times out' => [[['!timeout']], [], SmtpException::class],
        'a TLS certificate failure' => [[['!tls fail:certificate verify failed']], $implicit, SmtpException::class],
        'verifyPeer throws' => [[['!tls ok']], $implicit + ['verifyPeer' => static function (): bool {
            throw new \RuntimeException('policy lookup failed');
        }], SmtpException::class],
        'AUTH 535' => [[['!tls ok', ...MailerHarness::setup(['AUTH PLAIN']), 'C~ ^AUTH PLAIN \S+$', 'S: 535 5.7.8 no',
            ...MailerHarness::quit()]], $auth, SmtpException::class],
        'the token provider throws' => [[['!tls ok', ...MailerHarness::setup(['AUTH XOAUTH2']), ...MailerHarness::quit()]],
            ['password' => null, 'oauthToken' => static function (bool $refresh): string {
                throw new \RuntimeException('token endpoint down');
            }] + $auth, SmtpException::class],
        'MAIL refused' => [[[...MailerHarness::setup(), ...MailerHarness::tx(true, [['MAIL FROM:<ann@example.test>', '550 5.7.1 no'],
            ['RCPT TO:<bob@example.test>', '503 5.5.1 no']]), 'C: RSET', 'S: 250 ok', ...MailerHarness::quit()]], [], SmtpException::class],
        'a body write failure' => [[[...MailerHarness::setup(), ...MailerHarness::tx(true, MailerHarness::accepted()), 'C: DATA',
            'S: 354 go ahead', '!write-fail after=100', '!eof']], [], SmtpException::class],
        'a timeout after "."' => [[[...MailerHarness::setup(), ...$send, 'C: .', '!timeout']], [], DeliveryUnknownException::class],
        'over the SIZE limit' => [[[...MailerHarness::setup(['SIZE 100']), ...MailerHarness::quit()]], [], SmtpException::class],
        'EOF, the reconnect, EOF again' => [[[...MailerHarness::setup(), 'C* MAIL FROM:<ann@example.test> ⏎ RCPT TO:<bob@example.test>',
            '!eof'], [...MailerHarness::setup(), 'C* MAIL FROM:<ann@example.test> ⏎ RCPT TO:<bob@example.test>', '!eof']], [],
            SmtpException::class],
    };
};

dataset('trace scrub: no frame of a failing send holds a credential, a Closure or the socket; serialize($e) succeeds (I13, V7)', [
    'connect refused' => ['connect refused'], 'the greeting times out' => ['the greeting times out'],
    'a TLS certificate failure' => ['a TLS certificate failure'], 'verifyPeer throws' => ['verifyPeer throws'],
    'AUTH 535' => ['AUTH 535'], 'the token provider throws' => ['the token provider throws'], 'MAIL refused' => ['MAIL refused'],
    'a body write failure' => ['a body write failure'], 'a timeout after "."' => ['a timeout after "."'],
    'over the SIZE limit' => ['over the SIZE limit'], 'EOF, the reconnect, EOF again' => ['EOF, the reconnect, EOF again'],
], function (string $name) use ($failure, $offenders): void {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        [$scripts, $options, $expected] = $failure($name);
        $clock = new FixedClock(step: 0.001);
        $connector = new ScriptedConnector($scripts, $clock);
        [$mailer] = MailerHarness::mailer($connector, $clock, $options);
        unset($options);   // the case's Closures leave this frame too
        $e = null;
        try {
            $mailer->send(MailerHarness::message());
        } catch (SmtpException | DeliveryUnknownException $caught) {
            $e = $caught;
        }
        Assert::instanceOf($expected, $e);
        Assert::same([], $offenders($e));
        $copy = \unserialize(\serialize($e));
        Assert::same([$e::class, $e->getMessage()], [$copy::class, $copy->getMessage()]);
        Assert::notContains(SCRUB_PASSWORD, \print_r($e->getTrace(), true) . \var_export($e->getTrace(), true) . $e->getTraceAsString());
        $mailer->close();
        $connector->assertDone();
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('trace scrub: a file attachment gone at render time is Local, before any I/O, with a clean trace (§6.8)', function () use ($offenders): void {
    $dir = Runner::tempDir('scrub-attachment');
    try {
        \file_put_contents("{$dir}/invoice.pdf", '%PDF-1.4 test');
        $message = MailerHarness::message()->attach("{$dir}/invoice.pdf");
        \unlink("{$dir}/invoice.pdf");
        $connector = new ScriptedConnector([]);
        [$mailer] = MailerHarness::mailer($connector, new FixedClock(step: 0.001));
        $e = Assert::throws(SmtpException::class, fn () => $mailer->send($message), Reason::Local);
        Assert::same([Outcome::Transient, Stage::Prepare, true], [$e->outcome, $e->stage, $e->retrySafe]);
        Assert::same([], $offenders($e));
        Assert::instanceOf(SmtpException::class, \unserialize(\serialize($e)));
        Assert::same([], $connector->calls());
    } finally {
        Runner::removeTree($dir);
    }
});

/** The Mailer constructor's parameter positions, by name. */
$positions = static function (): array {
    $out = [];
    foreach ((new \ReflectionMethod(Mailer::class, '__construct'))->getParameters() as $p) {
        $out[$p->getName()] = $p->getPosition();
    }
    return $out;
};

test('trace scrub: the constructor empties every credential, Closure and injected parameter before validating (§2.5, V2)', function () use ($positions, $offenders): void {
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        // Inline: a helper frame holding these Closures would be in the trace too (gotcha 5).
        new Mailer('mx.test', port: 0, tls: Tls::None, username: SCRUB_USER, password: SCRUB_PASSWORD,
            plaintextAuth: PlaintextAuth::LoopbackOnly, dkim: [], pins: [], sslOptions: [],
            logger: static function (string $line): void {
            }, clock: new FixedClock(), random: new SeededRandom(), connector: new ScriptedConnector([]));
        Assert::fail('nothing was thrown');
    } catch (ConfigException $e) {
        $frame = \array_values(\array_filter($e->getTrace(), static fn (array $f): bool => $f['function'] === '__construct'))[0];
        $args = $frame['args'];
        $at = $positions();
        foreach (['logger', 'clock', 'random', 'connector', 'dkim', 'pins', 'sslOptions', 'verifyPeer'] as $name) {
            Assert::true(\array_key_exists($at[$name], $args), "the {$name} argument is recorded");
            Assert::same(null, $args[$at[$name]], "the {$name} parameter slot");
        }
        // PHP 8.2+ records a #[\SensitiveParameter] as a wrapper; it holds the scrubbed value.
        $password = $args[$at['password']];
        Assert::same(null, \is_object($password) && \method_exists($password, 'getValue') ? $password->getValue() : $password,
            'the password parameter slot');
        Assert::same('mx.test', $args[$at['host']], 'the other arguments are recorded as given');
        Assert::same([], $offenders($e));
        Assert::instanceOf(ConfigException::class, \unserialize(\serialize($e)));
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});

test('trace scrub under opcache: the constructor scrub survives the optimiser (V11)', function (): void {
    $script = <<<'PHP'
        <?php
        declare(strict_types=1);
        ini_set('zend.exception_ignore_args', '0');
        require getenv('TEHSMTP_LIB');
        $password = 'opcache-' . 'Scrub-Pa55w0rd';
        $result = [];
        try {
            new Tehsmtp\Mailer('mx.test', port: 0, tls: Tehsmtp\Tls::None, username: 'u@example.test', password: $password,
                plaintextAuth: Tehsmtp\PlaintextAuth::LoopbackOnly, logger: static function (string $line): void {},
                random: new Tehsmtp\SystemRandom());
        } catch (Tehsmtp\ConfigException $e) {
            $frame = null;
            foreach ($e->getTrace() as $f) {
                if ($f['function'] === '__construct') { $frame = $f; break; }
            }
            $slot = $frame['args'][4] ?? null;   // password
            $result['password'] = is_object($slot) && method_exists($slot, 'getValue') ? $slot->getValue() : $slot;
            $result['logger'] = array_key_exists(31, $frame['args']) ? $frame['args'][31] : 'missing';
            $result['random'] = array_key_exists(33, $frame['args']) ? $frame['args'][33] : 'missing';
            $dump = print_r($e->getTrace(), true) . var_export($e->getTrace(), true);
            $result['leak'] = str_contains($dump, $password);
            $result['serialize'] = is_string(serialize($e));
        }
        $status = function_exists('opcache_get_status') ? opcache_get_status(false) : false;
        $result['opcache'] = is_array($status) && !empty($status['opcache_enabled']);
        echo json_encode($result);
        PHP;
    $flags = Child::opcacheFlags() ?? skip('Zend OPcache cannot be enabled in a child process here');
    foreach ([['opcache.enable_cli=0'], $flags] as $ini) {
        $run = Child::run($script, $ini);
        Assert::same('', $run['stderr'], Child::describe($run));
        Assert::same(['password' => null, 'logger' => null, 'random' => null, 'leak' => false, 'serialize' => true,
            'opcache' => $ini === $flags], \json_decode($run['stdout'], true), Child::describe($run));
    }
});

test('trace scrub: a deprecation inside a Guard frame at the credential write never reaches a throwing application handler (D35)', function (): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $called = new \ArrayObject();
    [$connector, $clock] = MailerHarness::scripted(['!tls ok', ...MailerHarness::setup(['PIPELINING', 'AUTH PLAIN']),
        '!deprecation the old credential API is deprecated', 'C~ ^AUTH PLAIN \S+$', 'S: 235 ok',
        ...MailerHarness::tx(true, MailerHarness::accepted()), ...MailerHarness::data(), ...MailerHarness::quit()]);
    [$mailer, $log] = MailerHarness::mailer($connector, $clock, ['tls' => Tls::Implicit, 'port' => 465, 'username' => SCRUB_USER,
        'password' => SCRUB_PASSWORD]);
    \set_error_handler(static function (int $level, string $message) use ($called): bool {
        $called[] = $message;
        throw new \ErrorException($message, 0, $level);   // what many frameworks do
    });
    try {
        $result = $mailer->send(MailerHarness::message());
    } finally {
        \restore_error_handler();
    }
    Assert::same([], $called->getArrayCopy(), 'the application handler was never called inside the Guard frame');
    $deprecations = \array_values(\array_filter($result->warnings, static fn (string $w): bool => \str_starts_with($w, 'php-deprecation: ')));
    Assert::count(1, $deprecations);
    Assert::contains('the old credential API is deprecated', $deprecations[0]);
    Assert::count(1, Runner::takeDeprecations(), 'the runner\'s sink saw it (§8.5)');
    Assert::notContains(SCRUB_PASSWORD, MailerHarness::logText($log) . \implode("\n", $result->warnings));
    $mailer->close();
    $connector->assertDone();
});

test('trace scrub: a logger that throws at the credential line unwinds with no credential in any frame (I13)', function () use ($offenders): void {
    if (!\extension_loaded('openssl')) {
        skip('ext-openssl is not loaded');
    }
    $saved = (string) \ini_get('zend.exception_ignore_args');
    \ini_set('zend.exception_ignore_args', '0');
    try {
        $io = new ScriptedStream(['!tls ok', ...MailerHarness::setup(['AUTH PLAIN']), 'C~ ^AUTH PLAIN \S+$'], new FixedClock(step: 0.001));
        $connector = new ScriptedConnector([$io], $io->clock());
        $logger = static function (string $line): void {
            if (\str_starts_with($line, 'C: AUTH PLAIN')) {
                throw new \RuntimeException('the application logger failed');
            }
        };
        $mailer = new Mailer('mx.test', port: 465, tls: Tls::Implicit, username: SCRUB_USER, password: SCRUB_PASSWORD, helo: 'client.test',
            logger: $logger, clock: $io->clock(), random: new SeededRandom(), connector: $connector);
        unset($logger);
        $thrown = null;
        try {
            $mailer->send(MailerHarness::message());
        } catch (\RuntimeException $e) {
            $thrown = $e;
        }
        Assert::same('the application logger failed', $thrown?->getMessage());
        $found = \array_values(\array_filter($offenders($thrown), static fn (string $o): bool => \str_contains($o, 'the password')));
        Assert::same([], $found);
        Assert::notContains(SCRUB_PASSWORD, \print_r($thrown->getTrace(), true) . \var_export($thrown->getTrace(), true));
        Assert::true($io->closed(), 'the half-sent session was closed, never left in an undefined state');
        Assert::false($mailer->info()['connected']);
    } finally {
        \ini_set('zend.exception_ignore_args', $saved);
    }
});
