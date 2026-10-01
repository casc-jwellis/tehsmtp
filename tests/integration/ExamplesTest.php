<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Dkim;

/*
 * Every example in examples/ runs as a real PHP process against a ServerProcess (§11 "Examples run
 * against tests/support/fakeserver.php through environment overrides"): TEHSMTP_EXAMPLE_HOST, _PORT,
 * _TLS and _CAFILE for the target, _USER, _PASSWORD and _TOKEN for AUTH (the fake server's test
 * accounts), _DKIM_KEY and _DKIM_ED25519 (the test keys). Each test then checks what the example
 * printed and what the server recorded: the envelope, the decoded message, the AUTH that was used and
 * that the client broke no protocol rule. So the examples cannot rot, and the README code (which is
 * the same code) stays true.
 *
 * The child PHP gets the same sodium and intl as this process, so example 4 signs with both keys
 * when sodium is available and with RSA only otherwise. Always 127.0.0.1 (the test leaf has an IP SAN).
 */

$examples = \realpath(__DIR__ . '/../../examples');
$dkimDir = \realpath(__DIR__ . '/../fixtures/dkim');

/** "extension=sodium" style flags so the child has the extensions this process has (default ini may lack them). */
$extensionFlags = static function (): array {
    static $flags = null;
    if ($flags === null) {
        $probe = Child::run('<?php echo implode(",", array_filter(["openssl", "sodium", "intl", "fileinfo"], "extension_loaded"));');
        $default = \explode(',', \trim($probe['stdout']));
        $flags = [];
        foreach (['openssl', 'sodium', 'intl', 'fileinfo'] as $extension) {
            if (\extension_loaded($extension) && !\in_array($extension, $default, true)) {
                $flags[] = "extension={$extension}";
            }
        }
    }
    return $flags;
};

/**
 * Runs example $file against $server; returns Child::run()'s result.
 *
 * @param array<string, string> $env TEHSMTP_EXAMPLE_* additions (without the prefix)
 */
$run = static function (string $file, ServerProcess $server, string $tls, array $env = []) use ($examples, $extensionFlags): array {
    $variables = ['HOST' => $server->address(), 'PORT' => (string) $server->port()];
    if ($tls !== 'default') {
        $variables['TLS'] = $tls;
    }
    if ($tls !== 'none' && $tls !== 'default') {
        $variables['CAFILE'] = CertFactory::ca()['cert'];
    }
    $prefixed = [];
    foreach ($env + $variables as $name => $value) {
        $prefixed['TEHSMTP_EXAMPLE_' . $name] = $value;
    }
    return Child::run("{$examples}/{$file}", $extensionFlags(), [], null, 30.0, false, $prefixed);
};

/** The fake server's test accounts: USER and PASSWORD. */
$account = ['USER' => FakeSmtpServer::USER, 'PASSWORD' => FakeSmtpServer::PASSWORD];

/** Asserts a clean run: exit code 0 and nothing on stderr. */
$clean = static function (array $result, bool $stderr = true): void {
    Assert::same(0, $result['exit'], Child::describe($result));
    if ($stderr) {
        Assert::same('', $result['stderr'], 'no PHP warning, notice or deprecation: ' . Child::describe($result));
    }
};

test('examples/01-simple: a text email over STARTTLS with PLAIN, verified through the test CA', function () use ($run, $account, $clean): void {
    $server = IntegrationKit::tlsServer('starttls', ['profile' => ['auth' => ['PLAIN', 'LOGIN']]]);
    try {
        $result = $run('01-simple.php', $server, 'starttls', $account);
        $clean($result);
        Assert::same(1, \count($server->messages()));
        $stored = $server->messages()[0];
        $entity = MimeDecoder::parse($stored['data']);
        Assert::same(\trim($result['stdout']), (string) MimeDecoder::header($entity, 'Message-ID'), 'the example prints the Message-ID');
        Assert::same('me@example.com', $stored['from']);
        Assert::same(['you@example.org'], $stored['to']);
        Assert::same("Hi!\r\nBye.\r\n", $entity['content']);
        Assert::same('Hello', MimeDecoder::header($entity, 'Subject'));
        Assert::same(['EHLO', 'STARTTLS', 'EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        Assert::same([['PLAIN', true]], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples/02-html-attachments: HTML, an inline image, three attachments, five envelope recipients, over implicit TLS', function () use ($run, $account, $clean, $examples): void {
    $server = IntegrationKit::tlsServer('implicit');
    try {
        $result = $run('02-html-attachments.php', $server, 'implicit', $account);
        $clean($result);
        Assert::matches('/\ASent <[^>\r\n]+> \(5 accepted\)\r?\n\z/', $result['stdout']);
        $stored = $server->messages()[0];
        Assert::same('orders@example.com', $stored['from']);
        Assert::same(['ann@example.org', 'bob@example.net', 'carla@example.org', 'dave@example.org', 'audit@example.com'], $stored['to']);

        $entity = MimeDecoder::parse($stored['data']);
        Assert::same('multipart/mixed(multipart/alternative(text/plain,multipart/related(text/html,image/png)),application/pdf,application/pdf,text/csv)',
            MimeDecoder::shape($entity));
        Assert::same(null, MimeDecoder::header($entity, 'Bcc'), 'Bcc is envelope only');
        Assert::same('Your invoice №1042 ✔', EncodedWordDecoder::decode((string) MimeDecoder::header($entity, 'Subject')));

        $leaves = MimeDecoder::leaves($entity);
        [$text, $html, $png, $invoice, $transfer, $csv] = $leaves;
        Assert::same("Hello Ann,\r\nyour invoice is attached.", $text['content'], 'inside a multipart: no added final CRLF');
        $cid = \trim((string) MimeDecoder::header($png, 'Content-ID'), '<>');
        Assert::contains("cid:{$cid}", $html['content'], 'the HTML points at the inline image');
        Assert::same(\file_get_contents("{$examples}/assets/logo.png"), $png['content']);
        Assert::same(\file_get_contents("{$examples}/assets/invoice-1042.pdf"), $invoice['content']);
        Assert::same(\file_get_contents("{$examples}/assets/ueberweisung.pdf"), $transfer['content']);
        Assert::same("sku,qty\nA-100,2\nB-200,1\n", $csv['content'], 'attachData() bytes travel unchanged (base64)');
        $disposition = Rfc2231Decoder::parse((string) MimeDecoder::header($transfer, 'Content-Disposition'));
        Assert::same('Überweisung.pdf', $disposition['params']['filename*']);
        Assert::same('invoice-1042.pdf', Rfc2231Decoder::parse((string) MimeDecoder::header($invoice, 'Content-Disposition'))['params']['filename']);
        Assert::same(['EHLO', 'AUTH', 'MAIL', 'RCPT', 'RCPT', 'RCPT', 'RCPT', 'RCPT', 'DATA', 'QUIT'], IntegrationKit::verbs($server->commandLines()));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples/03-gmail-xoauth2: XOAUTH2 with a token provider over STARTTLS', function () use ($run, $clean): void {
    $server = IntegrationKit::tlsServer('starttls', ['profile' => ['auth' => ['XOAUTH2']]]);
    try {
        $result = $run('03-gmail-xoauth2.php', $server, 'starttls', ['USER' => FakeSmtpServer::USER, 'TOKEN' => FakeSmtpServer::TOKEN]);
        $clean($result);
        Assert::same([['XOAUTH2', true]], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        Assert::same(1, \count($server->messages()));
        Assert::same(\trim($result['stdout']), (string) MimeDecoder::header(MimeDecoder::parse($server->messages()[0]['data']), 'Message-ID'));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples/03-gmail-xoauth2: a token the server refuses: the OAuth status is shown, exit code 1, nothing sent', function () use ($run): void {
    $server = IntegrationKit::tlsServer('starttls', ['profile' => ['auth' => ['XOAUTH2']]]);
    try {
        $result = $run('03-gmail-xoauth2.php', $server, 'starttls', ['USER' => FakeSmtpServer::USER, 'TOKEN' => FakeSmtpServer::EXPIRED_TOKEN]);
        Assert::same(1, $result['exit'], Child::describe($result));
        Assert::contains('authentication failed (OAuth status 401)', $result['stdout']);
        Assert::same('', $result['stderr']);
        // The provider returns the same token for the automatic refresh: the server refuses it twice.
        Assert::same([['XOAUTH2', false], ['XOAUTH2', false]], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        Assert::same([], $server->messages());
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples/04-dkim: the message is signed (Ed25519 too when sodium is loaded) and the signatures verify against the printed DNS records', function () use ($run, $account, $clean, $dkimDir): void {
    $rsaKey = 'file://' . \str_replace('\\', '/', "{$dkimDir}/rsa2048.pem");
    $seed = \trim((string) \file_get_contents("{$dkimDir}/ed25519.b64"));
    $server = IntegrationKit::tlsServer('starttls');
    try {
        $result = $run('04-dkim.php', $server, 'starttls', $account + ['DKIM_KEY' => $rsaKey, 'DKIM_ED25519' => $seed]);
        $clean($result);
        $signers = [Dkim::rsa('example.com', 's2026', $rsaKey)];
        $expected = 1;
        if (\extension_loaded('sodium')) {
            \array_unshift($signers, Dkim::ed25519('example.com', 'ed2026', $seed));
            $expected = 2;
        }
        $dns = [];
        foreach ($signers as $signer) {
            $dns[$signer->dnsName()] = $signer->dnsValue();
            Assert::contains($signer->dnsName(), $result['stdout'], 'the example prints the record to publish');
        }
        Assert::contains("Sent <", $result['stdout']);
        Assert::contains(" with {$expected} DKIM signature(s)", $result['stdout']);
        $message = $server->messages()[0]['data'];
        $verified = DkimVerifier::verify($message, $dns);
        Assert::same($expected, \count($verified));
        foreach ($verified as $v) {
            Assert::true($v['ok'], $v['selector'] . ': ' . $v['error']);
        }
        if ($expected === 2) {
            Assert::same(['ed2026', 's2026'], \array_column($verified, 'selector'), 'the first signer is on top');
        }
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples/05-batch: per-subscriber outcomes, a bounce, a deferral and an Unknown delivery; one reconnect; the log never holds the password', function () use ($run, $account): void {
    $server = IntegrationKit::tlsServer('starttls', [
        'profile' => ['rcpt' => ['bounce@example.org' => '550 5.1.1 No such mailbox', 'later@example.org' => '452 4.2.2 Mailbox full, try later']],
        'faults' => [['on' => 'final', 'do' => 'disconnect', 'nth' => 2, 'connection' => 1]],
    ]);
    try {
        $result = $run('05-batch.php', $server, 'starttls', $account);
        Assert::same(0, $result['exit'], Child::describe($result));
        $lines = \explode("\n", \trim(\str_replace("\r\n", "\n", $result['stdout'])));
        Assert::same(5, \count($lines), $result['stdout']);
        Assert::matches('/\Asent ann@example\.org <[^>]+>\z/', $lines[0]);
        Assert::same('bounced bounce@example.org 550 5.1.1 No such mailbox', $lines[1]);
        Assert::same('requeue later@example.org', $lines[2]);
        Assert::same('needs review review@example.org (review@example.org is unknown)', $lines[3]);
        Assert::matches('/\Asent erin@example\.org <[^>]+>\z/', $lines[4]);

        // The Unknown one WAS stored (which is why it must never be re-sent); the next message went over a new connection.
        Assert::same([['ann@example.org'], ['review@example.org'], ['erin@example.org']], \array_column($server->messages(), 'to'));
        Assert::same([1, 1, 2], \array_column($server->messages(), 'connection'));
        Assert::same(2, $server->records()['connections']);
        // The logger line goes to stderr through error_log(): protocol lines, credentials redacted.
        Assert::contains('C: MAIL FROM:<news@example.com>', $result['stderr']);
        Assert::contains('C: AUTH PLAIN [redacted]', $result['stderr']);
        Assert::false(\str_contains($result['stderr'], FakeSmtpServer::PASSWORD));
        Assert::false(\str_contains($result['stderr'], \base64_encode("\0" . FakeSmtpServer::USER . "\0" . FakeSmtpServer::PASSWORD)));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

dataset('examples/06-local-dev-relay: plaintext to a local relay; with credentials they are sent because the peer is loopback', [
    'no AUTH' => [false], 'AUTH, PlaintextAuth::LoopbackOnly' => [true],
], function (bool $withAuth) use ($run, $account, $clean): void {
    $server = ServerProcess::start();
    try {
        $result = $run('06-local-dev-relay.php', $server, 'default', $withAuth ? $account : []);
        $clean($result);
        Assert::matches('/\ADelivered to the relay: <[^>]+>\r?\n\z/', $result['stdout']);
        Assert::same(1, \count($server->messages()));
        Assert::same('dev@example.test', $server->messages()[0]['from']);
        Assert::same(['inbox@example.test'], $server->messages()[0]['to']);
        Assert::same($withAuth ? ['EHLO', 'AUTH', 'MAIL', 'RCPT', 'DATA', 'QUIT'] : ['EHLO', 'MAIL', 'RCPT', 'DATA', 'QUIT'],
            IntegrationKit::verbs($server->commandLines()));
        Assert::same($withAuth ? [['PLAIN', true]] : [], \array_map(static fn (array $a): array => [$a['mechanism'], $a['ok']], $server->records()['auths']));
        $server->assertClean();
    } finally {
        $server->stop();
    }
});

test('examples: all six run, and each one is covered above (no example is added without a test)', function () use ($examples): void {
    $files = \array_map('basename', \glob("{$examples}/*.php") ?: []);
    \sort($files);
    Assert::same(['01-simple.php', '02-html-attachments.php', '03-gmail-xoauth2.php', '04-dkim.php', '05-batch.php', '06-local-dev-relay.php'], $files);
});
