<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Capabilities;
use Tehsmtp\Reason;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;
use Tehsmtp\Wire;

/*
 * RFC 5321 vectors (§9.4 "Replies / EHLO"): the reply grammar of §4.2
 *     Reply-line = *( Reply-code "-" [ textstring ] CRLF ) Reply-code [ SP textstring ] CRLF
 *     Reply-code = %x32-35 %x30-35 %x30-39
 * and the EHLO response of §4.1.1.1, read through the real Wire and Capabilities::fromEhlo.
 */

/**
 * Reads one reply from these raw bytes (a single-quoted S| chunk spec).
 *
 * @return array{\Tehsmtp\Reply, list<string>, list<string>} the reply, its raw texts, the warnings
 */
$read = static function (string $chunks, Stage $stage = Stage::Rcpt, array $allowed3xx = []): array {
    $io = new ScriptedStream(['S| ' . $chunks]);
    $wire = new Wire($io, $io->clock(), null);
    $reply = $wire->readReply($stage, 300.0, true, $allowed3xx, $raw);
    return [$reply, $raw, $wire->takeWarnings()];
};

$fails = static function (string $chunks, Stage $stage = Stage::Rcpt, array $allowed3xx = []): SmtpException {
    $io = new ScriptedStream(['S| ' . $chunks]);
    $wire = new Wire($io, $io->clock(), null);
    return Assert::throws(SmtpException::class, fn () => $wire->readReply($stage, 300.0, true, $allowed3xx), Reason::Protocol);
};

dataset('valid replies (RFC 5321 §4.2)', [
    'bare 250: no SP, no text (research item 35)' => ['250\r\n', 250, ['']],
    'SP and empty text' => ['250 \r\n', 250, ['']],
    'single line' => ['250 OK\r\n', 250, ['OK']],
    'multi-line' => ['250-first\r\n250-second\r\n250 last\r\n', 250, ['first', 'second', 'last']],
    'continuation without text' => ['250-\r\n250 done\r\n', 250, ['', 'done']],
    'last line bare' => ['250-a\r\n250\r\n', 250, ['a', '']],
    'lowest code' => ['200 x\r\n', 200, ['x']],
    'highest code' => ['559 x\r\n', 559, ['x']],
    'second digit 5' => ['454 4.7.0 TLS not available\r\n', 454, ['4.7.0 TLS not available']],
    'text with HTAB and UTF-8 (RFC 6531 §3.7.4)' => ['250 a\tb ✔\r\n', 250, ["a\tb ✔"]],
    'text with a hyphen after SP' => ['250 -dash\r\n', 250, ['-dash']],
    'text starting with the code again' => ['250-250 x\r\n250 250\r\n', 250, ['250 x', '250']],
], function (string $chunks, int $code, array $texts) use ($read): void {
    [$reply, $raw] = $read($chunks);
    Assert::same($code, $reply->code);
    Assert::same($texts, $raw);
});

dataset('codes outside [2-5][0-5][0-9] are Protocol errors (research item 42, P19)', [
    '1yz' => '150 ok\r\n', '0yz' => '050 ok\r\n', '6yz' => '650 ok\r\n', '9yz' => '999 x\r\n',
    '260' => '260 ok\r\n', '470' => '470 x\r\n', '590' => '590 x\r\n',
], function (string $chunks) use ($fails): void {
    Assert::contains('malformed reply line', $fails($chunks)->getMessage());
});

dataset('malformed lines are Protocol errors (research item 35)', [
    'two digits' => '25\r\n',
    'four digits' => '2500 x\r\n',
    'no separator' => '250x\r\n',
    'TAB separator' => '250\tx\r\n',
    'letters' => 'abc def\r\n',
    'empty line' => '\r\n',
    'leading space' => ' 250 x\r\n',
    'NUL after the code' => '250\x00x\r\n',
    'HTTP' => 'HTTP/1.1 400 Bad Request\r\n',
    'bad later line' => '250-ok\r\nxyz\r\n',
], function (string $chunks) use ($fails): void {
    $fails($chunks);
});

dataset('a code change within a reply is a Protocol error (research item 36)', [
    'mixed codes' => '250-a\r\n251 b\r\n',
    'mixed class' => '250-a\r\n550 b\r\n',
    'injected 421' => '250-a\r\n421 bye\r\n',
], function (string $chunks) use ($fails): void {
    Assert::contains('within one reply', $fails($chunks)->getMessage());
});

dataset('a stray 3yz is a Protocol error; 354 after DATA and 334 in AUTH are allowed (research item 45)', [
    'stray 354' => ['354 go\r\n', Stage::Mail, [], false],
    'stray 334' => ['334 \r\n', Stage::Rcpt, [], false],
    '301' => ['301 x\r\n', Stage::Data, [354], false],
    '354 after DATA' => ['354 go\r\n', Stage::Data, [354], true],
    '334 in AUTH' => ['334 VXNlcm5hbWU6\r\n', Stage::Auth, [334], true],
    '354 is not a 334' => ['354 go\r\n', Stage::Auth, [334], false],
], function (string $chunks, Stage $stage, array $allowed, bool $ok) use ($read, $fails): void {
    if ($ok) {
        Assert::same((int) \substr($chunks, 0, 3), $read($chunks, $stage, $allowed)[0]->code);
    } else {
        Assert::contains('unexpected intermediate reply', $fails($chunks, $stage, $allowed)->getMessage());
    }
});

test('a bare LF ends a server line (tolerated, research item 37) with the warning bare-lf-from-server', function () use ($read): void {
    [$reply, $raw, $warnings] = $read('250-a\n250 b\n');
    Assert::same(['a', 'b'], $raw);
    Assert::same(['bare-lf-from-server: the server ended a reply line with LF instead of CRLF'], $warnings);
});

test('a line over 16 KiB is a Protocol error; 16 KiB is accepted (research item 39)', function () use ($read, $fails): void {
    [$reply, $raw] = $read('250 ' . \str_repeat('a', Wire::MAX_LINE - 4) . '\r\n');
    Assert::same(Wire::MAX_LINE - 4, \strlen($raw[0]));
    $fails('250 ' . \str_repeat('a', Wire::MAX_LINE - 3) . '\r\n');
});

test('more than 256 lines is a Protocol error (research item 39)', function () use ($read, $fails): void {
    Assert::count(256, $read(\str_repeat('250-x\r\n', 255) . '250 y\r\n')[1]);
    $fails(\str_repeat('250-x\r\n', 256) . '250 y\r\n');
});

test('a 12 KiB 334 challenge decodes intact from the raw text (RFC 4954 §4; §9.4)', function () use ($read): void {
    $challenge = '';
    for ($i = 0; \strlen($challenge) < 9216; $i++) {
        $challenge .= \hash('sha256', "challenge {$i}", true);
    }
    $challenge = \substr($challenge, 0, 9216);
    $b64 = \base64_encode($challenge);
    Assert::same(12288, \strlen($b64));
    [$reply, $raw] = $read('334 ' . $b64 . '\r\n', Stage::Auth, [334]);
    Assert::same([$b64], $raw, 'untruncated');
    Assert::same($challenge, \base64_decode($raw[0], true));
    Assert::same(512, \strlen($reply->lines[0]), 'the display line is capped; the raw text is not');
});

test('EHLO: a bare "250 domain" reply offers no extensions (research item 26)', function () use ($read): void {
    [$reply, $raw] = $read('250 mx.example.com\r\n', Stage::Ehlo);
    $caps = Capabilities::fromEhlo($raw, 0, false);
    Assert::same([], $caps->toArray()['keywords']);
    Assert::same('mx.example.com', $caps->server());
});

test('EHLO: a typical Postfix reply', function () use ($read): void {
    [$reply, $raw] = $read('250-mail.example.com\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n'
        . '250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n', Stage::Ehlo);
    $caps = Capabilities::fromEhlo($raw, 0, false);
    Assert::same(['PIPELINING', 'SIZE', 'VRFY', 'ETRN', 'STARTTLS', 'ENHANCEDSTATUSCODES', '8BITMIME', 'DSN', 'SMTPUTF8', 'CHUNKING'],
        \array_keys($caps->toArray()['keywords']));
    Assert::same(10240000, $caps->sizeLimit());
    Assert::same(null, $reply->enhanced, 'EHLO replies never carry enhanced codes (RFC 2034)');
});

test('EHLO: an Exchange-style reply with the legacy AUTH= line (research item 28)', function () use ($read): void {
    [, $raw] = $read('250-outlook.example Hello [192.0.2.1]\r\n250-SIZE 157286400\r\n250-PIPELINING\r\n250-DSN\r\n'
        . '250-ENHANCEDSTATUSCODES\r\n250-AUTH LOGIN XOAUTH2\r\n250-AUTH=LOGIN\r\n250-8BITMIME\r\n250-BINARYMIME\r\n'
        . '250-CHUNKING\r\n250 SMTPUTF8\r\n', Stage::Ehlo);
    $caps = Capabilities::fromEhlo($raw, 1, true);
    Assert::same(['LOGIN', 'XOAUTH2'], $caps->authMechanisms());
    Assert::true($caps->has('BINARYMIME'));
    Assert::same('outlook.example Hello [192.0.2.1]', $caps->server());
});

test('EHLO: keywords are case-insensitive and upper-cased (research item 27)', function () use ($read): void {
    [, $raw] = $read('250-mx\r\n250-pipelining\r\n250-Size 100\r\n250 auth plain\r\n', Stage::Ehlo);
    $caps = Capabilities::fromEhlo($raw, 0, false);
    Assert::same(['PIPELINING', 'SIZE', 'AUTH'], \array_keys($caps->toArray()['keywords']));
    Assert::same(['PLAIN'], $caps->authMechanisms());
});

test('EHLO: the raw texts, never the sanitised display lines, feed the parser (§3.4)', function () use ($read): void {
    $long = 'X-LONG ' . \implode(' ', \array_map(static fn (int $i): string => "p{$i}", \range(1, 200)));
    [$reply, $raw] = $read('250-mx\r\n250 ' . $long . '\r\n', Stage::Ehlo);
    Assert::true(\strlen($long) > 512);
    Assert::true(\str_ends_with($reply->lines[1], '...'), 'the display line is cut');
    Assert::count(200, Capabilities::fromEhlo($raw, 0, false)->params('X-LONG'), 'the parser saw everything');
});
