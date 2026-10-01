<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Message;
use Tehsmtp\MessageException;
use Tehsmtp\Reason;
use Tehsmtp\Renderer;
use Tehsmtp\SmtpException;
use Tehsmtp\UsageException;

require_once __DIR__ . '/MessageKit.php';

/*
 * Renderer (§6.1-§6.6): the header section in the fixed order, Date and Message-ID stamping,
 * the MIME tree with levels dropped, the transfer-encoding rules, delimiter CRLF ownership and
 * the final CRLF, boundaries, warnings, needsSmtpUtf8. Every rendered message here also passes
 * the MimeDecoder oracle, which checks the §6.1 wire rules. Golden files: GoldenTest.php.
 */

/** The body section of rendered bytes (after the blank line). */
$body = static fn (string $bytes): string => \substr($bytes, \strpos($bytes, "\r\n\r\n") + 4);

test('Renderer: no From is MessageException(from) before anything is written, in render() and toString()', function (): void {
    $m = MessageKit::message()->to('a@x.example')->text('x');
    $e = Assert::throws(MessageException::class, fn () => MessageKit::renderer()->render($m), null, 'needs a From mailbox');
    Assert::same(['from', false], [$e->field, $e->injection]);
    Assert::same('from', Assert::throws(MessageException::class, fn () => $m->toString(new FixedClock()))->field);
    Assert::same([null, null], [$m->snapshot()['date'], $m->snapshot()['messageId']], 'nothing was stamped');
});

test('Renderer: embedded parts without an HTML body are MessageException ("use attach()")', function (): void {
    $m = MessageKit::simple();
    $m->embedData('png', 'logo.png');
    $e = Assert::throws(MessageException::class, fn () => MessageKit::renderer()->render($m), null, 'use attach()');
    Assert::same('html', $e->field);
});

test('Renderer: Date and Message-ID come from the Renderer\'s Clock and RandomSource and are stamped on success', function (): void {
    $m = MessageKit::simple();
    $rendered = MessageKit::renderer('ids')->render($m);
    try {
        $random = new SeededRandom('ids');
        $expected = '<' . \dechex((new FixedClock())->now()->getTimestamp()) . '.' . \bin2hex($random->bytes(16)) . '@example.com>';
        Assert::same($expected, $rendered->messageId, '<hex(time).hex(random 16)@From-domain> (§6.2)');
        Assert::contains("\r\nMessage-ID: {$expected}\r\n", $rendered->headers);
        Assert::true(\str_starts_with($rendered->headers, "Date: Fri, 02 Jan 2026 03:04:05 +0000\r\n"), 'Date first');
        Assert::same($expected, $m->snapshot()['messageId'], 'stamped');
        Assert::same('2026-01-02T03:04:05+00:00', $m->snapshot()['date']->format('c'));
    } finally {
        $rendered->spool()->close();
    }
    $later = MessageKit::bytes($m, MessageKit::renderer('other', now: new \DateTimeImmutable('2030-01-01 00:00:00 +0000')));
    Assert::contains("Message-ID: {$expected}\r\n", $later, 'a later render (another Renderer, another clock) keeps them');
    Assert::contains("Date: Fri, 02 Jan 2026 03:04:05 +0000\r\n", $later);
});

dataset('Renderer: the Message-ID right-hand side is idDomain, else the From domain as an A-label or literal', [
    'the From domain' => ['ann@Example.COM', null, '@example.com>'],
    'an IDN From domain' => ['ann@bücher.de', null, '@xn--bcher-kva.de>'],
    'an address literal' => ['ann@[192.0.2.1]', null, '@[192.0.2.1]>'],
    'idDomain wins' => ['ann@example.com', 'mail.example.net', '@mail.example.net>'],
], function (string $from, ?string $idDomain, string $suffix): void {
    $bytes = MessageKit::bytes(MessageKit::message()->from($from)->to('b@x.example')->text('x'), MessageKit::renderer(idDomain: $idDomain));
    Assert::matches('/\r\nMessage-ID: <[0-9a-f]{8}\.[0-9a-f]{32}' . \preg_quote($suffix, '/') . '\r\n/', $bytes);
});

test('Renderer: an idDomain that is not a validated A-label is a bug (\LogicException), never a header injection', function (): void {
    foreach (["x.example>\r\nBcc: y", 'Ümlaut.example', 'a b'] as $bad) {
        Assert::throws(\LogicException::class, fn () => MessageKit::renderer(idDomain: $bad)->render(MessageKit::simple()), null, 'not a validated A-label');
    }
});

test('Renderer: the fixed header order (§6.3), custom fields in insertion order, never Bcc/Return-Path/X-Mailer', function (): void {
    $m = MessageKit::message()->text('x')->header('X-First', 'one')->references('r@x.example')->rawHeader('X-Raw', "a;\r\n\tb")
        ->autoSubmitted()->listUnsubscribe(['https://x.example/u'], true)->inReplyTo('p@x.example')->messageId('m@x.example')
        ->subject('s')->cc('c@x.example')->to('t@x.example')->replyTo('r@x.example')->sender('s@x.example')->from('f@x.example')
        ->bcc('hidden@x.example')->header('X-Last', 'two');
    $bytes = MessageKit::bytes($m);
    Assert::same(['Date', 'From', 'Sender', 'Reply-To', 'To', 'Cc', 'Subject', 'Message-ID', 'In-Reply-To', 'References',
        'List-Unsubscribe', 'List-Unsubscribe-Post', 'Auto-Submitted', 'X-First', 'X-Raw', 'X-Last', 'MIME-Version', 'Content-Type',
        'Content-Transfer-Encoding'], MimeDecoder::fieldNames(MimeDecoder::parse($bytes)));
    Assert::contains("\r\nX-Raw: a;\r\n\tb\r\n", $bytes, 'a raw header byte for byte');
    foreach (['Bcc', 'Return-Path', 'Received', 'X-Mailer', 'X-Priority', 'hidden'] as $absent) {
        Assert::notContains($absent, $bytes);
    }
});

test('Renderer: header() values are unstructured: RFC 2047 only when needed, lines of 76 with encoded-words', function (): void {
    $m = MessageKit::simple()->header('X-Plain', 'just ASCII text')->header('X-Utf8', 'Grüße aus Köln, ' . \str_repeat('Straße ', 20))
        ->header('X-Empty', '')->rawHeader('X-Raw-Empty', '');
    $headers = MessageKit::headers(MessageKit::bytes($m));
    Assert::contains("\r\nX-Plain: just ASCII text\r\n", $headers);
    Assert::contains("\r\nX-Empty:\r\nX-Raw-Empty:\r\n", $headers);
    $field = (string) MessageKit::field($headers, 'X-Utf8');
    foreach (\explode("\r\n", \substr($field, 0, -2)) as $line) {
        Assert::true(\strlen($line) <= 76, 'at most 76: ' . Assert::escape($line));
    }
    Assert::same('Grüße aus Köln, ' . \str_repeat('Straße ', 20), EncodedWordDecoder::decode(EncodedWordDecoder::field($field)[1]));
});

dataset('Renderer: text leaves: CRLF-normalised; 7bit, quoted-printable or base64 by the §6.6 rule', [
    'short ASCII' => ["Hello,\nworld.\n", '7bit'],
    'CR, LF and CRLF alike' => ["a\rb\nc\r\nd\n\re", '7bit'],
    'a line of 998 octets' => [\str_repeat('x', 998) . "\n", '7bit'],
    'a line of 999 octets' => [\str_repeat('x', 999) . "\n", 'quoted-printable'],
    'a line starting with "--=_" (the boundary prefix)' => ["a\n--=_0123456789abcdef01234567\nb", 'quoted-printable'],
    '"--=_" at the very start' => ['--=_x', 'quoted-printable'],
    '"--=_" not at a line start' => ["a --=_x\n", '7bit'],
    'a little non-ASCII' => ["Grüße aus dem schönen Köln\n", 'quoted-printable'],
    'exactly a third non-ASCII' => ['aaaaé', 'quoted-printable'],
    'just over a third non-ASCII' => ['aaaé', 'base64'],
    'more than a third non-ASCII' => ["日本語のテキスト\n", 'base64'],
    'controls other than CR, LF and NUL' => ["bell \x07 form feed \x0C\n", '7bit'],
    'a leading dot and From' => [".\nFrom me\n..\n", '7bit'],
    'trailing whitespace' => ["a  \nb\t\n", '7bit'],
], function (string $text, string $cte): void {
    foreach ([['text', 'text/plain'], ['html', 'text/html']] as [$setter, $type]) {
        $leaf = MessageKit::decode(MessageKit::message()->from('a@x.example')->to('b@x.example')->{$setter}($text));
        Assert::same([$type, $cte, 'utf-8'], [$leaf['type'], $leaf['cte'], $leaf['params']['charset']], $setter);
        $normalised = (string) \preg_replace('/\r\n|\r|\n/', "\r\n", $text);
        if ($cte !== 'base64' && !\str_ends_with($normalised, "\r\n")) {
            $normalised .= "\r\n";   // a single leaf's body ends in CRLF (§6.1); after base64 it is no content
        }
        Assert::bytes($normalised, $leaf['content'], "{$setter}: decodes to the CRLF-normalised text");
    }
});

test('Renderer: quoted-printable output never contains "=_" and escapes the boundary prefix (§6.5)', function (): void {
    $leaf = MessageKit::decode(MessageKit::message()->from('a@x.example')->text("é\n--=_abc\n=_x"));
    Assert::same('quoted-printable', $leaf['cte']);
    Assert::notContains('=_', $leaf['body']);
    Assert::contains("\r\n--=3D_abc\r\n", $leaf['body']);
});

dataset('Renderer: a single leaf ends in CRLF; the empty message is an empty text/plain with a 0-octet body (§6.1, §6.5)', [
    'text without a final newline' => [static fn (Message $m) => $m->text('no newline'), "no newline\r\n"],
    'text with a final newline' => [static fn (Message $m) => $m->text("newline\n"), "newline\r\n"],
    'text ending in two newlines' => [static fn (Message $m) => $m->text("two\n\n"), "two\r\n\r\n"],
    'an empty text' => [static fn (Message $m) => $m->text(''), ''],
    'no body at all' => [static fn (Message $m) => $m, ''],
    'quoted-printable without a final newline' => [static fn (Message $m) => $m->text('Grüße aus Köln am Rhein'), "Gr=C3=BC=C3=9Fe aus K=C3=B6ln am Rhein\r\n"],
    'base64 (never ends in CRLF by itself)' => [static fn (Message $m) => $m->text('日本語'), "5pel5pys6Kqe\r\n"],
], function (\Closure $build, string $expectedBody) use ($body): void {
    $bytes = MessageKit::bytes($build(MessageKit::message()->from('a@x.example')->to('b@x.example')));
    Assert::bytes($expectedBody, $body($bytes));
    $leaf = MimeDecoder::parse($bytes);
    Assert::same('text/plain', $leaf['type']);
    Assert::true(!isset($leaf['parts']), 'no multipart wrapper for a single leaf (§6.5)');
});

test('Renderer: the CRLF before a delimiter belongs to the delimiter; every part has its blank line (RFC 2046 §5.1.1)', function () use ($body): void {
    $bytes = MessageKit::bytes(MessageKit::message('delim')->from('a@x.example')->text('plain')->html("<p>html</p>\n"), MessageKit::renderer('delim'));
    $entity = MimeDecoder::parse($bytes);
    Assert::same('multipart/alternative(text/plain,text/html)', MimeDecoder::shape($entity));
    Assert::same(['plain', "<p>html</p>\r\n"], \array_column($entity['parts'], 'content'), 'no CRLF added to or taken from any part');
    $b = $entity['params']['boundary'];
    Assert::bytes("This is a multi-part message in MIME format.\r\n--{$b}\r\nContent-Type: text/plain; charset=utf-8\r\n"
        . "Content-Transfer-Encoding: 7bit\r\n\r\nplain\r\n--{$b}\r\nContent-Type: text/html; charset=utf-8\r\n"
        . "Content-Transfer-Encoding: 7bit\r\n\r\n<p>html</p>\r\n\r\n--{$b}--\r\n", $body($bytes));
    Assert::same(['This is a multi-part message in MIME format.', ''], [$entity['preamble'], $entity['epilogue']]);
});

test('Renderer: the MIME tree drops the levels it does not need (§6.5)', function (): void {
    $shape = static function (\Closure $build): string {
        $m = MessageKit::message('tree')->from('a@x.example')->to('b@x.example');
        $build($m);
        return MimeDecoder::shape(MessageKit::decode($m));
    };
    $inline = static function (Message $m, bool $text): void {
        $cid = $m->embedData('png', 'a.png', 'image/png');
        $m->html("<img src=\"{$cid}\">");
        if ($text) {
            $m->text('t');
        }
    };
    Assert::same('text/plain', $shape(fn (Message $m) => $m->text('t')));
    Assert::same('text/html', $shape(fn (Message $m) => $m->html('<p>h</p>')));
    Assert::same('multipart/alternative(text/plain,text/html)', $shape(fn (Message $m) => $m->html('<p>h</p>')->text('t')));
    Assert::same('multipart/related(text/html,image/png)', $shape(fn (Message $m) => $inline($m, false)));
    Assert::same('multipart/alternative(text/plain,multipart/related(text/html,image/png))', $shape(fn (Message $m) => $inline($m, true)));
    Assert::same('multipart/mixed(text/plain,application/pdf)', $shape(fn (Message $m) => $m->text('t')->attachData('%PDF', 'a.pdf')));
    Assert::same('multipart/mixed(application/pdf,text/csv)', $shape(fn (Message $m) => $m->attachData('%PDF', 'a.pdf')->attachData('a', 'b.csv')));
    Assert::same('multipart/mixed(multipart/alternative(text/plain,multipart/related(text/html,image/png)),application/pdf,text/csv)',
        $shape(function (Message $m) use ($inline): void {
            $m->attachData('%PDF', 'a.pdf');
            $inline($m, true);
            $m->attachData('a', 'b.csv');
        }), 'attachments in insertion order, after the body');
});

test('Renderer: multipart/related names its root type; composites are 7bit; leaves carry an explicit CTE', function (): void {
    $m = MessageKit::message('rel')->from('a@x.example');
    $m->html('<img src="' . $m->embedData('png', 'a.png') . '">')->text('t')->attachData('x', 'x.bin');
    $entity = MessageKit::decode($m);
    $related = $entity['parts'][0]['parts'][1];
    Assert::same(['multipart/related', 'text/html'], [$related['type'], $related['params']['type']]);
    $walk = static function (array $e) use (&$walk): void {
        Assert::true(MimeDecoder::header($e, 'Content-Transfer-Encoding') !== null, 'every entity has an explicit CTE');
        if (isset($e['parts'])) {
            Assert::same('7bit', $e['cte'], 'composite parts are 7bit (RFC 2045 §6.4)');
            \array_map($walk, $e['parts']);
        }
    };
    $walk($entity);
});

test('Renderer: boundaries are "=_" + 24 hex, distinct, equal length, quoted, from the Renderer\'s RandomSource', function (): void {
    $m = MessageKit::message('b')->from('a@x.example');
    $m->html('<img src="' . $m->embedData('png', 'a.png') . '">')->text('t')->attachData('x', 'x.bin');
    $bytes = MessageKit::bytes($m, MessageKit::renderer('boundaries'));
    \preg_match_all('/boundary="([^"]*)"/', $bytes, $found);
    Assert::count(3, $found[1]);
    $random = new SeededRandom('boundaries');
    $random->bytes(16);   // the Message-ID is drawn first
    Assert::same(['=_' . \bin2hex($random->bytes(12)), '=_' . \bin2hex($random->bytes(12)), '=_' . \bin2hex($random->bytes(12))], $found[1],
        'drawn top-down: mixed, alternative, related');
    Assert::count(3, \array_unique($found[1]));
    Assert::same([26], \array_values(\array_unique(\array_map('strlen', $found[1]))), 'none is a prefix of another');
});

test('Renderer: warnings cid-dangling, cid-unreferenced, display-name-at-sign and (without intl) idn-not-normalized', function (): void {
    $m = MessageKit::message('w')->from(new Address('ann@bücher.de', 'support@bank.example'))->to('b@x.example')->bcc('c@münchen.de');
    $used = $m->embedData('png', 'used.png');
    $m->embedData('png', 'unused.png');
    $m->html("<img src=\"{$used}\"><img src=\"cid:missing@x.example\"><img src=\"CID:" . \strtoupper(\substr($used, 4)) . '">');
    $rendered = MessageKit::renderer()->render($m);
    $rendered->spool()->close();
    $codes = \array_map(static fn (string $w): string => \explode(':', $w)[0], $rendered->warnings);
    $expected = [...(\function_exists('idn_to_ascii') ? [] : ['idn-not-normalized', 'idn-not-normalized']), 'display-name-at-sign', 'cid-dangling', 'cid-unreferenced'];
    Assert::same($expected, $codes, Assert::export($rendered->warnings));
    Assert::contains('cid:missing@x.example', \implode("\n", $rendered->warnings));
    Assert::contains('unused.png', \implode("\n", $rendered->warnings));
    $clean = MessageKit::renderer()->render(MessageKit::simple());
    $clean->spool()->close();
    Assert::same([], $clean->warnings);
});

test('Renderer: needsSmtpUtf8 only for a raw UTF-8 local part in a header (Bcc is envelope-only)', function (): void {
    $flag = static function (Message $m): bool {
        $r = MessageKit::renderer()->render($m->text('x'));
        $r->spool()->close();
        return $r->needsSmtpUtf8;
    };
    Assert::true($flag(MessageKit::message()->from('jürgen@example.de')->to('b@x.example')));
    Assert::true($flag(MessageKit::message()->from('a@x.example')->cc('Jürgen <jürgen@example.de>')));
    Assert::false($flag(MessageKit::message()->from('a@x.example')->to('Jürgen <juergen@bücher.de>')), 'names are encoded, domains A-labels');
    Assert::false($flag(MessageKit::message()->from('a@x.example')->bcc('jürgen@example.de')), 'Bcc never reaches a header');
    $bytes = MessageKit::bytes(MessageKit::message()->from('Jürgen <jürgen@example.de>')->to('b@x.example')->text('x'));
    Assert::contains("From: =?UTF-8?Q?J=C3=BCrgen?= <jürgen@example.de>\r\n", $bytes, 'the local part raw (RFC 6532), the name encoded');
    MimeDecoder::parse($bytes, true);
});

test('Renderer: an RNG failure for the Message-ID or a boundary is Local, Transient, Prepare; nothing is stamped', function (): void {
    foreach ([0, 1] as $failAfter) {   // 0: the Message-ID; 1: the first boundary
        $m = MessageKit::simple()->attachData('x', 'x.bin');
        $renderer = new Renderer(new FixedClock(), new SeededRandom('x', $failAfter), false, null, null, 2097152);
        $e = Assert::throws(SmtpException::class, fn () => $renderer->render($m), Reason::Local, 'no random bytes for the Message-ID or a boundary');
        Assert::true($e->retrySafe);
        Assert::same([null, null], [$m->snapshot()['date'], $m->snapshot()['messageId']]);
    }
});

test('Renderer: an unserialized Renderer is inert (§8.4)', function (): void {
    $serialized = \serialize(MessageKit::renderer());
    Assert::same('O:16:"Tehsmtp\Renderer":1:{s:8:"renderer";s:18:"[not serialisable]";}', $serialized);
    Assert::throws(UsageException::class, fn () => \unserialize($serialized)->render(MessageKit::simple()), null, 'unserialized');
});

test('Renderer: write() is the validator tee: usable only inside render() (@internal)', function (): void {
    Assert::throws(\LogicException::class, fn () => MessageKit::renderer()->write('x'), null, 'outside render()');
});

test('Message::toString() renders like send() without DKIM, and closes its spool', function (): void {
    $build = static fn (): Message => MessageKit::simple()->attachData(\str_repeat('x', 300000), 'big.bin');
    $eml = $build()->toString(new FixedClock(), new SeededRandom('renderer'));
    Assert::bytes(MessageKit::bytes($build(), MessageKit::renderer('renderer')), $eml, 'the same bytes as a Renderer with the same seeds');
    MimeDecoder::parse($eml);
    $default = MessageKit::simple('m2')->toString();
    Assert::matches('/\r\nMessage-ID: <[0-9a-f]+\.[0-9a-f]{32}@example\.com>\r\n/', $default, 'SystemClock and the Message\'s RandomSource by default');
});
