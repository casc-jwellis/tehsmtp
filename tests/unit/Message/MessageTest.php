<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Message;
use Tehsmtp\MessageException;

require_once __DIR__ . '/../Renderer/MessageKit.php';

/*
 * Message setters (§2.5, §6.2): each validates at once and names its field; header() and
 * rawHeader() take exactly one field name and refuse the names the library owns; the typed
 * setters (listUnsubscribe, autoSubmitted, date, messageId, inReplyTo, references) and
 * recipients(). What the setters produce in rendered headers is checked in tests/unit/Renderer.
 */

test('Message: every setter returns the same Message for chaining', function (): void {
    $m = MessageKit::message();
    foreach ([
        fn () => $m->from('a@x.example'), fn () => $m->sender('s@x.example'), fn () => $m->sender(null),
        fn () => $m->to('b@x.example'), fn () => $m->addTo('c@x.example'), fn () => $m->cc('d@x.example'),
        fn () => $m->addCc('e@x.example'), fn () => $m->bcc('f@x.example'), fn () => $m->addBcc('g@x.example'),
        fn () => $m->replyTo('h@x.example'), fn () => $m->subject('s'), fn () => $m->text('t'), fn () => $m->html('<p>h</p>'),
        fn () => $m->attachData('d', 'd.txt'), fn () => $m->header('X-A', 'v'), fn () => $m->rawHeader('X-B', 'v'),
        fn () => $m->listUnsubscribe(['https://x.example/u']), fn () => $m->autoSubmitted(), fn () => $m->date(new \DateTimeImmutable()),
        fn () => $m->messageId('id@x.example'), fn () => $m->inReplyTo('p@x.example'), fn () => $m->references('r@x.example'),
    ] as $i => $call) {
        Assert::same($m, $call(), "setter {$i}");
    }
});

test('Message: to/cc/bcc REPLACE, addTo/addCc/addBcc APPEND; recipients() de-duplicates by key()', function (): void {
    $m = MessageKit::message()->to('a@x.example', 'b@x.example')->to('c@x.example')->addTo('A <a@X.EXAMPLE>')
        ->cc('c@x.example', 'd@x.example')->bcc('e@x.example')->addBcc('C@x.example', 'Dup <d@x.example>');
    $emails = \array_map(static fn (Address $a): string => $a->email, $m->recipients());
    Assert::same(['c@x.example', 'a@x.example', 'd@x.example', 'e@x.example', 'C@x.example'], $emails,
        'To, then Cc, then Bcc; the first occurrence wins; local parts are case-sensitive');
    Assert::same('A', $m->recipients()[1]->name, 'the first occurrence is kept as given');
    Assert::same([], MessageKit::message()->recipients());
    Assert::same([], MessageKit::message()->to('a@x.example')->to()->recipients(), 'to() with no argument clears the list');
});

test('Message: errors name the setter and the position in the resulting list', function (): void {
    $m = MessageKit::message()->to('a@x.example', 'b@x.example');
    Assert::same('to[1]', Assert::throws(MessageException::class, fn () => $m->to('ok@x.example', 'bad'))->field);
    Assert::same('to[3]', Assert::throws(MessageException::class, fn () => $m->addTo('ok@x.example', 'bad'))->field, 'after two To mailboxes');
    Assert::same('cc[0]', Assert::throws(MessageException::class, fn () => $m->cc('bad'))->field);
    Assert::same('bcc[0]', Assert::throws(MessageException::class, fn () => $m->addBcc('bad'))->field);
    Assert::same('replyTo[1]', Assert::throws(MessageException::class, fn () => $m->replyTo('ok@x.example', 'x@'))->field);
    Assert::same('from', Assert::throws(MessageException::class, fn () => $m->from('a@x.example, b@x.example'))->field);
    Assert::same('sender', Assert::throws(MessageException::class, fn () => $m->sender('bad'))->field);
    Assert::count(2, $m->recipients(), 'a failed setter changes nothing');
    Assert::same('Invalid to[1]: ', \substr(Assert::throws(MessageException::class, fn () => $m->to('ok@x.example', 'bad'))->getMessage(), 0, 15));
});

dataset('Message: subject() takes UTF-8 with HTAB; CR, LF, NUL, other C0 and DEL are injection', [
    'CRLF + Bcc' => ["Hi\r\nBcc: victim@example.org", true],
    'a bare LF' => ["Hi\nthere", true],
    'a bare CR' => ["Hi\rthere", true],
    'NUL' => ["Hi\0", true],
    'ESC' => ["\e[2J", true],
    'DEL' => ["Hi\x7F", true],
    'invalid UTF-8' => ["Gr\xFC\xDFe", false],
], function (string $subject, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->subject($subject));
    Assert::same(['subject', $injection], [$e->field, $e->injection]);
});

test('Message: subject() allows HTAB, non-ASCII and the empty string; the rendered field decodes to it', function (): void {
    foreach (["Tab\there", 'Grüße 👋', '', \str_repeat('long ', 400) . 'end', '=?UTF-8?B?QQ==?= is not decoded'] as $subject) {
        $headers = MessageKit::headers(MessageKit::bytes(MessageKit::simple()->subject($subject)));
        Assert::same($subject, EncodedWordDecoder::decode(EncodedWordDecoder::field((string) MessageKit::field($headers, 'Subject'))[1]));
    }
});

dataset('Message: text() and html() require valid UTF-8 and no NUL (D27)', [
    'text with NUL' => ['text', "a\0b", true],
    'html with NUL' => ['html', "<p>\0</p>", true],
    'text in Latin-1' => ['text', "Gr\xFC\xDFe", false],
    'html with a lone continuation byte' => ['html', "\x80", false],
], function (string $setter, string $body, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->{$setter}($body));
    Assert::same([$setter, $injection], [$e->field, $e->injection]);
});

test('Message: text() and html() accept any line endings, controls and long lines (encoded when rendered)', function (): void {
    MessageKit::message()->text("a\rb\nc\r\nd\x01\x0C" . \str_repeat('x', 5000))->html("<p>\r\n.\r\n</p>");
    Assert::true(true);
});

dataset('Message: header() names are one RFC 5322 field name (I3)', [
    'a smuggled To field' => ['To: evil@x.example, X-A', true],
    'a smuggled From field' => ['From: ceo@victim.example, X', true],
    'SP' => ['X Custom', true],
    'a colon' => ['X-Custom:', true],
    'CRLF' => ["X-A\r\nBcc", true],
    'NUL' => ["X-A\0", true],
    'HTAB' => ["X-A\t", true],
    'DEL' => ["X-A\x7F", true],
    'non-ASCII' => ['X-Grüße', true],
    'empty' => ['', true],
    '77 characters' => [\str_repeat('X', 77), true],
], function (string $name, bool $injection): void {
    foreach (['header', 'rawHeader'] as $setter) {
        $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->{$setter}($name, 'v'));
        Assert::same(['header.name', $injection], [$e->field, $e->injection], $setter);
    }
});

dataset('Message: header() and rawHeader() refuse the names the library owns, in any case (§6.2)', [
    ['return-path'], ['Received'], ['bcc'], ['BCC'], ['DKIM-Signature'], ['MIME-Version'], ['content-TYPE'],
    ['Content-Transfer-Encoding'], ['Content-Disposition'], ['content-x-anything'], ['Date'], ['FROM'], ['Sender'], ['to'],
    ['Cc'], ['Reply-To'], ['Message-ID'], ['In-Reply-To'], ['References'], ['subject'], ['LIST-unsubscribe'],
    ['List-Unsubscribe-Post'], ['Auto-Submitted'],
], function (string $name): void {
    foreach (['header', 'rawHeader'] as $setter) {
        $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->{$setter}($name, 'v'), null, 'the library owns this field');
        Assert::same('header.name', $e->field, $setter);
    }
});

test('Message: header() accepts other names, a 76-character name, and names that merely contain owned ones', function (): void {
    $m = MessageKit::message();
    foreach (['X-Mailer-Id', \str_repeat('X', 76), 'List-Id', 'Keywords', 'X-To', 'Tox', 'Contentious', 'X-Content-Type'] as $name) {
        $m->header($name, 'v');
        $m->rawHeader($name, 'v');
    }
    Assert::true(true);
});

dataset('Message: header() values are unstructured: UTF-8 and HTAB, no other control', [
    'CRLF' => ["v\r\nBcc: x@evil.example", true],
    'LF + SP (a fold is not allowed here)' => ["v\n x", true],
    'NUL' => ["v\0", true],
    'invalid UTF-8' => ["\xC3", false],
], function (string $value, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->header('X-A', $value));
    Assert::same(['header.value', $injection], [$e->field, $e->injection]);
});

dataset('Message: rawHeader() values: printable ASCII and HTAB, CRLF only as a fold (§6.2, I3)', [
    'CRLF + Bcc' => ["a\r\nBcc: x@evil.example"],
    'a bare CR' => ["a\rb"],
    'a bare LF' => ["a\nb"],
    'a bare LF + SP' => ["a\n b"],
    'a whitespace-only continuation line' => ["a\r\n \r\n b"],
    'a continuation line of only HTAB' => ["a\r\n\t"],
    'a trailing CRLF' => ["a\r\n"],
    'a trailing fold with nothing after it' => ["a\r\n "],
    'a leading CRLF' => ["\r\n a"],
    'NUL' => ["a\0"],
    'DEL' => ["a\x7F"],
    'ESC' => ["\e"],
    'non-ASCII' => ['Grüße'],
    'a 999-octet line' => ["a\r\n " . \str_repeat('b', 998)],
    'a first line over 998 with "Name: "' => [\str_repeat('b', 998 - \strlen('X-Raw: ') + 1)],
], function (string $value): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->rawHeader('X-Raw', $value));
    Assert::same(['header.value', true], [$e->field, $e->injection]);
});

test('Message: rawHeader() accepts pre-folded ASCII at the limits', function (): void {
    $m = MessageKit::message();
    $m->rawHeader('X-Raw', \str_repeat('b', 998 - \strlen('X-Raw: ')));
    $m->rawHeader('X-Raw', "a\r\n " . \str_repeat('b', 997));
    $m->rawHeader('X-Raw', "a;\r\n\tb=c;\r\n  d=\"e f\"");
    $m->rawHeader('X-Raw', '');
    $m->rawHeader('X-Raw', "  leading and trailing  \r\n x  ");
    Assert::true(true);
});

dataset('Message: listUnsubscribe() URIs (RFC 2369, RFC 8058)', [
    'no URI' => [[], false, 'listUnsubscribe', 'at least one URI'],
    'a relative URI' => [['/unsubscribe'], false, 'listUnsubscribe[0]', 'absolute'],
    'another scheme' => [['ftp://x.example/u'], false, 'listUnsubscribe[0]', 'absolute'],
    'javascript:' => [['javascript:alert(1)'], false, 'listUnsubscribe[0]', 'absolute'],
    'an empty authority' => [['https:///u'], false, 'listUnsubscribe[0]', 'absolute'],
    'mailto without an address' => [['mailto:'], false, 'listUnsubscribe[0]', 'absolute'],
    '">" (would end the <...> early)' => [['https://x.example/u>, <https://evil.example'], false, 'listUnsubscribe[0]', 'cannot contain'],
    '"<"' => [['https://x.example/<u'], false, 'listUnsubscribe[0]', 'cannot contain'],
    'a comma' => [['mailto:a@x.example,b@evil.example'], false, 'listUnsubscribe[0]', 'cannot contain'],
    'a double quote' => [['https://x.example/"u'], false, 'listUnsubscribe[0]', 'cannot contain'],
    'SP' => [['https://x.example/u v'], false, 'listUnsubscribe[0]', 'absolute'],
    'non-ASCII' => [['https://x.example/ü'], false, 'listUnsubscribe[0]', 'absolute'],
    'CRLF' => [["https://x.example/u\r\nBcc: x@evil.example"], false, 'listUnsubscribe[0]', 'control character'],
    'a non-string' => [[42], false, 'listUnsubscribe[0]', 'a URI is a string'],
    'the second URI is bad' => [['https://x.example/u', 'nope'], false, 'listUnsubscribe[1]', 'absolute'],
    'one-click without https (RFC 8058 §3.1)' => [['mailto:u@x.example'], true, 'listUnsubscribe', 'needs an https: URI'],
    'one-click with http only' => [['http://x.example/u'], true, 'listUnsubscribe', 'needs an https: URI'],
], function (array $uris, bool $oneClick, string $field, string $contains): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->listUnsubscribe($uris, $oneClick), null, $contains);
    Assert::same($field, $e->field);
});

test('Message: listUnsubscribe() accepts https, http and mailto, any scheme case; one-click with one https URI', function (): void {
    $m = MessageKit::message()->from('a@x.example')->to('b@x.example')->text('x')
        ->listUnsubscribe(['mailto:unsub@x.example?subject=unsubscribe', 'HTTPS://x.example/u?id=1&t=%20'], oneClick: true);
    $headers = MessageKit::headers(MessageKit::bytes($m));
    Assert::contains("List-Unsubscribe: <mailto:unsub@x.example?subject=unsubscribe>,\r\n <HTTPS://x.example/u?id=1&t=%20>\r\n", $headers);
    Assert::contains("List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", $headers);
    $plain = MessageKit::headers(MessageKit::bytes(MessageKit::simple()->listUnsubscribe(['http://x.example/u'])));
    Assert::contains("List-Unsubscribe: <http://x.example/u>\r\n", $plain);
    Assert::notContains('List-Unsubscribe-Post', $plain, 'only with oneClick');
});

test('Message: autoSubmitted() (RFC 3834 §5): a token, lower-cased', function (): void {
    Assert::contains("\r\nAuto-Submitted: auto-generated\r\n", MessageKit::bytes(MessageKit::simple()->autoSubmitted()));
    Assert::contains("\r\nAuto-Submitted: auto-replied\r\n", MessageKit::bytes(MessageKit::simple()->autoSubmitted('Auto-Replied')));
    Assert::throws(MessageException::class, fn () => MessageKit::message()->autoSubmitted('auto generated'), null, 'not a token');
    Assert::throws(MessageException::class, fn () => MessageKit::message()->autoSubmitted('auto-replied; x=y'), null, 'not a token');
    Assert::true(Assert::throws(MessageException::class, fn () => MessageKit::message()->autoSubmitted("no\r\nBcc: x"))->injection);
    Assert::same('autoSubmitted', Assert::throws(MessageException::class, fn () => MessageKit::message()->autoSubmitted(''))->field);
});

test('Message: date() is validated at the call (year 1900-9999) and fixes the Date field', function (): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->date(new \DateTimeImmutable('1899-12-31 12:00:00 +0000')));
    Assert::same('date', $e->field);
    Assert::throws(MessageException::class, fn () => MessageKit::message()->date((new \DateTimeImmutable('2026-01-01 00:00:00 +0000'))->setDate(10000, 1, 1)));
    $mutable = new \DateTime('2026-05-06 07:08:09 +0200');
    $m = MessageKit::simple()->date($mutable);
    $mutable->modify('+1 day');
    Assert::contains("Date: Wed, 06 May 2026 07:08:09 +0200\r\n", MessageKit::bytes($m), 'a copy is kept, so a later change to the argument does nothing');
});

dataset('Message: messageId(), inReplyTo(), references(): validated msg-ids, brackets added (RFC 5322 §3.6.4)', [
    'with brackets' => ['<a.b@x.example>', '<a.b@x.example>'],
    'without brackets' => ['a.b@x.example', '<a.b@x.example>'],
    'atext specials' => ["!#\$%&'*+-/=?^_`{|}~@x.example", "<!#\$%&'*+-/=?^_`{|}~@x.example>"],
    'a no-fold-literal on the right' => ['a@[192.0.2.1]', '<a@[192.0.2.1]>'],
], function (string $id, string $expected): void {
    $headers = MessageKit::headers(MessageKit::bytes(MessageKit::simple()->messageId($id)->inReplyTo($id)->references($id, 'z@x.example')));
    Assert::contains("\r\nMessage-ID: {$expected}\r\n", $headers);
    Assert::contains("\r\nIn-Reply-To: {$expected}\r\n", $headers);
    Assert::contains("\r\nReferences: {$expected} <z@x.example>\r\n", $headers);
});

dataset('Message: bad msg-ids are refused', [
    'no "@"' => ['nope', false],
    'two "@"' => ['a@b@x.example', false],
    'SP' => ['a b@x.example', false],
    'a double dot' => ['a..b@x.example', false],
    'a quoted left part' => ['"a"@x.example', false],
    'one bracket only' => ['<a@x.example', false],
    'brackets inside' => ['<<a@x.example>>', false],
    'non-ASCII' => ['ü@x.example', false],
    'empty' => ['', false],
    'CRLF' => ["a@x.example\r\nBcc: y", true],
    'too long to fold' => [\str_repeat('a', 990) . '@x.example', false],
], function (string $id, bool $injection): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->messageId($id));
    Assert::same(['messageId', $injection], [$e->field, $e->injection]);
    Assert::same('inReplyTo[1]', Assert::throws(MessageException::class, fn () => MessageKit::message()->inReplyTo('ok@x.example', $id))->field);
    Assert::same('references[0]', Assert::throws(MessageException::class, fn () => MessageKit::message()->references($id))->field);
});

test('Message: References folds between msg-ids only (§6.3)', function (): void {
    $ids = \array_map(static fn (int $i): string => \sprintf('<%040d@thread.example>', $i), \range(1, 9));
    $headers = MessageKit::headers(MessageKit::bytes(MessageKit::simple()->references(...$ids)));
    $field = (string) MessageKit::field($headers, 'References');
    $lines = \explode("\r\n", \substr($field, 0, -2));
    Assert::true(\count($lines) > 1, 'it folds');
    foreach ($lines as $k => $line) {
        Assert::true(\strlen($line) <= 78, "line {$k} aims for 78");
        Assert::matches($k === 0 ? '/\AReferences:(?: <\d{40}@thread\.example>)+\z/' : '/\A(?: <\d{40}@thread\.example>)+\z/', $line);
    }
    Assert::same(\implode(' ', $ids), EncodedWordDecoder::field($field)[1]);
});

test('Message: a Message unserialized is INERT: every method throws UsageException (§8.4)', function (): void {
    $m = MessageKit::simple();
    $serialized = \serialize($m);
    Assert::same('O:15:"Tehsmtp\Message":1:{s:7:"message";s:18:"[not serialisable]";}', $serialized, 'a placeholder: no RandomSource, no body');
    $copy = \unserialize($serialized);
    foreach (['from' => ['a@x.example'], 'to' => ['b@x.example'], 'subject' => ['s'], 'text' => ['t'], 'recipients' => [],
        'snapshot' => [], 'toString' => [], 'attachData' => ['d', 'd.txt'], 'embedData' => ['d', 'd.png'], 'header' => ['X-A', 'v']] as $method => $args) {
        Assert::throws(\Tehsmtp\UsageException::class, fn () => $copy->{$method}(...$args), null, 'unserialized');
    }
    $clone = clone $copy;
    Assert::throws(\Tehsmtp\UsageException::class, fn () => $clone->recipients(), null, 'unserialized');
});

test('Message: snapshot() and stamp() (@internal): Date and Message-ID stay fixed once stamped', function (): void {
    $m = MessageKit::simple();
    Assert::same([null, null], [$m->snapshot()['date'], $m->snapshot()['messageId']]);
    $date = new \DateTimeImmutable('2026-02-03 04:05:06 +0000');
    $m->stamp($date, '<x@y.example>');
    Assert::same([$date, '<x@y.example>'], [$m->snapshot()['date'], $m->snapshot()['messageId']]);
    Assert::throws(\LogicException::class, fn () => $m->stamp($date, 'x@y.example'), null, 'bracketed msg-id');
    $snapshot = $m->snapshot();
    Assert::same(['from', 'sender', 'replyTo', 'to', 'cc', 'bcc', 'subject', 'text', 'html', 'attachments', 'inline', 'headers',
        'listUnsubscribe', 'oneClick', 'autoSubmitted', 'date', 'messageId', 'inReplyTo', 'references'], \array_keys($snapshot));
});
