<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Message;
use Tehsmtp\MessageException;

require_once __DIR__ . '/Renderer/MessageKit.php';

/*
 * I3, message side (§6.2, §9.6): header bytes are built only from validated parts. Every public
 * string input of Address and Message, with CR, LF, NUL, any other C0 control or DEL at the
 * start, middle or end, is MessageException(injection: true), and the Message renders exactly as
 * before the refused call. HTAB is allowed only where the design allows it (unstructured values,
 * rawHeader folds). The rawHeader() fold cases, header names that would smuggle a field, owned
 * names in any case and bad MIME types are covered too. A property then feeds random, valid but
 * hostile text (":", ",", "<", '"', ";", "=?", non-ASCII) into every field and checks that the
 * rendered header section holds exactly the expected fields and decodes back to the input.
 */

/**
 * Every public string input: [name, allows HTAB, call(Message $m, string $s)]. The valid text
 * is inserted into a slot that is otherwise valid for that input.
 *
 * @return array<string, array{bool, \Closure}>
 */
$inputs = [
    'Address::__construct email' => [false, static fn (Message $m, string $s) => $m->to(new Address("a{$s}b@x.example"))],
    'Address::__construct name' => [false, static fn (Message $m, string $s) => $m->to(new Address('a@x.example', "Ann{$s}Lee"))],
    'Address::parse' => [false, static fn (Message $m, string $s) => $m->to(Address::parse("Ann{$s} <a@x.example>"))],
    'Address::parseList' => [false, static fn (Message $m, string $s) => $m->to(...Address::parseList("a@x.example,{$s} b@x.example"))],
    'from' => [false, static fn (Message $m, string $s) => $m->from("Ann <a{$s}@x.example>")],
    'sender' => [false, static fn (Message $m, string $s) => $m->sender("s@x.example{$s}")],
    'to' => [false, static fn (Message $m, string $s) => $m->to("{$s}b@x.example")],
    'addTo' => [false, static fn (Message $m, string $s) => $m->addTo("\"B{$s}\" <b@x.example>")],
    'cc' => [false, static fn (Message $m, string $s) => $m->cc("c@x{$s}.example")],
    'addCc' => [false, static fn (Message $m, string $s) => $m->addCc("C (x{$s}) <c@x.example>")],
    'bcc' => [false, static fn (Message $m, string $s) => $m->bcc("d{$s}@x.example")],
    'addBcc' => [false, static fn (Message $m, string $s) => $m->addBcc("d@x.example{$s}")],
    'replyTo' => [false, static fn (Message $m, string $s) => $m->replyTo("R{$s} <r@x.example>")],
    'subject' => [true, static fn (Message $m, string $s) => $m->subject("Hi{$s}there")],
    'header name' => [false, static fn (Message $m, string $s) => $m->header("X-A{$s}", 'v')],
    'header value' => [true, static fn (Message $m, string $s) => $m->header('X-A', "v{$s}w")],
    'rawHeader name' => [false, static fn (Message $m, string $s) => $m->rawHeader("X{$s}A", 'v')],
    'rawHeader value' => [true, static fn (Message $m, string $s) => $m->rawHeader('X-A', "v{$s}w")],
    'attach path' => [false, static fn (Message $m, string $s) => $m->attach("x{$s}.pdf")],
    'attach name' => [false, static fn (Message $m, string $s) => $m->attach(__FILE__, "a{$s}.pdf")],
    'attach type' => [false, static fn (Message $m, string $s) => $m->attach(__FILE__, 'a.pdf', "application/pdf{$s}")],
    'attachData name' => [false, static fn (Message $m, string $s) => $m->attachData('x', "{$s}a.pdf")],
    'attachData type' => [false, static fn (Message $m, string $s) => $m->attachData('x', 'a.pdf', "application/{$s}pdf")],
    'embed path' => [false, static fn (Message $m, string $s) => $m->embed("{$s}x.png")],
    'embed name' => [false, static fn (Message $m, string $s) => $m->embed(__FILE__, "x.png{$s}")],
    'embed type' => [false, static fn (Message $m, string $s) => $m->embed(__FILE__, 'x.png', "image{$s}/png")],
    'embedData name' => [false, static fn (Message $m, string $s) => $m->embedData('x', "x{$s}.png")],
    'embedData type' => [false, static fn (Message $m, string $s) => $m->embedData('x', 'x.png', "image/png{$s}")],
    'listUnsubscribe' => [false, static fn (Message $m, string $s) => $m->listUnsubscribe(["https://x.example/u{$s}"])],
    'autoSubmitted' => [false, static fn (Message $m, string $s) => $m->autoSubmitted("auto-{$s}generated")],
    'messageId' => [false, static fn (Message $m, string $s) => $m->messageId("id{$s}@x.example")],
    'inReplyTo' => [false, static fn (Message $m, string $s) => $m->inReplyTo('ok@x.example', "<p@x.example{$s}>")],
    'references' => [false, static fn (Message $m, string $s) => $m->references("{$s}r@x.example")],
];

/** The controls: every C0 octet and DEL, plus the classic CRLF + field smuggle. */
$controls = ['CRLF + Bcc' => "\r\nBcc: victim@evil.example\r\n"];
foreach ([...\range(0x00, 0x1F), 0x7F] as $o) {
    $controls[\sprintf('0x%02X', $o)] = \chr($o);
}

$cases = [];
foreach ($inputs as $name => [$allowsTab, $call]) {
    foreach ($controls as $label => $control) {
        if ($allowsTab && $control === "\t") {
            continue;   // HTAB is legal in unstructured values (§6.2)
        }
        $cases["{$name}, {$label}"] = [$call, $control];
    }
}

dataset('I3: every public string input refuses CR, LF, NUL, C0 and DEL (injection), and changes nothing', $cases, function (\Closure $call, string $control): void {
    $m = MessageKit::simple('fuzz');
    $before = MessageKit::bytes(clone $m, MessageKit::renderer('fuzz'));
    $e = Assert::throws(MessageException::class, fn () => $call($m, $control));
    Assert::true($e->injection, 'injection: ' . $e->getMessage());
    Assert::bytes($before, MessageKit::bytes(clone $m, MessageKit::renderer('fuzz')), 'the refused call changed nothing');
});

test('I3: HTAB is accepted in unstructured values and rawHeader folds, and rendered as given', function (): void {
    $bytes = MessageKit::bytes(MessageKit::simple()->subject("a\tb")->header('X-A', "c\td")->rawHeader('X-B', "e\tf;\r\n\tg"));
    Assert::contains("\r\nSubject: a\tb\r\n", $bytes);
    Assert::contains("\r\nX-A: c\td\r\n", $bytes);
    Assert::contains("\r\nX-B: e\tf;\r\n\tg\r\n", $bytes);
});

dataset('I3: rawHeader() fold cases that must throw (§9.6)', [
    'a smuggled Bcc' => ["a\r\nBcc: x"],
    'a bare CR' => ["a\rb"],
    'a bare LF' => ["a\nb"],
    'a whitespace-only line' => ["a\r\n \r\n b"],
    'a 999-octet line' => ["a\r\n " . \str_repeat('x', 998)],
    'a trailing CRLF' => ["a\r\n"],
], function (string $value): void {
    $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->rawHeader('X-Raw', $value));
    Assert::same(['header.value', true], [$e->field, $e->injection]);
});

dataset('I3: a header name is always ONE field name (§6.2)', [
    'To smuggled in a name' => ['To: a@x, X-A'],
    'From smuggled in a name' => ['From: ceo@victim, X'],
    'SP' => ['X A'],
    'a colon' => ['X:A'],
    'a trailing colon' => ['X-A:'],
    'HTAB' => ["X\tA"],
], function (string $name): void {
    foreach (['header', 'rawHeader'] as $setter) {
        $e = Assert::throws(MessageException::class, fn () => MessageKit::message()->{$setter}($name, 'v'));
        Assert::same(['header.name', true], [$e->field, $e->injection], $setter);
    }
});

dataset('I3: owned names in any case (§6.2)', [['bcc'], ['BCC'], ['content-TYPE'], ['LIST-unsubscribe'], ['Auto-Submitted'], ['dkim-SIGNATURE'], ['mime-VERSION']],
    function (string $name): void {
        foreach (['header', 'rawHeader'] as $setter) {
            Assert::same('header.name', Assert::throws(MessageException::class, fn () => MessageKit::message()->{$setter}($name, 'v'))->field);
        }
    });

dataset('I3: MIME types with parameters, quotes, message/* or multipart/* (§6.6)', [
    ['text/plain; name="x.exe"'], ['text/html;charset=utf-7'], ['"text/plain"'], ['text/plain (comment)'],
    ['message/rfc822'], ['message/partial'], ['multipart/mixed'], ['MULTIPART/ALTERNATIVE'],
], function (string $type): void {
    Assert::same('attachment[0].type', Assert::throws(MessageException::class, fn () => MessageKit::message()->attachData('x', 'x.bin', $type))->field);
    Assert::same('attachment[0].type', Assert::throws(MessageException::class, fn () => MessageKit::message()->embedData('x', 'x.bin', $type))->field);
});

test('I3: hostile but valid text never adds a field and decodes back exactly (property)', function (): void {
    $hostile = [':', ',', ';', '<', '>', '"', '\\', '=?', '?=', '=?UTF-8?B?QQ==?=', 'Bcc:', ' To: x@y', '(', ')', '@', "\t", '  '];
    Prop::forAll(
        static function (Prop $r) use ($hostile): array {
            $text = static function (bool $tab) use ($r, $hostile): string {
                $s = '';
                for ($i = $r->int(1, 8); $i > 0; $i--) {
                    $piece = $r->chance(50) ? $r->pick($hostile) : $r->utf8(0, 6);
                    $s .= $tab ? $piece : \str_replace("\t", ' ', $piece);
                }
                return $s;
            };
            // "/" and "\" would make the rest of a file name a directory part, which is stripped (§6.6).
            return ['name' => $text(false), 'subject' => $text(true), 'value' => $text(true),
                'file' => 'f' . \strtr($text(false), '/\\', '__') . '.bin'];
        },
        static function (array $c): bool {
            $m = MessageKit::message()->from(new Address('a@x.example', $c['name']))->to(new Address('b@x.example', $c['name']))
                ->subject($c['subject'])->header('X-Value', $c['value'])->text('x')->attachData('x', $c['file']);
            $entity = MessageKit::decode($m);
            Assert::same(['Date', 'From', 'To', 'Subject', 'Message-ID', 'X-Value', 'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding'],
                MimeDecoder::fieldNames($entity), 'exactly the expected fields');
            $name = \preg_match('/\A[ ]*\z/', $c['name']) === 1 ? '' : $c['name'];
            foreach (['From' => 'a@x.example', 'To' => 'b@x.example'] as $field => $address) {
                Assert::same([['name' => $name, 'address' => $address]], MimeDecoder::addresses((string) MimeDecoder::header($entity, $field)), $field);
            }
            Assert::same($c['subject'], EncodedWordDecoder::decode((string) MimeDecoder::header($entity, 'Subject')));
            Assert::same($c['value'], EncodedWordDecoder::decode((string) MimeDecoder::header($entity, 'X-Value')));
            $leaf = MimeDecoder::leaves($entity)[1];
            Assert::same(['text/plain', 'application/octet-stream'], [$entity['parts'][0]['type'], $leaf['type']], 'one attachment part, nothing smuggled');
            Assert::count(2, $entity['parts']);
            $disposition = Rfc2231Decoder::parse((string) MimeDecoder::header($leaf, 'Content-Disposition'));
            Assert::same(\trim($c['file'], ' '), $disposition['params']['filename*'] ?? $disposition['params']['filename']);
            return true;
        },
        200,
    );
});
