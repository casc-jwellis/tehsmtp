<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Message;

require_once __DIR__ . '/MessageKit.php';

/*
 * Golden .eml files (§9.4 "MIME golden files", I10): one per tree shape and per header feature,
 * rendered with FixedClock and SeededRandom (Messages and Renderer alike), so inline images and
 * boundaries are byte-stable. The files are only rewritten with --bless; every case is ALSO
 * decoded with the MimeDecoder oracle and checked for its shape and content, so a golden file is
 * known to be correct, not just stable.
 */

/** A 1x1 transparent PNG. */
const GOLDEN_PNG = "\x89PNG\r\n\x1A\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\x06\0\0\0\x1F\x15\xC4\x89\0\0\0\rIDATx\x9Cc\xF8\x0F\0\0\x01\x01\0\x05\x18\xD8N\0\0\0\0IEND\xAEB`\x82";

/** The §1 (b) message: text, HTML with an inline image, two attachments (one with an RFC 2231 name). */
$invoice = static function (string $seed = 'invoice'): Message {
    $m = MessageKit::message($seed)
        ->from('Shop <orders@shop.example>')
        ->to('Ann Lee <ann@example.org>', 'bob@example.net')
        ->cc(...Address::parseList('"Lee, Carol" <carol@example.org>'))
        ->bcc('audit@shop.example')
        ->subject('Your invoice №1042 ✔');
    $logo = $m->embedData(GOLDEN_PNG, 'logo.png', 'image/png');
    return $m->html("<p>Hello Ann,</p>\n<img src=\"{$logo}\" alt=\"Shop\">\n")
        ->text("Hello Ann,\nyour invoice is attached.\n")
        ->attachData("%PDF-1.4\n% invoice 1042\n", 'invoice-1042.pdf', 'application/pdf')
        ->attachData("sku,qty\r\nA-1,2\r\n", 'Überweisung €.csv', 'text/csv');
};

$base = static fn (string $seed): Message => MessageKit::message($seed)->from('Ann Lee <ann@example.com>')->to('Bob <bob@example.org>')->subject('Golden');

$cases = [
    'text' => [static fn () => $base('text')->text("Hello Bob,\n\nthis is plain text.\n-- \nAnn\n"),
        'text/plain', static function (array $e): void {
            Assert::same(['7bit', "Hello Bob,\r\n\r\nthis is plain text.\r\n-- \r\nAnn\r\n"], [$e['cte'], $e['content']]);
        }],
    'html' => [static fn () => $base('html')->html("<!doctype html>\n<p>Only <b>HTML</b>.</p>"),
        'text/html', static function (array $e): void {
            Assert::same(['7bit', "<!doctype html>\r\n<p>Only <b>HTML</b>.</p>\r\n"], [$e['cte'], $e['content']]);
        }],
    'empty' => [static fn () => $base('empty'),
        'text/plain', static function (array $e): void {
            Assert::same(['', ''], [$e['body'], $e['content']], 'no body and no attachments: an empty text/plain (§6.5)');
        }],
    'alternative' => [static fn () => $base('alternative')->html('<p>Hi <i>Bob</i></p>')->text('Hi Bob'),
        'multipart/alternative(text/plain,text/html)', static function (array $e): void {
            Assert::same(['Hi Bob', '<p>Hi <i>Bob</i></p>'], \array_column($e['parts'], 'content'), 'plain first (RFC 2046 §5.1.4)');
        }],
    'related' => [static function () use ($base): Message {
        $m = $base('related');
        $cid = $m->embedData(GOLDEN_PNG, 'dot.png');
        return $m->html("<img src=\"{$cid}\">");
    }, 'multipart/related(text/html,image/png)', static function (array $e): void {
        Assert::same(['text/html', GOLDEN_PNG], [$e['params']['type'], $e['parts'][1]['content']]);
        Assert::same('<' . \substr($e['parts'][0]['content'], 14, 44) . '>', MimeDecoder::header($e['parts'][1], 'Content-ID'));
    }],
    'invoice' => [$invoice,
        'multipart/mixed(multipart/alternative(text/plain,multipart/related(text/html,image/png)),application/pdf,text/csv)',
        static function (array $e): void {
            $leaves = MimeDecoder::leaves($e);
            Assert::same("Hello Ann,\r\nyour invoice is attached.\r\n", $leaves[0]['content']);
            Assert::same([GOLDEN_PNG, "%PDF-1.4\n% invoice 1042\n", "sku,qty\r\nA-1,2\r\n"], \array_column(\array_slice($leaves, 2), 'content'));
            $csv = Rfc2231Decoder::parse((string) MimeDecoder::header($leaves[4], 'Content-Disposition'));
            Assert::same(['attachment', '_berweisung _.csv', 'Überweisung €.csv'], [$csv['value'], $csv['params']['filename'], $csv['params']['filename*']]);
            Assert::same('Your invoice №1042 ✔', EncodedWordDecoder::decode((string) MimeDecoder::header($e, 'Subject')));
            Assert::same(null, MimeDecoder::header($e, 'Bcc'));
        }],
    'mixed-text' => [static fn () => $base('mixed-text')->text('See attached.')->attachData(\str_repeat("\x00\x01\x02\xFD\xFE\xFF", 20), 'data.bin'),
        'multipart/mixed(text/plain,application/octet-stream)', static function (array $e): void {
            Assert::same(['See attached.', \str_repeat("\x00\x01\x02\xFD\xFE\xFF", 20)], \array_column($e['parts'], 'content'));
        }],
    'attachments-only' => [static fn () => $base('attachments-only')->attachData("a,b\n", 'a.csv')->attachData('{}', 'b.json'),
        'multipart/mixed(text/csv,application/json)', static function (array $e): void {
            Assert::same(["a,b\n", '{}'], \array_column($e['parts'], 'content'));
        }],
    'quoted-printable' => [static fn () => $base('quoted-printable')->text("Grüße aus Köln!\n.\nFrom here on\n--=_ is escaped\n" . \str_repeat('long line ', 110) . "\ntrailing space \n"),
        'text/plain', static function (array $e): void {
            Assert::same('quoted-printable', $e['cte']);
            Assert::same("Grüße aus Köln!\r\n.\r\nFrom here on\r\n--=_ is escaped\r\n" . \str_repeat('long line ', 110) . "\r\ntrailing space \r\n", $e['content']);
            Assert::contains("\r\n=2E\r\n=46rom here on\r\n--=3D_ is escaped\r\n", $e['body']);
        }],
    'base64-text' => [static fn () => $base('base64-text')->text("日本語のテキストです。\nこんにちは。\n"),
        'text/plain', static function (array $e): void {
            Assert::same(['base64', "日本語のテキストです。\r\nこんにちは。\r\n"], [$e['cte'], $e['content']]);
        }],
    'headers' => [static function (): Message {
        return MessageKit::message('headers')
            ->from(new Address('ann@bücher.de', 'Ann Lee'))->sender('Assistant <assistant@bücher.de>')
            ->replyTo('"Lee, Ann" <ann+reply@example.com>', new Address('team@example.com', 'Das Team für Grüße'))
            ->to(...\array_map(static fn (int $i): Address => new Address("recipient{$i}@example.org", "Recipient {$i}"), \range(1, 6)))
            ->cc(new Address('cjk@example.org', \str_repeat('日本語の名前', 5)), 'plain@example.org')
            ->bcc('hidden@example.org')
            ->subject('Re: ' . \str_repeat('a long subject that must fold ', 4) . 'and ümlauts')
            ->inReplyTo('<parent.1@example.com>')
            ->references('<root.0@example.com>', '<parent.1@example.com>', \str_repeat('x', 40) . '@example.com')
            ->listUnsubscribe(['https://example.com/unsubscribe/0f3a9c', 'mailto:unsubscribe@example.com?subject=unsubscribe'], oneClick: true)
            ->autoSubmitted()
            ->header('X-Campaign', 'Spring €uro sale')
            ->rawHeader('X-Folded', "one;\r\n\ttwo")
            ->date(new \DateTimeImmutable('2026-04-05 06:07:08 +0200'))
            ->messageId('fixed.1@example.com')
            ->text('Headers.');
    }, 'text/plain', static function (array $e): void {
        Assert::same(['Date', 'From', 'Sender', 'Reply-To', 'To', 'Cc', 'Subject', 'Message-ID', 'In-Reply-To', 'References',
            'List-Unsubscribe', 'List-Unsubscribe-Post', 'Auto-Submitted', 'X-Campaign', 'X-Folded', 'MIME-Version', 'Content-Type',
            'Content-Transfer-Encoding'], MimeDecoder::fieldNames($e));
        Assert::same([['name' => 'Ann Lee', 'address' => 'ann@xn--bcher-kva.de']], MimeDecoder::addresses((string) MimeDecoder::header($e, 'From')));
        Assert::same([['name' => 'Lee, Ann', 'address' => 'ann+reply@example.com'], ['name' => 'Das Team für Grüße', 'address' => 'team@example.com']],
            MimeDecoder::addresses((string) MimeDecoder::header($e, 'Reply-To')));
        Assert::count(6, MimeDecoder::addresses((string) MimeDecoder::header($e, 'To')));
        Assert::same(\str_repeat('日本語の名前', 5), MimeDecoder::addresses((string) MimeDecoder::header($e, 'Cc'))[0]['name']);
        Assert::same('Re: ' . \str_repeat('a long subject that must fold ', 4) . 'and ümlauts', EncodedWordDecoder::decode((string) MimeDecoder::header($e, 'Subject')));
        Assert::same('Spring €uro sale', EncodedWordDecoder::decode((string) MimeDecoder::header($e, 'X-Campaign')));
        Assert::same(['Sun, 05 Apr 2026 06:07:08 +0200', '<fixed.1@example.com>', 'auto-generated'],
            [MimeDecoder::header($e, 'Date'), MimeDecoder::header($e, 'Message-ID'), MimeDecoder::header($e, 'Auto-Submitted')]);
        Assert::same('<root.0@example.com> <parent.1@example.com> <' . \str_repeat('x', 40) . '@example.com>', MimeDecoder::header($e, 'References'));
        Assert::same("one;\ttwo", MimeDecoder::header($e, 'X-Folded'));
    }],
    'undisclosed' => [static fn () => MessageKit::message('undisclosed')->from('ann@example.com')->bcc('a@example.org', 'b@example.org')->subject('Bcc only')->text('x'),
        'text/plain', static function (array $e): void {
            Assert::same('undisclosed-recipients:;', MimeDecoder::header($e, 'To'));
            Assert::same([], MimeDecoder::addresses('undisclosed-recipients:;'));
        }],
    'smtputf8' => [static fn () => MessageKit::message('smtputf8')->from('Jürgen <jürgen@example.de>')->to('δοκιμή@παράδειγμα.δοκιμή')->subject('Ünïcödé')->text('x'),
        'text/plain', static function (array $e): void {
            Assert::same([['name' => 'Jürgen', 'address' => 'jürgen@example.de']], MimeDecoder::addresses((string) MimeDecoder::header($e, 'From')));
            Assert::matches('/\Aδοκιμή@xn--[a-z0-9-]+\.xn--[a-z0-9-]+\z/', (string) MimeDecoder::header($e, 'To'), 'raw UTF-8 local part, A-label domain');
        }],
    'clone' => [static function () use ($invoice): Message {
        $template = $invoice('clone');
        MessageKit::bytes($template, MessageKit::renderer('clone-first'));   // the template is rendered (and stamped) first
        return (clone $template)->to('Dan <dan@example.net>');
    }, 'multipart/mixed(multipart/alternative(text/plain,multipart/related(text/html,image/png)),application/pdf,text/csv)',
        static function (array $e): void {
            $leaves = MimeDecoder::leaves($e);
            $random = new SeededRandom('clone');
            $old = \bin2hex($random->bytes(16)) . '@cid.invalid';
            $new = \bin2hex($random->bytes(16)) . '@cid.invalid';
            Assert::contains("cid:{$new}", $leaves[1]['content'], 'the clone\'s HTML references its new CID');
            Assert::notContains($old, $leaves[1]['content']);
            Assert::same("<{$new}>", MimeDecoder::header($leaves[2], 'Content-ID'));
            Assert::same([['name' => 'Dan', 'address' => 'dan@example.net']], MimeDecoder::addresses((string) MimeDecoder::header($e, 'To')));
        }],
];

// Each case also carries its own key, which names the golden file mime/<key>.eml.
$cases = \array_combine(\array_keys($cases), \array_map(static fn (string $key, array $case): array => [$key, ...$case], \array_keys($cases), $cases));

dataset('Golden .eml files: byte-stable, and decoded by the oracle', $cases, function (string $name, \Closure $build, string $shape, \Closure $check): void {
    $bytes = MessageKit::bytes($build(), MessageKit::renderer('golden'));
    Golden::assert("mime/{$name}.eml", $bytes);
    $entity = MimeDecoder::parse($bytes, true);
    Assert::same($shape, MimeDecoder::shape($entity));
    foreach (['Date', 'From', 'Message-ID', 'MIME-Version'] as $required) {
        Assert::true(MimeDecoder::header($entity, $required) !== null, "{$required} is present exactly once");
    }
    Assert::same('1.0', MimeDecoder::header($entity, 'MIME-Version'));
    Assert::true(\str_ends_with($bytes, "\r\n"), 'the message ends in CRLF (§6.1)');
    $check($entity);
});
