<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Encoder;
use Tehsmtp\MessageException;

/*
 * Encoder::foldStructured (§6.3): address lists, msg-id lists and MIME parameters folded from
 * tokens. Exact vectors, then the §9.4 structured-folding property: long CJK names, ZWJ emoji,
 * combining marks, up to 50 mailboxes.
 */

$ew = static fn (string $name): array => Encoder::encodedWords($name, 0, Encoder::PHRASE_WORD_MAX);

dataset('foldStructured: vectors', [
    'one bare mailbox' => ['To', [['bob@example.net']], ',', "To: bob@example.net\r\n"],
    'a named mailbox' => ['To', [['Ann', 'Lee', '<ann@example.org>']], ',', "To: Ann Lee <ann@example.org>\r\n"],
    'a list' => ['Cc', [['a@x.example'], ['"Q. Public"', '<b@y.example>']], ',', "Cc: a@x.example, \"Q. Public\" <b@y.example>\r\n"],
    'a group token' => ['To', [['undisclosed-recipients:;']], ',', "To: undisclosed-recipients:;\r\n"],
    'msg-ids are separated by SP only' => ['References', [['<a@x>'], ['<b@y>']], '', "References: <a@x> <b@y>\r\n"],
    'MIME parameters' => ['Content-Type', [['text/plain'], ['charset=utf-8']], ';', "Content-Type: text/plain; charset=utf-8\r\n"],
    'a mailbox that does not fit moves whole to the next line' => ['To', [[\str_repeat('a', 50) . '@x.example'], ['John', 'Smith', '<john.smith@example.com>']], ',',
        'To: ' . \str_repeat('a', 50) . "@x.example,\r\n John Smith <john.smith@example.com>\r\n"],
    'a long token stays whole on its own line' => ['To', [['a@x.example'], ['<' . \str_repeat('l', 90) . '@example.com>']], ',',
        "To: a@x.example,\r\n <" . \str_repeat('l', 90) . "@example.com>\r\n"],
    'a long first token stays on the first line' => ['Message-ID', [['<' . \str_repeat('m', 90) . '@example.com>']], '',
        'Message-ID: <' . \str_repeat('m', 90) . "@example.com>\r\n"],
    'msg-ids fold between ids' => ['References', \array_fill(0, 5, ['<rrrrrrrrrr@example.com>']), '',
        "References: <rrrrrrrrrr@example.com> <rrrrrrrrrr@example.com>\r\n"
            . " <rrrrrrrrrr@example.com> <rrrrrrrrrr@example.com> <rrrrrrrrrr@example.com>\r\n"],
    'a first token that would push line 1 over 78 gets its own line' => ['Message-ID', [['<' . \str_repeat('m', 60) . '@example.com>']], '',
        "Message-ID:\r\n <" . \str_repeat('m', 60) . "@example.com>\r\n"],
    'a mailbox longer than a line folds between its phrase words' => ['To', [['a@x.example'], [...\array_fill(0, 16, 'Name'), '<b@y.example>']], ',',
        "To: a@x.example, Name Name Name Name Name Name Name Name Name Name Name Name\r\n Name Name Name Name <b@y.example>\r\n"],
    'MIME parameters fold after ";"' => ['Content-Type', [['multipart/alternative'], ['boundary="=_' . \str_repeat('0', 24) . '"'], ['charset=utf-8']], ';',
        'Content-Type: multipart/alternative; boundary="=_' . \str_repeat('0', 24) . "\";\r\n charset=utf-8\r\n"],
    'a token of 997 octets (separator included) fits on a line of its own' => ['References', [['<a@x>'], ['<' . \str_repeat('r', 992) . '@x>']], '',
        "References: <a@x>\r\n <" . \str_repeat('r', 992) . "@x>\r\n"],
], function (string $name, array $items, string $separator, string $expected): void {
    $field = Encoder::foldStructured($name, $items, $separator);
    Assert::bytes($expected, $field);
    foreach (\explode("\r\n", \substr($field, 0, -2)) as $i => $line) {
        Assert::true($i === 0 || \preg_match('/\A[ \t]+[^ \t]/', $line) === 1, "line {$i} is a continuation with content");
    }
});

test('foldStructured: the <addr-spec> after an encoded-word moves to the next line rather than make it 77', function () use ($ew): void {
    $words = $ew(\str_repeat('日本語', 13));   // 117 octets: 39 + 39 + 39, three 64-character words
    Assert::same([64, 64, 64], \array_map('strlen', $words));
    $field = Encoder::foldStructured('Reply-To', [[...$words, '<a@x.example>']]);
    Assert::bytes("Reply-To: {$words[0]}\r\n {$words[1]}\r\n {$words[2]}\r\n <a@x.example>\r\n", $field);
});

test('foldStructured: an encoded-word too long for the first line after a long name folds after "Name:"', function () use ($ew): void {
    $words = $ew(\str_repeat('ü', 19));   // 38 octets: one 64-character B word
    $field = Encoder::foldStructured('Disposition-Notification-To', [[...$words, '<a@x.example>']]);
    // " " + 64 + " <a@x.example>" would be 79: the address takes the next line.
    Assert::bytes("Disposition-Notification-To:\r\n {$words[0]}\r\n <a@x.example>\r\n", $field);
});

test('foldStructured: a token that cannot fit in 998 octets is a MessageException', function (): void {
    $e = Assert::throws(MessageException::class, fn () => Encoder::foldStructured('References', [['<a@x>'], ['<' . \str_repeat('r', 1000) . '@x>']], ''));
    Assert::same('references', $e->field);
    Assert::false($e->injection);
    // 997 octets fit (the vector above); 996 plus the item separator "," make 997 too, 997 plus "," do not.
    Encoder::foldStructured('To', [['"' . \str_repeat('q', 994) . '"'], ['b@y']]);
    $e = Assert::throws(MessageException::class, fn () => Encoder::foldStructured('To', [['"' . \str_repeat('q', 995) . '"'], ['b@y']]));
    Assert::same('to', $e->field);
});

test('foldStructured: phrase words from encodedWords(phrase: true) keep every line within 76', function (): void {
    $words = Encoder::encodedWords(\str_repeat('Ω', 100), 0, Encoder::WORD_MAX, true);
    foreach ($words as $word) {
        Assert::true(\strlen($word) <= 64, 'phrase: true caps words at 64 whatever maxWord says');
    }
    $field = Encoder::foldStructured('Reply-To', [[...$words, '<omega@example.org>'], ['x@example.org']]);
    foreach (\explode("\r\n", \substr($field, 0, -2)) as $i => $line) {
        Assert::true(\strlen($line) <= 76, "line {$i} has " . \strlen($line));
    }
    [, $body] = EncodedWordDecoder::field($field);
    Assert::same(\str_repeat('Ω', 100) . ' <omega@example.org>, x@example.org', EncodedWordDecoder::decode($body, phrase: true));
});

dataset('foldStructured: misuse is a library bug', [
    'no items' => ['To', [], ','],
    'an empty item' => ['To', [[]], ','],
    'an empty token' => ['To', [['']], ','],
    'a token with CR LF' => ['To', [["a@x\r\nBcc: y"]], ','],
    'a token with leading SP' => ['To', [[' a@x']], ','],
    'a token with trailing TAB' => ['To', [["a@x\t"]], ','],
    'a non-string token' => ['To', [[42]], ','],
    'an item ending in an encoded-word before a separator' => ['To', [['=?UTF-8?Q?a?='], ['b@y']], ','],
    'an encoded-word over 75 characters' => ['To', [['=?UTF-8?Q?' . \str_repeat('a', 64) . '?=', '<b@y>']], ','],
    'a bad separator' => ['To', [['a@x']], '|'],
    'a bad name' => ['To:', [['a@x']], ','],
], function (string $name, array $items, string $separator): void {
    Assert::throws(\LogicException::class, fn () => Encoder::foldStructured($name, $items, $separator));
});

test('foldStructured property (§9.4): address fields with long CJK names, ZWJ emoji, marks and up to 50 mailboxes', function () use ($ew): void {
    Prop::forAll(
        function (Prop $r): array {
            $mailboxes = [];
            for ($i = $r->int(1, 50); $i > 0; $i--) {
                $address = $r->from('abcdefghij.-_+', 1, 40) . '@' . $r->from('abcdefghijklmnop', 1, 20) . '.example';
                $address = \trim($address, '.');
                $name = match ($r->int(1, 6)) {
                    1 => '',
                    2 => \implode('', \array_map(static fn (): string => Prop::chr($r->int(0x4E00, 0x9FFF)), \range(1, $r->int(40, 60)))),
                    3 => $r->utf8(1, 30),
                    4 => \str_repeat("\u{1F469}\u{200D}\u{1F4BB}", $r->int(1, 8)) . $r->pick(['', ' Ann', "e\u{301}"]),
                    5 => 'J' . $r->from('aeiou', 1, 5) . " Q. {$r->from('xyz', 1, 30)}",
                    default => $r->from('abcdefghijklmnopqrstuvwxyz', 1, 70),
                };
                $mailboxes[] = [$name, $address];
            }
            return [$r->pick(['From', 'Sender', 'To', 'Cc', 'Reply-To']), $mailboxes];
        },
        function (array $case) use ($ew): void {
            [$field, $mailboxes] = $case;
            $items = [];
            foreach ($mailboxes as [$name, $address]) {
                $items[] = match (true) {
                    $name === '' => [$address],
                    \preg_match('/[\x80-\xFF]/', $name) === 1 => [...$ew($name), "<{$address}>"],
                    \preg_match('/\A[a-z]+\z/', $name) === 1 => [$name, "<{$address}>"],
                    default => [Encoder::quoteString($name), "<{$address}>"],
                };
            }
            $header = Encoder::foldStructured($field, $items);
            $lines = \explode("\r\n", \substr($header, 0, -2));
            foreach ($lines as $i => $line) {
                Assert::true(\strlen($line) <= 998, "line {$i} exceeds 998");
                if (EncodedWordDecoder::words($line) !== []) {
                    Assert::true(\strlen($line) <= 76, "line {$i} has an encoded-word and " . \strlen($line) . ' characters');
                } else {
                    Assert::true(\strlen($line) <= 78, "line {$i} has " . \strlen($line) . ' characters');
                }
                if ($i > 0) {
                    // Folds only after ",", between encoded-words, or before <addr-spec>.
                    $after = \rtrim($lines[$i - 1]);
                    $next = \ltrim($line);
                    $ok = \str_ends_with($after, ',')
                        || (\str_ends_with($after, '?=') && (\str_starts_with($next, '=?') || \str_starts_with($next, '<')))
                        || (\str_ends_with($after, '"') && \str_starts_with($next, '<'))
                        || (\preg_match('/(?:\A| )[a-z]+\z/', $after) === 1 && \str_starts_with($next, '<'));
                    Assert::true($ok, "fold before line {$i}: " . Assert::escape($after, 40) . ' | ' . Assert::escape($next, 40));
                }
            }
            // Unfold and read the list back with the oracle.
            [$name, $body] = EncodedWordDecoder::field($header);
            Assert::same($field, $name);
            $read = [];
            foreach (\explode(', ', $body) as $item) {
                if (\preg_match('/\A(.*) <([^<>]+)>\z/s', $item, $m) === 1) {
                    $phrase = \str_starts_with($m[1], '"') ? \stripslashes(\substr($m[1], 1, -1)) : EncodedWordDecoder::decode($m[1], phrase: true);
                    $read[] = [$phrase, $m[2]];
                } else {
                    $read[] = ['', $item];
                }
            }
            Assert::same($mailboxes, $read, 'unfolding + the oracle give back exactly the input names and addresses');
        },
        200,
    );
});
