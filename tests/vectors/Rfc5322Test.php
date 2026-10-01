<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\Message;
use Tehsmtp\MessageException;

require_once __DIR__ . '/../unit/Renderer/MessageKit.php';

/*
 * RFC 5322 vectors (§9.4 "Addresses" and "Structured folding"): the Appendix A address lists
 * through Address::parseList()/parse(), the obsolete forms refused with a clear error, the
 * §3.3 date and §3.6 field rules on rendered headers, and the structured-folding property over
 * From, Sender, To, Cc and Reply-To, checked with the MimeDecoder and EncodedWordDecoder oracles.
 */

/** @return list<array{string, string}> [name, email] of each Address */
$pairs = static fn (array $list): array => \array_map(static fn (Address $a): array => [$a->name, $a->email], $list);

dataset('RFC 5322 Appendix A: address lists', [
    'A.1.1 From' => ['John Doe <jdoe@machine.example>', [['John Doe', 'jdoe@machine.example']]],
    'A.1.1 To' => ['Mary Smith <mary@example.net>', [['Mary Smith', 'mary@example.net']]],
    'A.1.2 From: a quoted name with a period' => ['"Joe Q. Public" <john.q.public@example.com>', [['Joe Q. Public', 'john.q.public@example.com']]],
    'A.1.2 To' => ['Mary Smith <mary@x.test>, jdoe@example.org, Who? <one@y.test>',
        [['Mary Smith', 'mary@x.test'], ['', 'jdoe@example.org'], ['Who?', 'one@y.test']]],
    'A.1.2 Cc: specials and escaped quotes in a quoted name' => ['<boss@nil.test>, "Giant; \"Big\" Box" <sysservices@example.net>',
        [['', 'boss@nil.test'], ['Giant; "Big" Box', 'sysservices@example.net']]],
    'A.1.3 To: a group, flattened' => ['A Group:Ed Jones <c@a.test>,joe@where.test,John <jdoe@one.test>;',
        [['Ed Jones', 'c@a.test'], ['', 'joe@where.test'], ['John', 'jdoe@one.test']]],
    'A.1.3 Cc: an empty group' => ['Undisclosed recipients:;', []],
    'A.5 From: comments everywhere' => ['Pete(A nice \) chap) <pete(his account)@silly.test(his host)>', [['Pete', 'pete@silly.test']]],
    'A.5 To: a group with comments' => ['A Group(Some people)
     :Chris Jones <c@(Chris\'s host.)public.example>,
         joe@example.org,
  John <jdoe@one.test> (my dear friend); (the end of the group)',
        [['Chris Jones', 'c@public.example'], ['', 'joe@example.org'], ['John', 'jdoe@one.test']]],
    'A.5 Cc: an empty group with a comment' => ['(Empty list)(start)Hidden recipients  :(nobody(that I know))  ;', []],
    'A.6.1 From: obs-phrase with an unquoted period' => ['Joe Q. Public <john.q.public@example.com>', [['Joe Q. Public', 'john.q.public@example.com']]],
    'A.6.1 To (without the obs-route)' => ['Mary Smith <mary@example.net>, jdoe@test.example', [['Mary Smith', 'mary@example.net'], ['', 'jdoe@test.example']]],
    'quoted commas never split a mailbox' => ['"Lee, Ann" <a@x.example>, "b, c" <b@x.example>', [['Lee, Ann', 'a@x.example'], ['b, c', 'b@x.example']]],
    'empty list elements (RFC 5322 §4.4)' => ['a@x.example,,b@x.example, ,', [['', 'a@x.example'], ['', 'b@x.example']]],
], function (string $list, array $expected) use ($pairs): void {
    // The A.5 value is folded in the RFC; parseList() takes an unfolded value (RFC 5322 §2.2.3).
    $unfolded = (string) \preg_replace('/\r?\n(?=[ \t])/', '', $list);
    Assert::same($expected, $pairs(Address::parseList($unfolded)));
});

dataset('RFC 5322 Appendix A.6: obsolete forms are refused with a clear error (§6.4)', [
    'A.6.1 obs-route' => ['Mary Smith <@node.test:mary@example.net>', 'obs-route'],
    'A.6.1 obs-domain with spaces around the dot' => ['jdoe@test   . example', 'obs-domain'],
    'A.6.3 obs-domain with a comment between labels' => ['John Doe <jdoe@machine(comment).  example>', 'obs-domain'],
    'obs-local-part' => ['"mary".smith@example.net', 'obs-local-part'],
    'obs-local-part with CFWS' => ['mary . smith@example.net', 'obs-local-part'],
], function (string $mailbox, string $contains): void {
    Assert::throws(MessageException::class, fn () => Address::parse($mailbox), null, $contains);
    Assert::throws(MessageException::class, fn () => Address::parseList($mailbox), null, $contains);
});

test('RFC 5322 §3.4: a string names exactly ONE mailbox in every setter (to("a@x, b@y") is refused)', function (): void {
    $m = MessageKit::message();
    foreach (['to', 'addTo', 'cc', 'addCc', 'bcc', 'addBcc', 'replyTo', 'from', 'sender'] as $setter) {
        $e = Assert::throws(MessageException::class, fn () => $m->{$setter}('victim@example.org, attacker@evil.example'), null, 'exactly one mailbox');
        Assert::matches('/\A(?:to|cc|bcc|replyTo)\[0\]\z|\A(?:from|sender)\z/', $e->field);
    }
    Assert::same([], $m->recipients(), 'nothing was added');
    $m->to(...Address::parseList('victim@example.org, attacker@evil.example'));
    Assert::count(2, $m->recipients(), 'lists come in only through the explicit parser');
});

test('RFC 5322 §3.3: Date is "D, d M Y H:i:s O" in English with a numeric zone; utcDates gives +0000', function (): void {
    $now = new \DateTimeImmutable('2026-03-01 23:45:06', new \DateTimeZone('Asia/Kolkata'));
    $local = MessageKit::bytes(MessageKit::simple(), MessageKit::renderer(now: $now));
    Assert::contains("\r\nDate: Sun, 01 Mar 2026 23:45:06 +0530\r\n", "\r\n" . $local);
    $utc = MessageKit::bytes(MessageKit::simple(), MessageKit::renderer(utcDates: true, now: $now));
    Assert::contains("\r\nDate: Sun, 01 Mar 2026 18:15:06 +0000\r\n", "\r\n" . $utc);
    $set = MessageKit::simple()->date(new \DateTimeImmutable('1999-12-31 23:59:59 -0800'));
    Assert::contains("Date: Fri, 31 Dec 1999 23:59:59 -0800\r\n", MessageKit::bytes($set));
});

test('RFC 5322 §3.6: one Date, From, Message-ID; at most one of each address field; never Bcc, Return-Path or Received', function (): void {
    $m = MessageKit::message()->from('Ann <ann@example.com>')->sender('Sec <sec@example.com>')->replyTo('r1@example.com', 'r2@example.com')
        ->to('a@example.org', 'b@example.org')->addTo('c@example.org')->cc('d@example.org')->addCc('e@example.org')
        ->bcc('secret@example.org')->addBcc('secret2@example.org')->subject('s')->inReplyTo('<p@example.com>')->references('<o@example.com>', 'p@example.com')
        ->header('X-Tag', 'one')->header('X-Tag', 'two')->text('x');
    $bytes = MessageKit::bytes($m);
    $entity = MimeDecoder::parse($bytes);
    Assert::same(['Date', 'From', 'Sender', 'Reply-To', 'To', 'Cc', 'Subject', 'Message-ID', 'In-Reply-To', 'References', 'X-Tag', 'X-Tag',
        'MIME-Version', 'Content-Type', 'Content-Transfer-Encoding'], MimeDecoder::fieldNames($entity), 'the §6.3 order');
    Assert::same(['a@example.org', 'b@example.org', 'c@example.org'], \array_column(MimeDecoder::addresses((string) MimeDecoder::header($entity, 'To')), 'address'));
    Assert::same(['d@example.org', 'e@example.org'], \array_column(MimeDecoder::addresses((string) MimeDecoder::header($entity, 'Cc')), 'address'));
    Assert::notContains('secret', $bytes, 'Bcc recipients appear nowhere (RFC 5322 §3.6.3 method 1)');
    Assert::same('<p@example.com>', MimeDecoder::header($entity, 'In-Reply-To'));
    Assert::same('<o@example.com> <p@example.com>', MimeDecoder::header($entity, 'References'), 'msg-ids separated by SP; brackets added');
    Assert::matches('/\A<[0-9a-f]+\.[0-9a-f]{32}@example\.com>\z/', (string) MimeDecoder::header($entity, 'Message-ID'));
});

test('RFC 5322 §3.6.2: Sender is omitted when it is the From mailbox; §3.6.3: Bcc only gives undisclosed-recipients:;', function (): void {
    $same = MessageKit::bytes(MessageKit::simple()->sender('Other Name <ann@EXAMPLE.COM>'));
    Assert::notContains("\r\nSender:", $same, 'the same mailbox (domain case ignored)');
    $other = MessageKit::bytes(MessageKit::simple()->sender('<Ann@example.com>'));
    Assert::contains("\r\nSender: Ann@example.com\r\n", $other, 'the local part is case-sensitive');
    $bccOnly = MessageKit::bytes(MessageKit::message()->from('a@example.com')->bcc('hidden@example.org')->text('x'));
    Assert::contains("\r\nTo: undisclosed-recipients:;\r\n", $bccOnly);
    Assert::notContains('hidden', $bccOnly);
    $ccAndBcc = MessageKit::bytes(MessageKit::message()->from('a@example.com')->cc('c@example.org')->bcc('hidden@example.org')->text('x'));
    Assert::notContains('undisclosed', $ccAndBcc, 'a Cc is a destination field too');
});

test('RFC 5322 §3.2.3, §3.4: display names are quoted, escaped or encoded, never ambiguous', function (): void {
    $m = MessageKit::message()->from(new Address('jqp@example.com', 'John Q. Public'))
        ->to(new Address('a@example.org', 'Lee, Ann'), new Address('b@example.org', 'Bob "the" \\ Builder'), new Address('c@example.org', 'Jürgen'))
        ->text('x');
    $headers = MessageKit::headers(MessageKit::bytes($m));
    Assert::contains("From: \"John Q. Public\" <jqp@example.com>\r\n", $headers);
    $to = MimeDecoder::addresses(EncodedWordDecoder::field((string) MessageKit::field($headers, 'To'))[1]);
    Assert::same([['name' => 'Lee, Ann', 'address' => 'a@example.org'], ['name' => 'Bob "the" \\ Builder', 'address' => 'b@example.org'],
        ['name' => 'Jürgen', 'address' => 'c@example.org']], $to);
});

test('RFC 5322 §3.2.2, §6.3: structured folding (property): 76 with encoded-words, 998 always, folds only at legal points', function (): void {
    Prop::forAll(
        static function (Prop $r): array {
            $name = static fn (): string => match ($r->int(0, 6)) {
                0 => '',
                1 => $r->from('abcdefghijklmnopqrstuvwxyz', 1, 12) . ' ' . $r->from('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 1, 12),
                2 => $r->ascii(1, 40),
                3 => \str_repeat($r->pick(['日本語', '中文名字', '한국어']), $r->int(14, 30)),   // 40+ CJK characters
                4 => $r->utf8(1, 60),
                5 => "Ann \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} " . $r->utf8(0, 20),
                default => 'Ame' . \str_repeat("e\u{301}\u{308}", $r->int(1, 40)),
            };
            $mailbox = static function () use ($r, $name): array {
                $local = $r->from('abcdefghijklmnopqrstuvwxyz0123456789.', 1, 30);
                $local = \trim((string) \preg_replace('/\.{2,}/', '.', $local), '.') ?: 'x';
                $display = $name();
                return [\trim($display, ' ') === '' ? '' : $display, $local . '@' . $r->from('abcdefghij', 1, 20) . '.example'];
            };
            $lists = [];
            foreach (['From' => 1, 'Sender' => 1, 'Reply-To' => $r->int(1, 5), 'To' => $r->int(1, 50), 'Cc' => $r->int(1, 20)] as $field => $n) {
                for ($i = 0; $i < $n; $i++) {
                    $lists[$field][] = $mailbox();
                }
            }
            return $lists;
        },
        static function (array $lists): bool {
            $address = static fn (array $p): Address => new Address($p[1], $p[0]);
            $m = MessageKit::message()->from($address($lists['From'][0]))->sender($address($lists['Sender'][0]))
                ->replyTo(...\array_map($address, $lists['Reply-To']))->to(...\array_map($address, $lists['To']))
                ->cc(...\array_map($address, $lists['Cc']))->text('x');
            $headers = MessageKit::headers(MessageKit::bytes($m));
            foreach ($lists as $name => $mailboxes) {
                if ($name === 'Sender' && (new Address($mailboxes[0][1]))->key() === (new Address($lists['From'][0][1]))->key()) {
                    continue;   // omitted: the same mailbox as From
                }
                $field = MessageKit::field($headers, $name);
                Assert::true($field !== null, "{$name} is rendered");
                $lines = \explode("\r\n", \substr($field, 0, -2));
                foreach ($lines as $k => $line) {
                    Assert::true(\strlen($line) <= 998, "{$name} line {$k} is at most 998 octets");
                    if (\str_contains($line, '=?')) {
                        Assert::true(\strlen($line) <= 76, "{$name} line {$k} holds an encoded-word and is at most 76: " . Assert::escape($line));
                    }
                    if ($k > 0) {
                        // A fold only inserts CRLF before an existing SP (never a whitespace-only
                        // line), and only between tokens: after an item's ",", between encoded-words,
                        // before "<addr-spec>" or between unquoted phrase words. So the text before
                        // it has no open quoted-string or angle bracket, and a split encoded-word
                        // would fail the oracle below.
                        $before = \implode('', \array_slice($lines, 0, $k));
                        Assert::matches('/\A \S/', $line, "{$name} line {$k}: one SP, then content");
                        Assert::matches('/\S\z/', $lines[$k - 1], "{$name} line " . ($k - 1) . ' does not end in whitespace');
                        $outside = (string) \preg_replace('/"(?:[^"\\\\]|\\\\.)*"/', '', $before);   // quoted-strings removed
                        Assert::false(\str_contains($outside, '"'), "{$name}: no fold inside a quoted-string");
                        Assert::true(\substr_count($outside, '<') === \substr_count($outside, '>'), "{$name}: no fold inside <addr-spec>");
                    }
                }
                $decoded = MimeDecoder::addresses(EncodedWordDecoder::field($field)[1]);
                $expected = \array_map(static fn (array $p): array => ['name' => $p[0], 'address' => $p[1]], $mailboxes);
                Assert::same($expected, $decoded, "{$name}: unfolding and decoding give back the names and addresses");
            }
            return true;
        },
        120,
    );
});
