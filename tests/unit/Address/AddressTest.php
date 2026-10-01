<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Address;
use Tehsmtp\MessageException;

/*
 * Address (§2.4, §6.4): the typed constructor (validates the addr-spec, never parses the name),
 * parse() of exactly one mailbox, parseList(), and the output forms: headerTokens() for the
 * folder, forEnvelope() for MAIL/RCPT, key() for de-duplication. The RFC 5322 Appendix A lists
 * are in tests/vectors/Rfc5322Test.php.
 */

dataset('Address: canonical addr-specs (least quoting, case kept, A-label domain)', [
    'plain' => ['ann@example.org', 'ann@example.org'],
    'the local part keeps its case, the domain is lower-cased' => ['Ann.Lee@Example.ORG', 'Ann.Lee@example.org'],
    'needless quotes are dropped' => ['"ann.lee"@example.org', 'ann.lee@example.org'],
    'quotes stay for a double dot' => ['"ann..lee"@example.org', '"ann..lee"@example.org'],
    'quotes stay for a leading dot' => ['".ann"@example.org', '".ann"@example.org'],
    'quotes stay for a comma' => ['"lee,ann"@example.org', '"lee,ann"@example.org'],
    'needless quoted-pairs are dropped, needed ones kept' => ['"a\\b\\"c"@example.org', '"ab\\"c"@example.org'],
    'an escaped backslash stays escaped' => ['"a\\\\b"@example.org', '"a\\\\b"@example.org'],
    'an "@" in a quoted local part' => ['"a@b"@example.org', '"a@b"@example.org'],
    'atext specials need no quotes' => ["!#\$%&'*+-/=?^_`{|}~@example.org", "!#\$%&'*+-/=?^_`{|}~@example.org"],
    'an IPv4 literal' => ['ann@[192.0.2.1]', 'ann@[192.0.2.1]'],
    'an IPv6 literal, lower-cased' => ['ann@[IPv6:2001:DB8::1]', 'ann@[IPv6:2001:db8::1]'],
    'the IPv6 tag is case-insensitive' => ['ann@[ipv6:::1]', 'ann@[IPv6:::1]'],
    'a single-label domain' => ['root@localhost', 'root@localhost'],
    'an A-label passes through' => ['ann@xn--bcher-kva.de', 'ann@xn--bcher-kva.de'],
    'a raw UTF-8 local part (RFC 6532)' => ['jürgen@example.de', 'jürgen@example.de'],
], function (string $input, string $email): void {
    $a = new Address($input);
    Assert::same($email, $a->email);
    Assert::same($email, $a->forEnvelope(), 'the envelope form is the canonical addr-spec');
    Assert::same('', $a->name);
    Assert::same([$email], $a->headerTokens(), 'without a name the header form is the bare addr-spec');
    Assert::same($email, (string) $a);
    $at = \strrpos($email, '@');
    Assert::same(\substr($email, 0, $at), $a->localPart());
    Assert::same(\substr($email, $at + 1), $a->domain());
});

test('Address: an IDN domain becomes A-labels; unicodeDomain() keeps the given form', function (): void {
    $a = new Address('ann@bücher.de');
    Assert::same('ann@xn--bcher-kva.de', $a->email);
    Assert::same('xn--bcher-kva.de', $a->domain());
    Assert::same('bücher.de', $a->unicodeDomain());
    Assert::same(null, (new Address('ann@example.org'))->unicodeDomain());
    $codes = \array_map(static fn (string $w): string => \explode(':', $w)[0], $a->warnings());
    Assert::same(\function_exists('idn_to_ascii') ? [] : ['idn-not-normalized'], $codes, 'only the fallback (no intl) warns');
    Assert::false($a->needsSmtpUtf8(), 'an IDN domain needs no SMTPUTF8: it is sent as A-labels');
    Assert::same([], (new Address('ann@example.org'))->warnings());
});

test('Address: needsSmtpUtf8() is true exactly for a non-ASCII local part', function (): void {
    Assert::true((new Address('jürgen@example.de'))->needsSmtpUtf8());
    Assert::true((new Address('"jür..gen"@example.de'))->needsSmtpUtf8());
    Assert::false((new Address('juergen@example.de', 'Jürgen Müller'))->needsSmtpUtf8(), 'a non-ASCII NAME is encoded instead');
});

dataset('Address: the length limits (RFC 5321 §4.5.3.1)', [
    'a 64-octet local part' => [\str_repeat('l', 64) . '@example.org', true],
    'a 65-octet local part' => [\str_repeat('l', 65) . '@example.org', false],
    'a 64-octet quoted local part, quotes counted' => ['"' . \str_repeat('l', 30) . '..' . \str_repeat('l', 30) . '"@example.org', true],
    'a 65-octet quoted local part, quotes counted' => ['"' . \str_repeat('l', 31) . '..' . \str_repeat('l', 30) . '"@example.org', false],
    'a 63-octet label' => ['a@' . \str_repeat('d', 63) . '.example', true],
    'a 64-octet label' => ['a@' . \str_repeat('d', 64) . '.example', false],
    'a 254-octet mailbox (a 256-octet path)' => [\str_repeat('l', 64) . '@' . \str_repeat(\str_repeat('d', 62) . '.', 2) . \str_repeat('d', 63), true],
    'a 255-octet mailbox (a 257-octet path)' => [\str_repeat('l', 64) . '@' . \str_repeat(\str_repeat('d', 62) . '.', 2) . \str_repeat('d', 64), false],
    'a 256-octet domain' => ['a@' . \str_repeat(\str_repeat('d', 63) . '.', 4) . 'dd', false],
], function (string $email, bool $valid): void {
    if ($valid) {
        Assert::same($email, (new Address($email))->email);
        return;
    }
    $e = Assert::throws(MessageException::class, fn () => new Address($email));
    Assert::same('address', $e->field);
    Assert::false($e->injection);
});

dataset('Address: invalid addr-specs are refused (field "address")', [
    'no "@"' => ['ann.example.org', 'has no "@"'],
    'an empty local part' => ['@example.org', 'must be a dot-atom'],
    'an empty quoted local part' => ['""@example.org', 'the local part is empty'],
    'no domain' => ['ann@', 'is not valid'],
    'a leading dot' => ['.ann@example.org', 'must be a dot-atom'],
    'a trailing dot' => ['ann.@example.org', 'must be a dot-atom'],
    'a double dot' => ['ann..lee@example.org', 'must be a dot-atom'],
    'an unquoted comma' => ['lee,ann@example.org', 'must be a dot-atom'],
    'an unquoted SP' => ['ann lee@example.org', 'must be a dot-atom'],
    'angle brackets' => ['<ann@example.org>', 'must be a dot-atom'],
    'an unterminated quoted string' => ['"ann@example.org', 'must be a dot-atom'],
    'a quoted SP (it could reach MAIL FROM, §6.4)' => ['"ann lee"@example.org', 'SP, "<" or ">"'],
    'a quoted ">" (it could end the path early)' => ['"ann>"@example.org', 'SP, "<" or ">"'],
    'a quoted "<"' => ['"<ann"@example.org', 'SP, "<" or ">"'],
    'a domain with a space' => ['ann@exa mple.org', 'is not valid'],
    'a domain with an underscore' => ['ann@exa_mple.org', 'is not valid'],
    'a leading hyphen in a label' => ['ann@-example.org', 'is not valid'],
    'an empty label' => ['ann@example..org', 'is not valid'],
    'a trailing dot in the domain' => ['ann@example.org.', 'is not valid'],
    'a numeric top-level label' => ['ann@example.123', 'numeric label'],
    'a bare IPv4 address' => ['ann@192.0.2.1', 'numeric label'],
    'an IPv4 literal out of range' => ['ann@[300.0.2.1]', 'address literal'],
    'an IPv4 literal with three parts' => ['ann@[192.0.2]', 'address literal'],
    'an IPv6 address without the tag' => ['ann@[2001:db8::1]', 'address literal'],
    'a bad IPv6 literal' => ['ann@[IPv6:2001:db8::zz]', 'address literal'],
    'IPv4 under the IPv6 tag' => ['ann@[IPv6:192.0.2.1]', 'address literal'],
    'a general address literal' => ['ann@[x400:c=de]', 'address literal'],
    'invalid UTF-8' => ["j\xFCrgen@example.de", 'not valid UTF-8'],
], function (string $email, string $contains): void {
    $e = Assert::throws(MessageException::class, fn () => new Address($email), null, $contains);
    Assert::same('address', $e->field);
    Assert::false($e->injection, 'a syntax error is not an injection');
});

dataset('Address: control characters are injection (CR, LF, NUL, HTAB, DEL, C1)', [
    'CR LF in the local part' => ["ann\r\n@example.org", ''],
    'LF in the domain' => ["ann@example.org\nBcc: x@evil.example", ''],
    'NUL' => ["ann@example.org\0", ''],
    'HTAB (address fields are structured)' => ["ann\t@example.org", ''],
    'DEL' => ["ann\x7F@example.org", ''],
    'CR in the name' => ['ann@example.org', "Ann\rBcc: x@evil.example"],
    'LF in the name' => ['ann@example.org', "Ann\nLee"],
    'HTAB in the name' => ['ann@example.org', "Ann\tLee"],
    'a C1 control (U+0085) in the name' => ['ann@example.org', "Ann\u{85}Lee"],
    'a C1 control (U+009B, CSI) in the local part' => ["ann\u{9B}@example.org", ''],
], function (string $email, string $name): void {
    $e = Assert::throws(MessageException::class, fn () => new Address($email, $name));
    Assert::same('address', $e->field);
    Assert::true($e->injection);
});

test('Address: the name is used as given, never parsed; a whitespace-only name means none', function (): void {
    $a = new Address('ann@example.org', 'Lee, Ann <boss@evil.example>');
    Assert::same('Lee, Ann <boss@evil.example>', $a->name);
    Assert::same(['"Lee, Ann <boss@evil.example>"', '<ann@example.org>'], $a->headerTokens(), 'one quoted token, never a second mailbox');
    Assert::same('', (new Address('ann@example.org', '   '))->name);
    Assert::same(['ann@example.org'], (new Address('ann@example.org', ' '))->headerTokens());
});

dataset('Address: headerTokens() quotes or encodes the display name (§6.3)', [
    'atext words stay unquoted, one token each' => ['Ann Lee', ['Ann', 'Lee', '<a@x.example>']],
    'a period forces quotes (RFC 5322 specials)' => ['John Q. Public', ['"John Q. Public"', '<a@x.example>']],
    'a comma forces quotes' => ['Lee, Ann', ['"Lee, Ann"', '<a@x.example>']],
    'quotes and backslashes are escaped' => ['Ann "the \\ boss" Lee', ['"Ann \"the \\\\ boss\" Lee"', '<a@x.example>']],
    'a double space forces quotes' => ['Ann  Lee', ['"Ann  Lee"', '<a@x.example>']],
    'a leading space forces quotes' => [' Ann', ['" Ann"', '<a@x.example>']],
    'an "@" forces quotes' => ['ann@example.org', ['"ann@example.org"', '<a@x.example>']],
    'atext specials stay unquoted' => ["O'Brien #1", ["O'Brien", '#1', '<a@x.example>']],
], function (string $name, array $tokens): void {
    Assert::same($tokens, (new Address('a@x.example', $name))->headerTokens());
    Assert::same(\implode(' ', $tokens), (new Address('a@x.example', $name))->forHeader());
});

dataset('Address: names that need RFC 2047 become encoded-words of at most 64 characters', [
    'non-ASCII' => ['Jürgen Müller'],
    'CJK' => [\str_repeat('日本語の名前', 8)],
    'an emoji ZWJ sequence' => ["Ann \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} Lee"],
    'combining marks' => ["Ame\u{301}lie Lee\u{308}"],
    'ASCII that looks like an encoded-word (checklist 5.12)' => ['=?UTF-8?B?QWRtaW4=?='],
    'an ASCII word too long to fold' => [\str_repeat('n', 950)],
], function (string $name): void {
    $tokens = (new Address('a@x.example', $name))->headerTokens();
    Assert::same('<a@x.example>', \array_pop($tokens));
    Assert::true($tokens !== [], 'at least one word');
    foreach ($tokens as $word) {
        Assert::matches('/\A=\?UTF-8\?[BQ]\?[^?\s]*\?=\z/', $word);
        Assert::true(\strlen($word) <= 64, 'a phrase word is at most 64 characters: ' . \strlen($word));
    }
    Assert::same($name, EncodedWordDecoder::decode(\implode(' ', $tokens), false, true), 'the words decode to the name (phrase rules)');
});

test('Address: key() is the exact local part and the lower-cased domain (research item 159)', function (): void {
    Assert::same('Ann@example.org', (new Address('Ann@EXAMPLE.org'))->key());
    Assert::same((new Address('ann@EXAMPLE.org'))->key(), (new Address('ann@example.org', 'Other Name'))->key());
    Assert::notSame((new Address('Ann@example.org'))->key(), (new Address('ann@example.org'))->key(), 'local parts are case-sensitive');
    Assert::same((new Address('"ann"@example.org'))->key(), (new Address('ann@example.org'))->key(), 'after minimal quoting');
});

dataset('Address::parse(): exactly one mailbox', [
    'an addr-spec' => ['ann@example.org', '', 'ann@example.org'],
    'a name-addr' => ['Ann Lee <ann@example.org>', 'Ann Lee', 'ann@example.org'],
    'angle brackets alone' => ['<ann@example.org>', '', 'ann@example.org'],
    'surrounding whitespace' => ["   Ann Lee   <ann@example.org>  ", 'Ann Lee', 'ann@example.org'],
    'no space before "<"' => ['Ann<ann@example.org>', 'Ann', 'ann@example.org'],
    'a quoted name with a comma' => ['"Lee, Ann" <ann@example.org>', 'Lee, Ann', 'ann@example.org'],
    'a quoted name with escaped quotes' => ['"Ann \"the boss\" Lee" <ann@example.org>', 'Ann "the boss" Lee', 'ann@example.org'],
    'an empty quoted name' => ['"" <ann@example.org>', '', 'ann@example.org'],
    'a quoted word and atoms' => ['Ann "Q." Lee <ann@example.org>', 'Ann Q. Lee', 'ann@example.org'],
    'obs-phrase: an unquoted period is accepted (and quoted on output)' => ['John Q. Public <jqp@example.com>', 'John Q. Public', 'jqp@example.com'],
    'comments are dropped, nested ones too' => ['Ann (the (real) boss) Lee <ann(x)@example.org> (work)', 'Ann Lee', 'ann@example.org'],
    'a comment with a quoted-pair' => ['Ann (a \) b) <ann@example.org>', 'Ann', 'ann@example.org'],
    'the local part case is kept' => ['<Ann.Lee@EXAMPLE.org>', '', 'Ann.Lee@example.org'],
    'a quoted local part' => ['"ann..lee"@example.org', '', '"ann..lee"@example.org'],
    'a UTF-8 name (RFC 6532 atext)' => ['Jürgen Müller <j@example.de>', 'Jürgen Müller', 'j@example.de'],
    'an IDN domain' => ['<ann@bücher.de>', '', 'ann@xn--bcher-kva.de'],
    'an address literal' => ['Ann <ann@[192.0.2.1]>', 'Ann', 'ann@[192.0.2.1]'],
    'encoded-word text is kept as given (not decoded)' => ['=?UTF-8?Q?Ann?= <ann@example.org>', '=?UTF-8?Q?Ann?=', 'ann@example.org'],
], function (string $mailbox, string $name, string $email): void {
    $a = Address::parse($mailbox);
    Assert::same($name, $a->name);
    Assert::same($email, $a->email);
});

dataset('Address::parse(): a list, a group or trailing text is refused (T3, D9)', [
    'two mailboxes' => ['victim@example.org, attacker@evil.example', 'use Address::parseList() for lists'],
    'a trailing comma' => ['victim@example.org,', 'use Address::parseList() for lists'],
    'two name-addrs' => ['A <a@example.org>, B <b@example.org>', 'use Address::parseList() for lists'],
    'a semicolon' => ['a@example.org; b@example.org', 'unexpected ";"'],
    'two addr-specs with a space' => ['a@example.org b@example.org', 'unexpected "b"'],
    'text after the angle-addr' => ['Ann <a@example.org> Lee', 'unexpected "Lee"'],
    'a group' => ['Team: a@example.org, b@example.org;', 'is not a mailbox'],
    'an empty group' => ['undisclosed-recipients:;', 'is not a mailbox'],
    'nothing' => ['', 'no mailbox given'],
    'only a comment' => ['(nobody)', 'no mailbox given'],
    'a phrase without an address' => ['Ann Lee', 'no address'],
    'obs-route' => ['<@relay.example:ann@example.org>', 'obs-route'],
    'obs-route with a name' => ['Ann <@a.example,@b.example:ann@example.org>', 'obs-route'],
    'obs-local-part with spaces' => ['ann . lee@example.org', 'obs-local-part'],
    'obs-local-part with a quoted word' => ['"ann".lee@example.org', 'obs-local-part'],
    'obs-domain with spaces' => ['ann@example . org', 'obs-domain'],
    'obs-domain with a comment' => ['<ann@example(x).org>', 'obs-domain'],
    'an unclosed angle-addr' => ['Ann <ann@example.org', 'not closed with ">"'],
    'an unclosed quoted string' => ['"Ann <ann@example.org>', 'not closed'],
    'an unclosed comment' => ['Ann (x <ann@example.org>', 'not closed'],
    'a missing domain' => ['<ann@>', 'domain is missing'],
    'a missing local part' => ['<@example.org>', 'obs-route'],
    'a backslash outside quotes' => ['ann\\@example.org', 'unexpected'],
    'a stray ">"' => ['ann@example.org>', 'unexpected ">"'],
    'a name starting with "."' => ['. Ann <ann@example.org>', 'cannot start with "."'],
], function (string $mailbox, string $contains): void {
    $e = Assert::throws(MessageException::class, fn () => Address::parse($mailbox), null, $contains);
    Assert::same('address', $e->field);
    Assert::false($e->injection);
});

dataset('Address::parse(): control characters are injection', [
    'CRLF + Bcc' => ["ann@example.org\r\nBcc: x@evil.example"],
    'a bare LF' => ["Ann\n<ann@example.org>"],
    'a bare CR' => ["Ann\r<ann@example.org>"],
    'NUL' => ["ann@example.org\0"],
    'ESC' => ["Ann\e[31m <ann@example.org>"],
    'DEL' => ["\x7FAnn <ann@example.org>"],
    'HTAB (an address is structured; HTAB only in unstructured values, §6.2)' => ["Ann\t<ann@example.org>"],
    'HTAB inside a quoted name' => ["\"Ann\tLee\" <ann@example.org>"],
], function (string $mailbox): void {
    $e = Assert::throws(MessageException::class, fn () => Address::parse($mailbox));
    Assert::true($e->injection);
    Assert::true(Assert::throws(MessageException::class, fn () => Address::parseList($mailbox))->injection, 'parseList() too');
});

test('Address::parseList(): mailboxes and groups; comments dropped, groups flattened, empty elements skipped', function (): void {
    $list = Address::parseList('Ann <a@example.org>, "Lee, Bob" <b@example.org> , Team: c@example.org, Dan <d@example.org>;, ,e@example.org, empty:;');
    Assert::same(['a@example.org', 'b@example.org', 'c@example.org', 'd@example.org', 'e@example.org'], \array_map(static fn (Address $a): string => $a->email, $list));
    Assert::same(['Ann', 'Lee, Bob', '', 'Dan', ''], \array_map(static fn (Address $a): string => $a->name, $list));
    Assert::same([], Address::parseList(''));
    Assert::same([], Address::parseList(' , ,'));
    Assert::same([], Address::parseList('undisclosed-recipients:;'));
});

dataset('Address::parseList(): malformed lists are refused', [
    'a nested group' => ['A: B: b@example.org;;', 'groups cannot be nested'],
    'an unclosed group' => ['A: a@example.org, b@example.org', 'not closed with ";"'],
    'a group without a name' => [': a@example.org;', 'needs a name'],
    'a missing comma' => ['a@example.org b@example.org', 'unexpected "b"'],
    'text after a group' => ['A: a@example.org; x', 'unexpected "x"'],
    'a bad mailbox inside' => ['a@example.org, b@', 'domain is missing'],
], function (string $list, string $contains): void {
    Assert::throws(MessageException::class, fn () => Address::parseList($list), null, $contains);
});

test('Address::of(): a setter reports errors against its own field', function (): void {
    $e = Assert::throws(MessageException::class, fn () => Address::of('a@x.example, b@y.example', 'to[3]'), null, 'Invalid to[3]: ');
    Assert::same('to[3]', $e->field);
    $a = new Address('a@x.example');
    Assert::same($a, Address::of($a, 'from'), 'an Address is used as it is');
    $e = Assert::throws(MessageException::class, fn () => Address::of("a@x.example\r\nBcc: y@z.example", 'cc[0]'));
    Assert::same(['cc[0]', true], [$e->field, $e->injection]);
});

test('Address: serialisation keeps the value and re-validates on the way back', function (): void {
    $a = new Address('ann@bücher.de', 'Ann "A" Lee');
    $copy = \unserialize(\serialize($a));
    Assert::instanceOf(Address::class, $copy);
    Assert::same([$a->email, $a->name, $a->headerTokens()], [$copy->email, $copy->name, $copy->headerTokens()]);
    $evil = "ann@x.example\r\nBcc: y@z.example";
    $forged = 'O:15:"Tehsmtp\Address":2:{s:5:"email";s:' . \strlen($evil) . ':"' . $evil . '";s:4:"name";s:0:"";}';
    Assert::true(Assert::throws(MessageException::class, fn () => \unserialize($forged))->injection, 'a forged address is refused');
    Assert::throws(MessageException::class, fn () => \unserialize('O:15:"Tehsmtp\Address":0:{}'), null, 'holds no address');
});
