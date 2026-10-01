<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Outcome;
use Tehsmtp\Reply;

/*
 * Reply (§2.4): the value object, its display text, and Reply::parse's enhanced-code rules (§3.6).
 * The RFC 3463 vectors are in tests/vectors/Rfc3463Test.php.
 */

test('Reply keeps code, enhanced code and flags as given', function (): void {
    $r = new Reply(451, ['4.4.2 connection lost'], '4.4.2', local: true, enhancedAdvertised: false);
    Assert::same(451, $r->code);
    Assert::same(['4.4.2 connection lost'], $r->lines);
    Assert::same('4.4.2', $r->enhanced);
    Assert::true($r->local);
    Assert::false($r->enhancedAdvertised);
    $plain = new Reply(250, ['OK']);
    Assert::same(null, $plain->enhanced);
    Assert::false($plain->local);
    Assert::true($plain->enhancedAdvertised);
});

dataset('Reply refuses a code outside RFC 5321 §4.2', [199, 600, 100, 160, 260, 369, 499, 0, -250, 1250], function (int $code): void {
    Assert::throws(\LogicException::class, fn () => new Reply($code, ['x']), null, (string) $code);
});

dataset('Reply refuses an enhanced code that is malformed or of another class', [
    'class mismatch' => [550, '4.1.1'],
    'class 3' => [354, '3.0.0'],
    'leading zero' => [550, '5.01.1'],
    'four digits' => [550, '5.1.1000'],
    'trailing text' => [550, '5.1.1 x'],
    'empty' => [550, ''],
], function (int $code, string $enhanced): void {
    Assert::throws(\LogicException::class, fn () => new Reply($code, ['x'], $enhanced));
});

test('Reply lines are sanitised display text, each at most 512 bytes (§8.5)', function (): void {
    $r = new Reply(550, ["bad\x1B[31m\ttext\r", \str_repeat('a', 2000), 'ünïcödé ✔', "\xFF\xFE"]);
    Assert::same('bad\x1B[31m\x09text\x0D', $r->lines[0]);
    Assert::same(512, \strlen($r->lines[1]));
    Assert::true(\str_ends_with($r->lines[1], '...'));
    Assert::same('ünïcödé ✔', $r->lines[2]);
    Assert::same('\xFF\xFE', $r->lines[3]);
});

dataset('Reply::outcome goes by the first digit', [
    [220, Outcome::Success], [250, Outcome::Success], [251, Outcome::Success], [334, Outcome::Success],
    [354, Outcome::Success], [421, Outcome::Transient], [452, Outcome::Transient], [459, Outcome::Transient],
    [500, Outcome::Permanent], [550, Outcome::Permanent], [559, Outcome::Permanent],
], function (int $code, Outcome $outcome): void {
    Assert::same($outcome, (new Reply($code, ['x']))->outcome());
});

test('Reply::isClientError is 500-504 and 555 only (§8.3)', function (): void {
    foreach ([500, 501, 502, 503, 504, 555] as $code) {
        Assert::true((new Reply($code, ['x']))->isClientError(), (string) $code);
    }
    foreach ([250, 421, 450, 505, 521, 530, 550, 552, 553, 554, 556] as $code) {
        Assert::false((new Reply($code, ['x']))->isClientError(), (string) $code);
    }
});

test('Reply::text joins lines with LF and strips the enhanced code of every line that has one', function (): void {
    $r = new Reply(550, ['5.1.1 User unknown', '5.1.1 try later', 'no code here', '5.1.1'], '5.1.1');
    Assert::same("User unknown\ntry later\nno code here\n", $r->text());
    Assert::same('550 5.1.1 User unknown try later no code here', (string) $r);
});

test('Reply::text strips a code followed by a (sanitised) TAB, and only codes of the reply class', function (): void {
    $r = new Reply(550, ["5.7.1\tdenied", '4.7.1 other class', '5.7.10 longer detail'], '5.7.1');
    Assert::same("denied\n4.7.1 other class\nlonger detail", $r->text());
});

test('Reply::text keeps the text as is when the reply has no enhanced code', function (): void {
    $r = new Reply(220, ['2.0.0 mx.test ESMTP ready']);
    Assert::same('2.0.0 mx.test ESMTP ready', $r->text());
    Assert::same('220 2.0.0 mx.test ESMTP ready', (string) $r);
});

test('Reply::__toString of a bare code, and of empty lines', function (): void {
    Assert::same('250', (string) new Reply(250, ['']));
    Assert::same('250', (string) new Reply(250, []));
    Assert::same('', (new Reply(250, []))->text());
    Assert::same('250 2.0.0', (string) new Reply(250, ['2.0.0'], '2.0.0'));
    Assert::same('354 go ahead', (string) new Reply(354, ['go ahead']));
});

test('Reply::parse takes the enhanced code from the raw first line', function (): void {
    $warnings = [];
    $r = Reply::parse(550, ['5.1.1 <a@b>: Recipient address rejected'], true, true, $warnings);
    Assert::same('5.1.1', $r->enhanced);
    Assert::same('<a@b>: Recipient address rejected', $r->text());
    Assert::same([], $warnings);
    Assert::true($r->enhancedAdvertised);
    Assert::false($r->local);
});

test('Reply::parse without parseEnhanced (greeting, EHLO, 3yz) never takes a code', function (): void {
    $warnings = [];
    $r = Reply::parse(250, ['2.0.0 mx.test'], false, true, $warnings);
    Assert::same(null, $r->enhanced);
    Assert::same('2.0.0 mx.test', $r->text());
    $r = Reply::parse(550, ['4.1.1 would mismatch'], false, true, $warnings);
    Assert::same([], $warnings, 'nothing is parsed, so nothing is flagged');
});

test('Reply::parse marks codes the server did not advertise (research item 59)', function (): void {
    $warnings = [];
    $r = Reply::parse(250, ['2.1.0 Ok'], true, false, $warnings);
    Assert::same('2.1.0', $r->enhanced);
    Assert::false($r->enhancedAdvertised);
});

test('Reply::parse appends to the warnings it is given', function (): void {
    $warnings = ['earlier'];
    Reply::parse(550, ['4.1.1 x'], true, true, $warnings);
    Assert::count(2, $warnings);
    Assert::same('earlier', $warnings[0]);
});

test('Reply::parse never stores the raw text (only the sanitised display lines)', function (): void {
    $warnings = [];
    $raw = "5.7.1 \x1B]0;title\x07 evil";
    $r = Reply::parse(550, [$raw], true, true, $warnings);
    Assert::notContains("\x1B", \serialize($r));
    Assert::same('5.7.1 \x1B]0;title\x07 evil', $r->lines[0]);
});

test('Reply survives serialize() with its data intact', function (): void {
    $r = new Reply(552, ['5.3.4 too big'], '5.3.4', true, false);
    $copy = \unserialize(\serialize($r));
    Assert::instanceOf(Reply::class, $copy);
    Assert::same(552, $copy->code);
    Assert::same(['5.3.4 too big'], $copy->lines);
    Assert::same('5.3.4', $copy->enhanced);
    Assert::true($copy->local);
    Assert::false($copy->enhancedAdvertised);
    Assert::same('552 5.3.4 too big', (string) $copy);
});
