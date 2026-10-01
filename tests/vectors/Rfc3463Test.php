<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Reply;
use Tehsmtp\Stage;
use Tehsmtp\Wire;

/*
 * RFC 3463 / RFC 2034 vectors (§3.6, research items 54-61): status-code = class "." subject "."
 * detail; class 2, 4 or 5; subject and detail 1*3digit without leading zeros; at the start of the
 * text, followed by SP (or HTAB) or the end of the line; its class must match the reply code;
 * multi-line replies should repeat the same code.
 */

/** @return array{Reply, list<string>} the reply and the warnings */
$parse = static function (int $code, array $texts, bool $advertised = true): array {
    $warnings = [];
    $reply = Reply::parse($code, $texts, true, $advertised, $warnings);
    return [$reply, $warnings];
};

dataset('valid enhanced codes (RFC 3463 §2)', [
    'success' => [250, '2.0.0 Ok', '2.0.0', 'Ok'],
    'bad mailbox' => [550, '5.1.1 User unknown', '5.1.1', 'User unknown'],
    'transient' => [451, '4.4.2 connection dropped', '4.4.2', 'connection dropped'],
    'three-digit subject and detail' => [554, '5.123.456 x', '5.123.456', 'x'],
    'Microsoft 5.7.139' => [535, '5.7.139 Authentication unsuccessful', '5.7.139', 'Authentication unsuccessful'],
    'zero detail' => [552, '5.3.0 other', '5.3.0', 'other'],
    'code alone' => [250, '2.1.5', '2.1.5', ''],
    'followed by HTAB' => [550, "5.7.1\tdenied", '5.7.1', 'denied'],
], function (int $code, string $text, string $enhanced, string $rest) use ($parse): void {
    [$reply, $warnings] = $parse($code, [$text]);
    Assert::same($enhanced, $reply->enhanced);
    Assert::same($rest, $reply->text());
    Assert::same([], $warnings);
});

dataset('not an enhanced code: ignored, the text is kept, no warning (research item 57)', [
    'leading zero in subject' => [550, '5.01.1 x'],
    'leading zero in detail' => [550, '5.1.01 x'],
    'leading zero class-like' => [550, '05.1.1 x'],
    'four-digit subject' => [550, '5.1234.1 x'],
    'four-digit detail' => [550, '5.1.1000 x'],
    'class 3' => [550, '3.1.1 x'],
    'class 1' => [250, '1.0.0 x'],
    'glued to the text' => [550, '5.1.1x'],
    'followed by a dot' => [550, '5.1.1. x'],
    'two parts' => [550, '5.1 x'],
    'not at the start' => [550, 'user 5.1.1 unknown'],
    'leading space' => [550, ' 5.1.1 x'],
], function (int $code, string $text) use ($parse): void {
    [$reply, $warnings] = $parse($code, [$text]);
    Assert::same(null, $reply->enhanced);
    Assert::same($text === ' 5.1.1 x' ? ' 5.1.1 x' : $text, $reply->text());
    Assert::same([], $warnings);
});

dataset('a class that differs from the reply code is ignored with enhanced-code-mismatch (research item 57, P35)', [
    '550 carrying 4.x' => [550, '4.1.1 x'],
    '250 carrying 5.x' => [250, '5.0.0 x'],
    '421 carrying 2.x' => [421, '2.0.0 x'],
], function (int $code, string $text) use ($parse): void {
    [$reply, $warnings] = $parse($code, [$text]);
    Assert::same(null, $reply->enhanced);
    Assert::same($text, $reply->text(), 'the raw text is kept');
    Assert::count(1, $warnings);
    Assert::matches('/\Aenhanced-code-mismatch: ' . $code . ' reply carries \d\.\d+\.\d+/', $warnings[0]);
    Assert::same($code, $reply->code, 'the basic code always decides');
});

test('550-5.1.1 a / 550 5.7.1 b gives 5.1.1 plus enhanced-code-inconsistent (§9.4, research item 58)', function () use ($parse): void {
    [$reply, $warnings] = $parse(550, ['5.1.1 a', '5.7.1 b']);
    Assert::same('5.1.1', $reply->enhanced);
    Assert::same("a\nb", $reply->text());
    Assert::same(['enhanced-code-inconsistent: 550 reply lines carry 5.1.1 on line 1 but 5.7.1 later; line 1 decides'], $warnings);
});

test('line 1 without a code and a later line with one is inconsistent; line 1 still decides', function () use ($parse): void {
    [$reply, $warnings] = $parse(550, ['no code', '5.1.1 later']);
    Assert::same(null, $reply->enhanced);
    Assert::same(['enhanced-code-inconsistent: 550 reply lines carry no code on line 1 but 5.1.1 later; line 1 decides'], $warnings);
});

test('a later line without a code is not flagged', function () use ($parse): void {
    [$reply, $warnings] = $parse(250, ['2.0.0 queued as 1234', 'thanks']);
    Assert::same('2.0.0', $reply->enhanced);
    Assert::same([], $warnings);
});

test('the same code on every line is consistent', function () use ($parse): void {
    [$reply, $warnings] = $parse(550, ['5.7.1 a', '5.7.1 b', '5.7.1 c']);
    Assert::same('5.7.1', $reply->enhanced);
    Assert::same("a\nb\nc", $reply->text());
    Assert::same([], $warnings);
});

test('a mismatched class on a later line is a mismatch, not an inconsistency', function () use ($parse): void {
    [$reply, $warnings] = $parse(550, ['5.1.1 a', '4.1.1 b']);
    Assert::same('5.1.1', $reply->enhanced);
    Assert::count(1, $warnings);
    Assert::matches('/\Aenhanced-code-mismatch: /', $warnings[0]);
});

test('codes are parsed even when ENHANCEDSTATUSCODES was not advertised, and marked so (research item 59)', function () use ($parse): void {
    [$reply] = $parse(550, ['5.1.1 x'], false);
    Assert::same('5.1.1', $reply->enhanced);
    Assert::false($reply->enhancedAdvertised);
});

test('through Wire: never on the greeting, EHLO, HELO or 3yz replies (RFC 2034 §3, research item 56)', function (): void {
    $cases = [[Stage::Greeting, '220 2.0.0 ready', []], [Stage::Ehlo, '250 2.0.0 mx', []], [Stage::Helo, '250 2.0.0 mx', []],
        [Stage::Data, '354 2.0.0 go', [354]], [Stage::Auth, '334 2.0.0', [334]]];
    foreach ($cases as [$stage, $line, $allowed]) {
        $io = new ScriptedStream("S: {$line}");
        $wire = new Wire($io, $io->clock(), null);
        $reply = $wire->readReply($stage, 30.0, true, $allowed);
        Assert::same(null, $reply->enhanced, $stage->name);
        Assert::same([], $wire->takeWarnings());
    }
});

test('through Wire: the code comes from the raw first line, not the sanitised one', function (): void {
    $io = new ScriptedStream(['S| 550 5.7.1\x09policy \x1B[0m\r\n']);
    $wire = new Wire($io, $io->clock(), null);
    $reply = $wire->readReply(Stage::Rcpt, 30.0, true);
    Assert::same('5.7.1', $reply->enhanced);
    Assert::same(['5.7.1\x09policy \x1B[0m'], $reply->lines);
    Assert::same('policy \x1B[0m', $reply->text());
});
