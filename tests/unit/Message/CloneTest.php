<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Message;
use Tehsmtp\Outcome;
use Tehsmtp\RandomSource;
use Tehsmtp\Reason;
use Tehsmtp\Scope;
use Tehsmtp\SmtpException;
use Tehsmtp\Stage;

require_once __DIR__ . '/../Renderer/MessageKit.php';

/*
 * Content-IDs and clones (§6.2, D25, I10): CIDs are "<32 hex>@cid.invalid" from the Message's
 * own RandomSource; a clone is a new message with new Date, Message-ID and CIDs drawn from the
 * SHARED RandomSource, its HTML rewritten by exact-token replacement; an RNG failure in embed(),
 * embedData() or __clone() is SmtpException(Local, Transient, Prepare, Transaction, retrySafe).
 */

/** The next $n CIDs a SeededRandom($seed) gives, as "cid:" URLs. @return list<string> */
$cids = static function (string $seed, int $n, int $skip = 0): array {
    $random = new SeededRandom($seed);
    $out = [];
    for ($i = 0; $i < $skip + $n; $i++) {
        $url = 'cid:' . \bin2hex($random->bytes(16)) . '@cid.invalid';
        if ($i >= $skip) {
            $out[] = $url;
        }
    }
    return $out;
};

/** A RandomSource that returns a wrong number of bytes (a broken implementation). */
final class ShortRandom implements RandomSource
{
    public function bytes(int $length): string
    {
        return \str_repeat('x', \max(0, $length - 1));
    }
}

test('Message: embed() returns "cid:<32 hex>@cid.invalid" from the Message\'s RandomSource, whatever from() says', function () use ($cids): void {
    $m = MessageKit::message('cids');
    $first = $m->embedData('png', 'a.png');
    $m->from('ann@example.com');
    $second = $m->embedData('png', 'b.png');
    Assert::same($cids('cids', 2), [$first, $second], 'the right-hand side is fixed, so from() does not matter');
    Assert::matches('/\Acid:[0-9a-f]{32}@cid\.invalid\z/', $first);
    $url = (new Message())->embedData('x', 'x.png');
    Assert::matches('/\Acid:[0-9a-f]{32}@cid\.invalid\z/', $url, 'the default SystemRandom');
    Assert::notSame($url, (new Message())->embedData('x', 'x.png'));
});

test('Message: the embedded part carries the same Content-ID; inline images are byte-stable with seeded Messages (I10)', function (): void {
    $build = static function (): Message {
        $m = MessageKit::message('stable')->from('Shop <shop@example.com>')->to('ann@example.org')->subject('Logo');
        $cid = $m->embedData("\x89PNG\r\n\x1A\n", 'logo.png');
        return $m->html("<img src=\"{$cid}\">")->text('see the logo');
    };
    $a = MessageKit::bytes($build(), MessageKit::renderer('stable-renderer'));
    $b = MessageKit::bytes($build(), MessageKit::renderer('stable-renderer'));
    Assert::bytes($a, $b, 'same seeds, same bytes, Content-IDs included');
    $leaf = MimeDecoder::leaves(MimeDecoder::parse($a))[2];
    $html = MimeDecoder::leaves(MimeDecoder::parse($a))[1]['content'];
    Assert::same('<' . \substr((string) \strstr($html, 'cid:'), 4, 44) . '>', MimeDecoder::header($leaf, 'Content-ID'));
    Assert::same('inline; filename=logo.png', MimeDecoder::header($leaf, 'Content-Disposition'));
});

test('Message: a clone gets new CIDs from the shared RandomSource and its HTML is rewritten', function () use ($cids): void {
    $m = MessageKit::message('clone')->from('a@example.com')->to('b@example.org');
    $logo = $m->embedData('logo', 'logo.png');
    $photo = $m->embedData('photo', 'photo.jpg');
    $m->html("<img src=\"{$logo}\"><img src='{$photo}'><a href=\"{$logo}\">again</a> {$logo}x cid:other@x.example");
    $clone = clone $m;
    [$newLogo, $newPhoto] = $cids('clone', 2, 2);
    Assert::same("<img src=\"{$newLogo}\"><img src='{$newPhoto}'><a href=\"{$newLogo}\">again</a> {$newLogo}x cid:other@x.example",
        $clone->snapshot()['html'], 'every token rewritten, other cid: references untouched');
    Assert::same("<img src=\"{$logo}\"><img src='{$photo}'><a href=\"{$logo}\">again</a> {$logo}x cid:other@x.example",
        $m->snapshot()['html'], 'the original is unchanged');
    Assert::same([\substr($newLogo, 4), \substr($newPhoto, 4)], \array_column($clone->snapshot()['inline'], 'cid'));
    Assert::same($cids('clone', 1, 4), [$m->embedData('x', 'x.png')], 'the original continues the SAME sequence after the clone');
    $grandchild = clone $clone;
    Assert::same($cids('clone', 2, 5), \array_map(static fn (string $c): string => 'cid:' . $c, \array_column($grandchild->snapshot()['inline'], 'cid')));
});

test('Message: a clone clears Date and Message-ID, so it renders new ones; the original keeps its stamp', function (): void {
    $renderer = MessageKit::renderer('clone-ids');
    $m = MessageKit::simple();
    $first = MimeDecoder::parse(MessageKit::bytes($m, $renderer));
    $again = MimeDecoder::parse(MessageKit::bytes($m, $renderer));
    Assert::same(MimeDecoder::header($first, 'Message-ID'), MimeDecoder::header($again, 'Message-ID'), 'stamped on the first render, then fixed');
    Assert::same(MimeDecoder::header($first, 'Date'), MimeDecoder::header($again, 'Date'));
    $clone = clone $m;
    Assert::same([null, null], [$clone->snapshot()['date'], $clone->snapshot()['messageId']]);
    $cloned = MimeDecoder::parse(MessageKit::bytes($clone, $renderer));
    Assert::notSame(MimeDecoder::header($first, 'Message-ID'), MimeDecoder::header($cloned, 'Message-ID'));
    $set = MessageKit::simple()->messageId('fixed@example.com')->date(new \DateTimeImmutable('2020-01-01 00:00:00 +0000'));
    Assert::same([null, null], [(clone $set)->snapshot()['messageId'], (clone $set)->snapshot()['date']], 'even ones set by the caller');
});

test('Message: a clone shares Address objects and attachment paths only; later changes to either do not leak', function (): void {
    $m = MessageKit::simple()->attachData('a', 'a.txt');
    $clone = (clone $m)->to('other@example.org')->attachData('b', 'b.txt')->subject('clone');
    Assert::same(['bob@example.org'], \array_map(static fn ($a): string => $a->email, $m->recipients()));
    Assert::same(['other@example.org'], \array_map(static fn ($a): string => $a->email, $clone->recipients()));
    Assert::count(1, $m->snapshot()['attachments']);
    Assert::count(2, $clone->snapshot()['attachments']);
    Assert::same('Hello', $m->snapshot()['subject']);
});

dataset('Message: an RNG failure is SmtpException(Local, Transient, Prepare, Transaction, retrySafe) with the cause', [
    'embed()' => [static function (): void {
        MessageKit::withDir('rng', static function (string $dir): void {
            (new Message(new SeededRandom('x', 0)))->embed(MessageKit::file($dir, 'x.png', 'x'));
        });
    }],
    'embedData()' => [static fn () => (new Message(new SeededRandom('x', 0)))->embedData('x', 'x.png')],
    '__clone()' => [static function (): void {
        $m = new Message(new SeededRandom('x', 1));
        $m->embedData('x', 'x.png');
        $clone = clone $m;
    }],
], function (\Closure $call): void {
    $e = Assert::throws(SmtpException::class, $call, Reason::Local, 'no random bytes for a Content-ID');
    Assert::same([Outcome::Transient, Stage::Prepare, Scope::Transaction, true], [$e->outcome, $e->stage, $e->scope, $e->retrySafe]);
    Assert::instanceOf(\Exception::class, $e->getPrevious());
    Assert::same('SeededRandom: simulated random source failure', $e->getPrevious()->getMessage());
});

test('Message: an RNG failure in embedData() serialises (§8.4) and leaves the Message unchanged', function (): void {
    $m = new Message(new SeededRandom('x', 0));
    $e = Assert::throws(SmtpException::class, fn () => $m->embedData('x', 'x.png'));
    Assert::true(\is_string(\serialize($e)));
    Assert::same([], $m->snapshot()['inline']);
});

test('Message: a RandomSource that returns the wrong length is a bug (\LogicException), never a short CID', function (): void {
    Assert::throws(\LogicException::class, fn () => (new Message(new ShortRandom()))->embedData('x', 'x.png'), null, 'returned 15 bytes');
});

test('Message: toString() empties its Clock and RandomSource parameters before anything can throw (§8.4)', function (): void {
    $probe = new class () implements RandomSource {
        public function bytes(int $length): string
        {
            throw new \Exception('probe');
        }
    };
    $m = MessageKit::simple();
    $e = Assert::throws(SmtpException::class, fn () => $m->toString(new FixedClock(), $probe), Reason::Local, 'no random bytes for the Message-ID');
    foreach ($e->getTrace() as $frame) {
        foreach ($frame['args'] ?? [] as $arg) {
            Assert::false($arg instanceof RandomSource || $arg instanceof \Tehsmtp\Clock, 'no frame holds an injected object: ' . $frame['function']);
        }
    }
    Assert::true(\is_string(\serialize($e)), 'so the exception serialises, although an anonymous class cannot (V7)');
});
