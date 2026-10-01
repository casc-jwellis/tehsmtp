<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Dkim;
use Tehsmtp\Message;
use Tehsmtp\Renderer;

require_once __DIR__ . '/Dkim/DkimKit.php';

/*
 * DKIM self-verification (§7.7) and I4 for signing: the emitted DKIM-Signature is byte for byte
 * the template that was hashed, plus the b= value; the self-check re-parses the emitted field
 * from the final header bytes and verifies it with the public key derived at load time, so any
 * drift between what was hashed and what is emitted is a \LogicException before anything is sent.
 *
 * Drift is injected two ways: by handing the private verify() a tampered field or header
 * section, and on the real signing path by giving the signer a public key that does not match
 * its private key. The last test signs a real Rendered message once src/Message.php is there.
 */

/** Every signer shape; Ed25519 skips without ext-sodium. */
$signers = static function (): \Generator {
    foreach (['relaxed/relaxed', 'relaxed/simple', 'simple/relaxed', 'simple/simple'] as $c) {
        yield "rsa {$c}" => ['rsa', $c];
        yield "ed25519 {$c}" => ['ed25519', $c];
    }
};

$make = static fn (string $type, string $c = 'relaxed/relaxed', bool $selfVerify = true): Dkim => $type === 'rsa'
    ? DkimKit::rsa(canonicalization: $c, selfVerify: $selfVerify, expireAfter: 604800)
    : DkimKit::ed25519(canonicalization: $c, selfVerify: $selfVerify, expireAfter: 604800);

/** The body hash the kit signs with, as the base64 bh= value. */
$bh = static fn (Dkim $dkim): string => DkimKit::bodyHash(DkimKit::BODY, DkimKit::bound($dkim, fn (): bool => $this->relaxedBody));

/** Runs the signer's private self-check on $field and $section. */
$verify = static fn (Dkim $dkim, string $field, string $section, string $bodyHash) => DkimKit::bound(
    $dkim,
    fn () => $this->verify($field, $section, $bodyHash),
);

dataset('Self-verify: the emitted field is the hashed template plus the b= value (I4)', $signers(), function (string $type, string $c) use ($make, $bh): void {
    $dkim = $make($type, $c);
    $field = DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY);
    [$template, $input] = DkimKit::bound($dkim, function () use ($bh, $dkim): array {
        $fields = self::fields(DkimKit::HEADERS);
        $names = $this->signedNames($fields);
        $template = $this->template($names, $bh($dkim), DkimKit::TIME, DkimKit::TIME + 604800);
        return [$template, self::hashInput($fields, $names, $template, $this->relaxedHeader)];
    });
    Assert::true(\str_starts_with($field, $template), 'the template, byte for byte');
    Assert::true(\str_ends_with($template, 'b='));
    Assert::bytes($template, (string) \preg_replace('/b=[A-Za-z0-9+\/=\r\n\t]*\z/', 'b=', \substr($field, 0, -2)), 'nothing but the b= value was added');

    // The b= value signs exactly that template (checked here with the raw primitives, not the library).
    $signature = (string) \base64_decode(DkimKit::tag($field, 'b'), true);
    $public = \base64_decode(\substr($dkim->dnsValue(), \strpos($dkim->dnsValue(), 'p=') + 2), true);
    if ($type === 'rsa') {
        $pem = "-----BEGIN PUBLIC KEY-----\n" . \wordwrap(\base64_encode($public), 64, "\n", true) . "\n-----END PUBLIC KEY-----\n";
        Assert::same(1, \openssl_verify($input, $signature, $pem, \OPENSSL_ALGO_SHA256));
    } else {
        Assert::true(\sodium_crypto_sign_verify_detached($signature, \hash('sha256', $input, true), $public));
    }
});

dataset('Self-verify: an untouched field passes the self-check, with unsigned fields added to the section', $signers(), function (string $type, string $c) use ($make, $bh, $verify): void {
    $dkim = $make($type, $c);
    $field = DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY);
    $verify($dkim, $field, DkimKit::HEADERS, $bh($dkim));
    $verify($dkim, $field, DkimKit::HEADERS . "X-Added: later\r\nReceived: from relay\r\n", $bh($dkim));
    Assert::true(true);
});

/** The emitted field with the first character of its b= value (the last tag) replaced. */
$flipB = static function (string $f): string {
    $at = \strrpos($f, 'b=') + 2;
    return \substr_replace($f, $f[$at] === 'A' ? 'B' : 'A', $at, 1);
};

/** Tamperings of [the emitted field, the header section]: each must fail the self-check. */
$drifts = [
    'a b= character changed' => [$flipB, null, 'does not verify'],
    't= changed after hashing' => [static fn (string $f): string => \str_replace('t=' . DkimKit::TIME, 't=' . (DkimKit::TIME + 1), $f), null, 'does not verify'],
    'a space removed from the template' => [static fn (string $f): string => \str_replace('; d=', ';d=', \str_replace(";\r\n\td=", ';d=', $f)), null, 'does not verify'],
    'the h= list reordered' => [static fn (string $f): string => \str_replace('h=from:subject:', 'h=subject:from:', $f), null, 'does not verify'],
    'bh= changed' => [static fn (string $f): string => (string) \preg_replace('/bh=./', 'bh=_', $f, 1), null, 'bh= is not the body hash'],
    'd= changed' => [static fn (string $f): string => \str_replace('d=example.com', 'd=example.net', $f), null, 'd= is not example.com'],
    's= changed' => [static fn (string $f): string => \str_replace('s=rsa;', 's=other;', \str_replace('s=ed;', 's=other;', $f)), null, 's= is not'],
    'a= changed' => [static fn (string $f): string => \str_replace(['a=rsa-sha256', 'a=ed25519-sha256'], ['a=rsa-sha1', 'a=ed448'], $f), null, 'a= is not'],
    'c= changed' => [static fn (string $f): string => (string) \preg_replace('/c=[a-z]+\/[a-z]+/', 'c=nofws/nofws', $f), null, 'c= is not'],
    'v= changed' => [static fn (string $f): string => \str_replace('v=1;', 'v=2;', $f), null, 'v= is not 1'],
    'h= lists dkim-signature' => [static fn (string $f): string => \str_replace('h=from:', 'h=dkim-signature:from:', $f), null, 'lists dkim-signature'],
    'h= without from' => [static fn (string $f): string => (string) \preg_replace('/(?<=[=:])from(?=[:;])/', 'x-from', $f), null, 'lacks from'],
    'b= not the last tag' => [static fn (string $f): string => \substr($f, 0, -2) . "; z=1\r\n", null, 'b= is not the last tag'],
    'a duplicate tag' => [static fn (string $f): string => \str_replace('v=1;', 'v=1; v=1;', $f), null, 'does not parse'],
    'b= not base64' => [static fn (string $f): string => (string) \preg_replace('/b=[A-Za-z0-9+\/]/', 'b=!', $f, 1), null, 'b= is not base64'],
    'another field glued on' => [static fn (string $f): string => $f . "X-Extra: 1\r\n", null, 'do not re-parse as one DKIM-Signature field'],
    'a signed field changed in the section' => [null, static fn (string $s): string => \str_replace('Subject: Hello there', 'Subject: Hello here', $s), 'does not verify'],
    'the From field repeated below' => [null, static fn (string $s): string => $s . "From: evil@example.net\r\n", 'does not verify'],
];

dataset('Self-verify: injected drift is a \LogicException (§7.7)', (static function () use ($drifts): \Generator {
    foreach (['rsa', 'ed25519'] as $type) {
        foreach ($drifts as $name => $case) {
            yield "{$type}: {$name}" => [$type, $name];
        }
    }
})(), function (string $type, string $name) use ($make, $bh, $verify, $drifts): void {
    [$field, $section, $expected] = $drifts[$name];
    $dkim = $make($type);
    $emitted = DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY);
    $tamperedField = $field === null ? $emitted : $field($emitted);
    $tamperedSection = $section === null ? DkimKit::HEADERS : $section(DkimKit::HEADERS);
    Assert::true($tamperedField !== $emitted || $tamperedSection !== DkimKit::HEADERS, 'the tampering changed something');
    $bodyHash = $bh($dkim);
    $e = Assert::throws(\LogicException::class, fn () => $verify($dkim, $tamperedField, $tamperedSection, $bodyHash), null, $expected);
    Assert::contains('DKIM self-verification failed for d=example.com', $e->getMessage());
    Assert::contains('tehsmtp bug', $e->getMessage());
});

test('Self-verify: under simple header canonicalisation even a refold is drift; relaxed tolerates it', function () use ($make, $bh, $verify): void {
    foreach (['simple/relaxed' => false, 'relaxed/relaxed' => true] as $c => $tolerated) {
        $dkim = $make('rsa', $c);
        $field = DkimKit::sign($dkim, DkimKit::HEADERS, DkimKit::BODY);
        $refolded = \str_replace("\r\n\t", "\r\n ", $field);
        Assert::notSame($field, $refolded);
        if ($tolerated) {
            $verify($dkim, $refolded, DkimKit::HEADERS, $bh($dkim));
        } else {
            Assert::throws(\LogicException::class, fn () => $verify($dkim, $refolded, DkimKit::HEADERS, $bh($dkim)), null, 'does not verify');
        }
    }
});

dataset('Self-verify: on the real signing path, a public key that does not match the private key is caught; selfVerify: false skips the check', [['rsa'], ['ed25519']], function (string $type) use ($make): void {
    $mismatch = static function (Dkim $dkim) use ($type): void {
        $other = $type === 'rsa'
            ? (string) \openssl_pkey_get_details(\openssl_pkey_get_private(DkimKit::fixture('rsa1024.pem')))['key']
            : \sodium_crypto_sign_publickey(\sodium_crypto_sign_seed_keypair(\str_repeat("\x07", 32)));
        DkimKit::bound($dkim, function () use ($other): void {
            $this->publicKey = $other;
        });
    };
    $checked = $make($type);
    Assert::true($checked->__debugInfo()['selfVerify'], 'on by default');
    $mismatch($checked);
    Assert::throws(\LogicException::class, fn () => DkimKit::sign($checked, DkimKit::HEADERS, DkimKit::BODY), null, 'the signature does not verify with the public key');

    $unchecked = $make($type, selfVerify: false);
    $keys = DkimKit::keys($unchecked);   // the true key record, taken before the swap
    $mismatch($unchecked);
    $field = DkimKit::sign($unchecked, DkimKit::HEADERS, DkimKit::BODY);
    Assert::true(DkimVerifier::allValid($field . DkimKit::HEADERS . "\r\n" . DkimKit::BODY, $keys), 'signed, not checked');
});

test('Self-verify: signTemplate() checks the field it emits, too', function (): void {
    $dkim = DkimKit::rsa();
    DkimKit::bound($dkim, function (): void {
        $this->publicKey = (string) \openssl_pkey_get_details(\openssl_pkey_get_private(DkimKit::fixture('rsa1024.pem')))['key'];
    });
    $template = "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=rsa; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=";
    Assert::throws(\LogicException::class, fn () => $dkim->signTemplate(DkimKit::HEADERS, $template), null, 'self-verification failed');
    Assert::true(\str_starts_with(DkimKit::rsa(selfVerify: false)->signTemplate(DkimKit::HEADERS, $template), $template), 'selfVerify: false skips it');
});

test('Self-verify end to end: signRendered() over a real Rendered; the streamed bytes verify with the oracle (I4)', function (): void {
    if (!\class_exists(Renderer::class) || !\class_exists(Message::class)) {
        skip('Renderer and Message (src/Message.php) are not there yet');
    }
    $message = (new Message(new SeededRandom('self-verify')))
        ->from('Ann Lee <ann@example.com>')
        ->to('Bob <bob@example.org>', 'carol@example.net')
        ->subject('Self-verification, end to end')
        ->text("Hello Bob,\n\n  spaces  and\ttabs \nand a final line without a newline")
        ->attachData(\str_repeat("\x00\xFF binary ", 9000), 'data.bin', 'application/octet-stream');
    $renderer = new Renderer(new FixedClock(), new SeededRandom('self-verify-renderer'), false, null, null, 2097152);
    $rendered = $renderer->render($message);
    try {
        $signers = \array_filter([
            DkimKit::rsa(),
            // Its own selector: DkimKit::keys() is keyed by dnsName(), so two keys under one
            // selector would verify the first signature against the wrong key.
            Dkim::rsa('example.com', 'rsa1024', DkimKit::fixture('rsa1024.pem'), canonicalization: 'simple/simple'),
            \extension_loaded('sodium') ? DkimKit::ed25519(canonicalization: 'relaxed/simple') : null,
        ]);
        $fields = [];
        foreach ($signers as $dkim) {
            $fields[] = $dkim->signRendered($rendered, DkimKit::TIME);   // each signs the unsigned header section
        }
        $signed = $rendered->withPrepended(...$fields);
        $bytes = \implode('', \iterator_to_array($signed->chunks(), false));
        Assert::same($signed->size(), \strlen($bytes), 'size() counts exactly the bytes streamed');
        Assert::same(\implode('', $fields) . $rendered->headers, $signed->headers);
        $results = DkimVerifier::verify($bytes, DkimKit::keys(...$signers));
        Assert::same(\array_fill(0, \count($signers), true), \array_column($results, 'ok'), Assert::export($results));
    } finally {
        $rendered->spool()->close();
    }
});
