<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Dkim;
use Tehsmtp\DkimCanon;

require_once __DIR__ . '/../unit/Dkim/DkimKit.php';

/*
 * RFC 8463 Appendix A: the published keys (A.1), DNS records (A.2) and signed message (A.3),
 * in tests/fixtures/dkim/rfc8463-*. Both signature schemes are deterministic, so signTemplate()
 * must reproduce the published b= values byte for byte from the published templates (with their
 * i=, q= and "from : to" h= spacing, §7.7), and the independent oracle must verify the published
 * signatures.
 *
 * Errata (checked 2026-09-26 at https://www.rfc-editor.org/errata/rfc8463): the only report,
 * Errata ID 7930, is REJECTED. It proposed a different Ed25519 b= value, obtained by signing the
 * header hash input itself; RFC 8463 §3 signs its SHA-256, so the published value stands. The
 * last test reproduces the rejected value that way, which shows the pre-hash is what separates
 * the two (message pitfall 8).
 */

$published = [
    'ed25519-sha256' => '/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11BusFa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==',
    'rsa-sha256' => 'F45dVWDfMbQDGHJFlXUNB2HKfbCeLRyhDXgFpEL8GwpsRe0IeIixNTe3DhCVlUrSjV4BwcVcOF6+FF3Zo9Rpo1tFOeS9mPYQTnGdaSGsgeefOsk2JzdA+L10TeYt9BgDfQNZtKdN1WO//KgIqXP7OdEFE4LjFYNcUxZQ4FADY+8=',
];

/** The DNS of A.2, as the oracle takes it. */
$dns = [
    'brisbane._domainkey.football.example.com' => 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=',
    'test._domainkey.football.example.com' => 'v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWR'
        . 'iGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQiY/J16JYi0Qvx/byYzCNb3W91y3FutAC'
        . 'DfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3'
        . 'Ip3G+2kryOTIKT+l/K4w3QIDAQAB',
];

/**
 * A.3 split up: [the two DKIM-Signature fields with their b= values removed (ending in "b="),
 * the other header fields, the body]. The fixture keeps the RFC's CRLF line ends and the
 * continuation lines' single leading SP.
 *
 * @return array{array<string, string>, string, string}
 */
$message = static function (): array {
    $eml = DkimKit::fixture('rfc8463-signed.eml');
    $end = \strpos($eml, "\r\n\r\n");
    $fields = DkimVerifier::headerFields(\substr($eml, 0, $end + 2));
    $templates = [];
    $others = '';
    foreach ($fields as $field) {
        if (\str_starts_with($field, 'DKIM-Signature:')) {
            $algorithm = \preg_match('/a=([a-z0-9-]+);/', $field, $m) === 1 ? $m[1] : '?';
            $templates[$algorithm] = \substr($field, 0, \strpos($field, 'b=', \strpos($field, 'bh=') + 3) + 2);
        } else {
            $others .= $field . "\r\n";
        }
    }
    return [$templates, $others, \substr($eml, $end + 4)];
};

/** The A.1 signers, for d=football.example.com with the A.2 selectors. */
$signer = static function (string $algorithm): Dkim {
    if ($algorithm === 'ed25519-sha256') {
        DkimKit::needSodium();
        return Dkim::ed25519('football.example.com', 'brisbane', DkimKit::fixture('rfc8463-ed25519.b64'));
    }
    return Dkim::rsa('football.example.com', 'test', DkimKit::fixture('rfc8463-rsa.pem'));
};

test('RFC 8463 A.3: the fixture is the published message (two signatures, five fields, the body)', function () use ($message): void {
    [$templates, $others, $body] = $message();
    Assert::same(['ed25519-sha256', 'rsa-sha256'], \array_keys($templates));
    Assert::same("DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;\r\n d=football.example.com; i=@football.example.com;\r\n"
        . " q=dns/txt; s=brisbane; t=1528637909; h=from : to :\r\n subject : date : message-id : from : subject : date;\r\n"
        . " bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;\r\n b=", $templates['ed25519-sha256']);
    Assert::same("From: Joe SixPack <joe@football.example.com>\r\nTo: Suzie Q <suzie@shopping.example.net>\r\n"
        . "Subject: Is dinner ready?\r\nDate: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n"
        . "Message-ID: <20030712040037.46341.5F8J@football.example.com>\r\n", $others);
    Assert::same("Hi.\r\n\r\nWe lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n\r\n", $body);
});

test('RFC 8463 A.3: the body hash is the published bh= (relaxed)', function () use ($message): void {
    [, , $body] = $message();
    $canon = new DkimCanon(true);
    $canon->push($body);
    Assert::same('2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=', \base64_encode($canon->digest()));
});

dataset('RFC 8463 A.2: the signers publish the A.2 key records', [['ed25519-sha256'], ['rsa-sha256']], function (string $algorithm) use ($signer, $dns): void {
    $dkim = $signer($algorithm);
    Assert::same($dns[$dkim->dnsName()], $dkim->dnsValue());
    Assert::same($algorithm === 'rsa-sha256' ? ['dkim-weak-key: RSA 1024 bits < 2048 recommended'] : [], $dkim->warnings);
});

dataset('RFC 8463 A.3: signTemplate() reproduces the published b= byte for byte', [['ed25519-sha256'], ['rsa-sha256']], function (string $algorithm) use ($signer, $message, $published, $dns): void {
    [$templates, $others, $body] = $message();
    $dkim = $signer($algorithm);
    $field = $dkim->signTemplate($others, $templates[$algorithm]);
    Assert::same($published[$algorithm], DkimKit::tag($field, 'b'));
    Assert::true(\str_starts_with($field, $templates[$algorithm]), 'the emitted field is the template byte for byte, then the b= value');
    Assert::true(\str_ends_with($field, "\r\n"));
    Assert::true(DkimVerifier::allValid($field . $others . "\r\n" . $body, $dns), 'the oracle verifies the field signTemplate() emitted');

    // The whole published message as the header section: h= never selects the DKIM-Signature fields.
    Assert::same($field, $dkim->signTemplate(DkimKit::fixture('rfc8463-signed.eml'), $templates[$algorithm]));
});

dataset('RFC 8463 A.3: the oracle verifies the published signatures', [['ed25519-sha256'], ['rsa-sha256']], function (string $algorithm) use ($dns): void {
    if ($algorithm === 'ed25519-sha256') {
        DkimKit::needSodium();
    }
    $results = DkimVerifier::verify(DkimKit::fixture('rfc8463-signed.eml'), $dns);
    Assert::count(2, $results);
    $result = \array_values(\array_filter($results, static fn (array $r): bool => $r['algorithm'] === $algorithm))[0];
    Assert::same(['ok' => true, 'domain' => 'football.example.com', 'error' => null],
        ['ok' => $result['ok'], 'domain' => $result['domain'], 'error' => $result['error']]);
});

dataset('RFC 8463 A.3: any changed byte of a signed field or of the body fails the published signatures', [['ed25519-sha256'], ['rsa-sha256']], function (string $algorithm) use ($dns): void {
    if ($algorithm === 'ed25519-sha256') {
        DkimKit::needSodium();
    }
    $eml = DkimKit::fixture('rfc8463-signed.eml');
    $ok = static function (string $eml) use ($dns, $algorithm): bool {
        foreach (DkimVerifier::verify($eml, $dns) as $r) {
            if ($r['algorithm'] === $algorithm) {
                return $r['ok'];
            }
        }
        return false;
    };
    $start = \strpos($eml, 'From: Joe');
    for ($i = $start; $i < \strlen($eml); $i++) {
        if (\in_array($eml[$i], [' ', "\t", "\r", "\n"], true)) {
            continue;   // relaxed/relaxed tolerates some whitespace changes; letters it never does
        }
        $flipped = \substr_replace($eml, $eml[$i] === 'x' ? 'y' : 'x', $i, 1);
        Assert::false($ok($flipped), "byte {$i} (" . Assert::export($eml[$i]) . ')');
    }
});

dataset('RFC 8463 A.3: signTemplate() refuses a template that is not this signer\'s', [
    'another a=' => ['rsa-sha256', 'a=rsa-sha256', 'a=ed25519-sha256', "a= and c= must be this signer's"],
    'another c=' => ['rsa-sha256', 'c=relaxed/relaxed', 'c=simple/simple', "a= and c= must be this signer's"],
    'no final b=' => ['rsa-sha256', "\r\n b=", '', 'must be one DKIM-Signature field'],
    'h= lists dkim-signature' => ['rsa-sha256', 'h=from :', 'h=dkim-signature : from :', 'without dkim-signature'],
], function (string $algorithm, string $search, string $replace, string $error) use ($signer, $message): void {
    [$templates, $others] = $message();
    $dkim = $signer($algorithm);
    $template = \str_replace($search, $replace, $templates[$algorithm]);
    Assert::throws(\LogicException::class, fn () => $dkim->signTemplate($others, $template), null, $error);
});

test('RFC 8463 errata: rejected Errata ID 7930 is Ed25519 over the unhashed input; the RFC signs its SHA-256 (§3)', function () use ($signer, $message, $published): void {
    DkimKit::needSodium();
    [$templates, $others] = $message();
    $dkim = $signer('ed25519-sha256');
    $input = DkimKit::bound($dkim, fn (): string => self::hashInput(self::fields($others), self::headerList('from : to : subject : date : message-id : from : subject : date'), $templates['ed25519-sha256'], true));
    Assert::bytes("from:Joe SixPack <joe@football.example.com>\r\nto:Suzie Q <suzie@shopping.example.net>\r\n"
        . "subject:Is dinner ready?\r\ndate:Fri, 11 Jul 2003 21:00:37 -0700 (PDT)\r\n"
        . "message-id:<20030712040037.46341.5F8J@football.example.com>\r\n"
        . 'dkim-signature:v=1; a=ed25519-sha256; c=relaxed/relaxed; d=football.example.com; i=@football.example.com;'
        . ' q=dns/txt; s=brisbane; t=1528637909; h=from : to : subject : date : message-id : from : subject : date;'
        . ' bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=', $input, 'the header hash input (the erratum quotes the same bytes)');
    $seed = (string) \base64_decode(DkimKit::fixture('rfc8463-ed25519.b64'), true);
    $secretKey = \sodium_crypto_sign_secretkey(\sodium_crypto_sign_seed_keypair($seed));
    Assert::same('QGeDV9CRdXSybek0z54GoycZ4/kl1PsNnGoOsCZ0ZOOwiGYFE8Ft0SZpy1XLW/fwlwNFC1k6VaxsnQAH8+9cAA==',
        \base64_encode(\sodium_crypto_sign_detached($input, $secretKey)), "the erratum's value: PureEdDSA over the input itself");
    Assert::same($published['ed25519-sha256'], \base64_encode(\sodium_crypto_sign_detached(\hash('sha256', $input, true), $secretKey)),
        'the published value: over its SHA-256');
});
