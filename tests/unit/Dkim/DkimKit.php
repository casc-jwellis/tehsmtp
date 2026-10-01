<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\ConfigException;
use Tehsmtp\Dkim;
use Tehsmtp\DkimCanon;

/**
 * Helpers shared by the DKIM tests (tests/unit/Dkim, tests/unit/DkimCanon, tests/unit/SelfVerifyTest.php
 * and the DKIM vectors). It is not autoloaded (it lives beside the tests, not in tests/support), so
 * each of those files require_once's it.
 *
 * Signing goes through Dkim's private sign() path exactly as signRendered() drives it (fields,
 * h= names, body hash, sign), with the body hash from DkimCanon, because Rendered belongs to the
 * message side; the facade's tests sign real Rendered messages end to end.
 *
 * The key fixtures in tests/fixtures/dkim were made once: the RSA keys with ext-openssl
 * (openssl_pkey_new, openssl_pkey_export; the encrypted one with the passphrase below), their
 * PKCS#1 forms with `openssl rsa -traditional`, the EC key with openssl_pkey_new(['ec' => ...]),
 * the OpenSSH key with ssh-keygen, the Ed25519 key from random_bytes(32) (PKCS#8 built from the
 * RFC 8410 prefix and checked with `openssl pkey`). The rfc8463-* files are RFC 8463 Appendix A.
 */
final class DkimKit
{
    /** FixedClock's default time, 2026-01-02 03:04:05 UTC, as t=. */
    public const TIME = 1767323045;

    public const PASSPHRASE = 'correct horse battery staple';

    /** A header section like the Renderer's: fields ending in CRLF, one folded. */
    public const HEADERS = "Date: Fri, 02 Jan 2026 03:04:05 +0000\r\n"
        . "From: Ann Lee <ann@example.com>\r\n"
        . "To: Bob <bob@example.org>,\r\n Carol <carol@example.net>\r\n"
        . "Subject: Hello there\r\n"
        . "Message-ID: <69572b05.0123456789abcdef0123456789abcdef@example.com>\r\n"
        . "X-Custom: not signed\r\n"
        . "MIME-Version: 1.0\r\n"
        . "Content-Type: text/plain; charset=utf-8\r\n"
        . "Content-Transfer-Encoding: 7bit\r\n";

    public const BODY = "Hi Bob,\r\n\r\n  the plan  is\tfine. \r\n.leading dot\r\n\r\n\r\n";

    public static function fixture(string $name): string
    {
        $bytes = \file_get_contents(self::path($name));
        Assert::true(\is_string($bytes), "fixture {$name}");
        return $bytes;
    }

    public static function path(string $name): string
    {
        return Runner::rootDir() . '/tests/fixtures/dkim/' . $name;
    }

    /** An RSA signer for example.com / s=rsa with a fixture key; $options are Dkim::rsa()'s named arguments. */
    public static function rsa(string $key = 'rsa2048.pem', mixed ...$options): Dkim
    {
        return Dkim::rsa('example.com', 'rsa', self::fixture($key), ...$options);
    }

    /**
     * An Ed25519 signer for example.com / s=ed. Without ext-sodium the test skips, after checking
     * that the factory refuses with ConfigException(extension: 'sodium') instead (§7.8, §9.1).
     */
    public static function ed25519(mixed ...$options): Dkim
    {
        if (!\extension_loaded('sodium')) {
            $e = Assert::throws(ConfigException::class, fn () => Dkim::ed25519('example.com', 'ed', self::fixture('ed25519.b64'), ...$options));
            Assert::same('sodium', $e->extension);
            skip('ext-sodium is not loaded (run with -d extension=sodium); the missing-extension error was checked instead');
        }
        return Dkim::ed25519('example.com', 'ed', self::fixture('ed25519.b64'), ...$options);
    }

    public static function needSodium(): void
    {
        if (!\extension_loaded('sodium')) {
            skip('ext-sodium is not loaded (run with -d extension=sodium)');
        }
    }

    /** base64 of the library's body hash. */
    public static function bodyHash(string $body, bool $relaxed): string
    {
        $canon = new DkimCanon($relaxed);
        $canon->push($body);
        return \base64_encode($canon->digest());
    }

    /**
     * The DKIM-Signature field for $headers and $body, made the way signRendered() makes it, in
     * the same order: parse the fields, choose h= (with the RFC 8058 check), hash the body (here
     * with DkimCanon, where signRendered() asks Rendered::bodyHash()), sign and self-verify.
     */
    public static function sign(Dkim $dkim, string $headers, string $body, int $time = self::TIME): string
    {
        return self::bound($dkim, function () use ($headers, $body, $time): string {
            $fields = self::fields($headers);
            $names = $this->signedNames($fields);
            $canon = new DkimCanon($this->relaxedBody);
            $canon->push($body);
            return $this->sign($headers, $fields, $names, \base64_encode($canon->digest()), $time);
        });
    }

    /** The whole signed message: the field on top of $headers, a blank line, $body. */
    public static function signed(Dkim $dkim, string $headers, string $body, int $time = self::TIME): string
    {
        return self::sign($dkim, $headers, $body, $time) . $headers . "\r\n" . $body;
    }

    /** The DNS the oracle needs for these signers. */
    public static function keys(Dkim ...$signers): array
    {
        $keys = [];
        foreach ($signers as $dkim) {
            $keys[$dkim->dnsName()] = $dkim->dnsValue();
        }
        return $keys;
    }

    /** Runs $fn with $this bound to $dkim, in Dkim's scope (for its private methods and properties). */
    public static function bound(Dkim $dkim, \Closure $fn): mixed
    {
        return \Closure::bind($fn, $dkim, Dkim::class)();
    }

    /** The value of one tag of a DKIM-Signature field, FWS removed. */
    public static function tag(string $field, string $name): ?string
    {
        $value = \substr($field, \strpos($field, ':') + 1);
        $tags = DkimVerifier::parseTags(\rtrim($value, "\r\n"));
        return isset($tags[$name]) ? (string) \preg_replace('/[ \t\r\n]+/', '', $tags[$name]) : null;
    }
}
