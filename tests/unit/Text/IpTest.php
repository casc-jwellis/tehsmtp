<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

use Tehsmtp\Text;

dataset('Text::isIpLiteral accepts IPv4 and IPv6, with or without one pair of brackets', [
    ['127.0.0.1'], ['192.0.2.1'], ['[192.0.2.1]'], ['::1'], ['[::1]'], ['2001:db8::1'], ['[2001:db8::1]'],
    ['::ffff:127.0.0.1'], ['fe80::1'], ['0.0.0.0'], ['255.255.255.255'],
], function (string $host): void {
    Assert::true(Text::isIpLiteral($host));
});

dataset('Text::isIpLiteral rejects names and malformed addresses', [
    ['localhost'], ['mail.example.com'], [''], ['[]'], ['[::1'], ['::1]'], ['[[::1]]'], ['1.2.3'], ['256.1.1.1'],
    ['01.2.3.4'], ['1.2.3.4 '], [' 1.2.3.4'], ["127.0.0.1\0evil"], ['fe80::1%eth0'], ['IPv6:::1'], ['[IPv6:::1]'],
    ['1:2:3:4:5:6:7:8:9'], ['127.1'],
], function (string $host): void {
    Assert::false(Text::isIpLiteral($host));
});

dataset('Text::isLoopbackIp: 127.0.0.0/8, ::1 and ::ffff:127.0.0.0/104 (§5.1)', [
    ['127.0.0.1'], ['127.0.0.0'], ['127.255.255.255'], ['127.1.2.3'], ['::1'], ['0:0:0:0:0:0:0:1'],
    ['::ffff:127.0.0.1'], ['::ffff:7f00:1'], ['::FFFF:127.9.9.9'],
], function (string $ip): void {
    Assert::true(Text::isLoopbackIp($ip));
});

dataset('Text::isLoopbackIp: everything else, and anything unparsable, is not loopback', [
    ['128.0.0.1'], ['126.255.255.255'], ['0.0.0.0'], ['10.0.0.1'], ['192.168.1.1'], ['::'], ['::2'],
    ['::ffff:128.0.0.1'], ['::127.0.0.1'], ['::ffff:0:127.0.0.1'], ['fe80::1'], ['localhost'], [''],
    ['[::1]'], ['[127.0.0.1]'], ["127.0.0.1\0"], ['127.0.0.1:25'], ['garbage'],
], function (string $ip): void {
    Assert::false(Text::isLoopbackIp($ip));
});

dataset('Text::socketIp takes the text before the last ":" and strips one pair of brackets (§5.1)', [
    'IPv4' => ['127.0.0.1:25', '127.0.0.1'],
    'bracketed IPv6' => ['[::1]:25', '::1'],
    'unbracketed IPv6' => ['::1:25', '::1'],
    'IPv4-mapped' => ['::ffff:127.0.0.1:25', '::ffff:127.0.0.1'],
    'bracketed mapped' => ['[::ffff:127.0.0.1]:587', '::ffff:127.0.0.1'],
    'documentation IPv6' => ['[2001:db8::1]:50123', '2001:db8::1'],
    'high port' => ['192.0.2.1:65535', '192.0.2.1'],
    'bracketed IPv4' => ['[192.0.2.1]:25', '192.0.2.1'],
], function (string $name, string $ip): void {
    Assert::same($ip, Text::socketIp($name));
});

dataset('Text::socketIp returns null for anything unparsable (the caller fails closed)', [
    'garbage' => ['garbage'],
    'name and port' => ['localhost:25'],
    'garbage with port' => ['garbage:25'],
    'empty' => [''],
    'no port' => ['127.0.0.1'],
    'empty port' => ['127.0.0.1:'],
    'port not numeric' => ['127.0.0.1:abc'],
    'port too long' => ['127.0.0.1:123456'],
    'only a port' => [':25'],
    'bracketed, no port' => ['[::1]'],
    'bare ::1 has no port' => ['::1'],
    'NUL in the address' => ["127.0.0.1\0:25"],
    'NUL after the port' => ["127.0.0.1:25\0"],
    'zone id' => ['fe80::1%12:25'],
    'double brackets' => ['[[::1]]:25'],
    'unix socket path' => ['/tmp/sock'],
], function (string $name): void {
    Assert::same(null, Text::socketIp($name));
});

test('Text::socketIp(null) is null, and every loopback peer name form is loopback', function (): void {
    Assert::same(null, Text::socketIp(null));
    foreach (['127.0.0.1:25', '[::1]:25', '::1:25', '::ffff:127.0.0.1:25', '127.8.8.8:1025'] as $name) {
        Assert::true(Text::isLoopbackIp((string) Text::socketIp($name)), $name);
    }
    foreach (['192.0.2.1:25', '[2001:db8::1]:25', 'garbage'] as $name) {
        Assert::false(Text::isLoopbackIp((string) Text::socketIp($name)), $name);
    }
});
