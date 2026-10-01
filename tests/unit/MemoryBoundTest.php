<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/*
 * I12 (§6.8, §9.6): memory stays roughly O(largest in-memory text + spool threshold + 64 KiB)
 * whatever the attachment size. A 50 MB file is attached by path, rendered, streamed through
 * chunks() the way DATA reads it, and body-hashed the way DKIM does (both canonicalisations), all
 * under a 16 MB peak. The peak is measured in a fresh child process, since the runner's own
 * allocations would count and memory_reset_peak_usage() is 8.2+ (§2.1).
 */

test('I12: a 50 MB attachment is rendered, streamed and body-hashed under a 16 MB peak (child process)', function (): void {
    $dir = Runner::tempDir('memory');
    try {
        $path = $dir . \DIRECTORY_SEPARATOR . 'big.bin';
        $out = \fopen($path, 'wb');
        $block = \hash('sha512', 'tehsmtp', true);
        $block = \str_repeat($block . \strrev($block), 8192);   // 1 MiB of non-repeating-looking bytes
        for ($i = 0; $i < 50; $i++) {
            \fwrite($out, \substr($block, $i) . \substr($block, 0, $i));
        }
        \fclose($out);
        Assert::same(50 * 1048576, \filesize($path));
        $script = <<<'PHP'
            <?php
            declare(strict_types=1);
            require getenv('TEHSMTP_LIB');
            $start = memory_get_usage();
            $message = (new Tehsmtp\Message(new Tehsmtp\SystemRandom()))
                ->from('Ann <ann@example.com>')->to('bob@example.org')->subject('A big one')
                ->text(str_repeat("Some text.\n", 1000))->attach($argv[1]);
            $renderer = new Tehsmtp\Renderer(new Tehsmtp\SystemClock(), new Tehsmtp\SystemRandom(), false, null, null, 2097152);
            $rendered = $renderer->render($message);
            $streamed = 0;
            $hash = hash_init('sha256');
            foreach ($rendered->chunks() as $chunk) {
                $streamed += strlen($chunk);
                hash_update($hash, $chunk);
            }
            $relaxed = $rendered->bodyHash(true);
            $simple = $rendered->bodyHash(false);
            $size = $rendered->size();
            $rendered->spool()->close();
            echo json_encode(['peak' => memory_get_peak_usage(), 'start' => $start, 'size' => $size, 'streamed' => $streamed,
                'hashes' => strlen($relaxed) + strlen($simple)]);
            PHP;
        $run = Child::run($script, ['memory_limit=64M'], [$path], null, 120.0);
        Assert::same(0, $run['exit'], Child::describe($run));
        Assert::same('', $run['stderr'], 'no warning, notice or deprecation in the child');
        $result = \json_decode($run['stdout'], true);
        Assert::true(\is_array($result), 'the child reports JSON: ' . Child::describe($run));
        Assert::same($result['size'], $result['streamed'], 'size() is what was streamed (I4)');
        Assert::true($result['size'] > 50 * 1048576 * 4 / 3, 'the whole file was base64-encoded into the message');
        Assert::same(64, $result['hashes']);
        Runner::note(\sprintf('peak %.1f MiB (%.1f MiB at start) for a %.1f MiB message', $result['peak'] / 1048576,
            $result['start'] / 1048576, $result['size'] / 1048576));
        Assert::true($result['peak'] < 16 * 1048576, 'peak ' . $result['peak'] . ' bytes is under 16 MB');
    } finally {
        Runner::removeTree($dir);
    }
});
