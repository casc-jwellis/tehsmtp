<?php

declare(strict_types=1);

namespace Tehsmtp\Tests;

/** Thrown by skip(); the runner reports the test as "ok N - name # SKIP reason". */
final class SkipTest extends \RuntimeException
{
}
