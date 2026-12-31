<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$auth = new Authenticator();

/*
 * Request a single replacement batch after confirming the account owner.
 * Calling generate() again creates different codes, so a refresh must
 * follow the application's replacement policy.
 */
$batchSize = 10;
$codes = $auth->recovery->generate(count: $batchSize);

if (count($codes) !== $batchSize) {
    throw new RuntimeException('Incomplete recovery batch.');
}

/*
 * Only the owner's protected delivery step should reveal the values.
 * The host records verification material, retires the previous batch
 * and consumes each code once. This example exposes only the count.
 */
printf("Prepared %d recovery codes for secure delivery.\n", count($codes));
