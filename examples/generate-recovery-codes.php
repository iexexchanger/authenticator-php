<?php

declare(strict_types=1);

use IEXExchanger\Authenticator\Authenticator;

require dirname(__DIR__) . '/vendor/autoload.php';

$recoveryCodes = Authenticator::recoveryCodes()->generate(count: 10);

// Use reveal() only during secure delivery to the account holder. This example prints the count alone.
echo 'Recovery codes created: ' . count($recoveryCodes) . PHP_EOL;
