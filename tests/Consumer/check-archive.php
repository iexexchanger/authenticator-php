<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use RuntimeException;

require_once __DIR__ . '/Distribution.php';

/*
 * A supplied archive is inspected in place. Running the script without an
 * argument builds a verified release and a separate checksum that can be
 * distributed independently of its source checkout.
 */
$root = dirname(__DIR__, 2);
$distribution = new Distribution($root);
$archive = $argv[1] ?? null;

if ($archive !== null) {
    $distribution->verify($archive, $distribution->files());
    echo "Archive contents match the runtime distribution.\n";

    return;
}

$directory = $root . '/dist';

if (!is_dir($directory) && !mkdir($directory, 0755, true)) {
    throw new RuntimeException('Could not create the package output directory.');
}

$archive = $directory . '/authenticator-php.zip';
$distribution->build($archive);
$checksum = hash_file('sha256', $archive);

if ($checksum === false) {
    throw new RuntimeException('Could not compute a checksum for the production ZIP.');
}

$record = $checksum . '  ' . basename($archive) . "\n";

if (file_put_contents($archive . '.sha256', $record) !== strlen($record)) {
    throw new RuntimeException('Could not write the production ZIP checksum.');
}

echo "Verified dist/authenticator-php.zip and wrote its SHA-256 checksum.\n";
