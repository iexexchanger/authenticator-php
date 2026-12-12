<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use PharData;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;

// Compare the actual distribution with the SDK sources, even in a checkout that has no Git metadata.
$packageRoot = dirname(__DIR__, 2);
$archivePath = $argv[1] ?? $packageRoot . '/dist/authenticator-php.zip';

if (!is_file($archivePath)) {
    throw new RuntimeException('Build the production archive before running the distribution check.');
}

$expectedFiles = [
    'composer.json',
    'README.md',
    'ARCHITECTURE.md',
    'CHANGELOG.md',
    'SECURITY.md',
    'docs/migration.md',
    'docs/quickstart.ru.md',
];

$sourceDirectory = new RecursiveDirectoryIterator($packageRoot . '/src');
$sourceFiles = new RecursiveIteratorIterator($sourceDirectory);

foreach ($sourceFiles as $file) {
    if (!$file instanceof SplFileInfo || !$file->isFile() || $file->getExtension() !== 'php') {
        continue;
    }

    $relativePath = substr($file->getPathname(), strlen($packageRoot) + 1);
    $expectedFiles[] = str_replace(DIRECTORY_SEPARATOR, '/', $relativePath);
}

$archive = new PharData($archivePath);

if (count($archive) !== count($expectedFiles)) {
    $message = sprintf(
        'Expected %d distribution files, found %d. Check the Composer archive filters.',
        count($expectedFiles),
        count($archive),
    );

    throw new RuntimeException($message);
}

foreach ($expectedFiles as $relativePath) {
    if (!isset($archive[$relativePath])) {
        throw new RuntimeException('Missing distribution file ' . $relativePath);
    }

    $original = file_get_contents($packageRoot . '/' . $relativePath);
    $entry = $archive[$relativePath];

    if ($original === false || $entry->getContent() !== $original) {
        throw new RuntimeException('Distribution content differs from the source file ' . $relativePath);
    }
}

printf("Production archive verified against %d source and documentation files.\n", count($expectedFiles));
