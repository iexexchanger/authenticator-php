<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use RuntimeException;

/*
 * Run every PHP block in a separate interpreter from the package root.
 * The process inherits no imports or credentials from previous examples.
 * Passing the extracted distribution as the first argument exercises the
 * exact guide and autoload configuration a consumer receives.
 */
$root = $argv[1] ?? dirname(__DIR__, 2);
$guide = file_get_contents($root . '/README.md');

if ($guide === false) {
    throw new RuntimeException('Cannot read the packaged README.');
}

$count = preg_match_all('/^```php\R([\s\S]+?)^```\r?$/m', $guide, $blocks);

if ($count === false || $count === 0) {
    throw new RuntimeException('The README needs a runnable PHP example.');
}

foreach ($blocks[1] as $index => $program) {
    if (!str_starts_with($program, '<?php')) {
        $program = "<?php\ndeclare(strict_types=1);\nrequire __DIR__ . '/vendor/autoload.php';\n" . $program;
    }

    $process = proc_open([PHP_BINARY], [['pipe', 'r'], STDOUT, STDERR], $pipes, $root);

    if (!is_resource($process)) {
        throw new RuntimeException('Cannot start the PHP interpreter.');
    }

    $written = fwrite($pipes[0], $program);
    fclose($pipes[0]);
    $status = proc_close($process);

    if ($written !== strlen($program) || $status !== 0) {
        throw new RuntimeException('README example failed at block ' . ($index + 1));
    }
}

printf("Verified %d PHP programs from the README.\n", $count);
