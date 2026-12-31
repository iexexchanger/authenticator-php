<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Consumer;

use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;
use SplFileInfo;
use ZipArchive;

/**
 * Describe the complete installable library independently of local development tools.
 *
 * Source selection follows PSR-4 names under src. A second pass over the finished ZIP
 * checks every path and byte before the artifact can replace a verified release.
 * No Git index, sibling repository or pre-existing release directory is required.
 */
final readonly class Distribution
{
    private const int FILE_MODE = 0100644;
    private const int BUILD_TIMESTAMP = 946684800;
    private const array DOCUMENTS = ['LICENSE', 'README.md', 'ARCHITECTURE.md', 'CHANGELOG.md', 'SECURITY.md'];
    private const array METADATA = ['name', 'description', 'type', 'license', 'require', 'suggest', 'autoload'];

    /**
     * Resolve sources relative to one package rather than the invoking shell.
     *
     * @param string $root Absolute path of the checkout containing composer.json and src.
     */
    public function __construct(private string $root)
    {
    }

    /**
     * Accept the single-file, upper-camel-case names used by this package's PSR-4 mapping.
     *
     * Check each directory as well as the filename. A hidden folder containing a
     * normal PHP filename must never become part of a production archive.
     *
     * @param string $path Relative name using forward slashes, as stored in ZIP headers.
     *
     * @return bool Whether the path is eligible for inclusion as library code.
     */
    public static function isSourcePath(string $path): bool
    {
        return preg_match('~\Asrc/(?:[A-Z][a-zA-Z0-9]*/)*[A-Z][a-zA-Z0-9]*\.php\z~', $path) === 1;
    }

    /**
     * Snapshot the source bytes and derive a runtime manifest from the same checkout.
     *
     * Limit the manifest to the installation contract. Development scripts and autoload
     * rules would point to absent files and could couple the consumer to test tools.
     *
     * @return array<string, string> Stable mapping of archive names to their complete contents.
     *
     * @throws RuntimeException If any required file is missing, linked or unreadable.
     */
    public function files(): array
    {
        $manifest = json_decode($this->read('composer.json'), true, flags: JSON_THROW_ON_ERROR);

        if (!is_array($manifest)) {
            throw new RuntimeException('Expected a Composer package manifest.');
        }

        $runtime = array_intersect_key($manifest, array_flip(self::METADATA));
        $runtime['config'] = ['lock' => false];
        $flags = JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR;
        $files = ['composer.json' => json_encode($runtime, $flags) . "\n"];

        foreach (self::DOCUMENTS as $name) {
            $files[$name] = $this->read($name);
        }

        $source = new RecursiveDirectoryIterator($this->root . '/src', RecursiveDirectoryIterator::SKIP_DOTS);

        foreach (new RecursiveIteratorIterator($source) as $file) {
            if (!$file instanceof SplFileInfo) {
                continue;
            }

            $relative = substr($file->getPathname(), strlen($this->root) + 1);
            $name = str_replace(DIRECTORY_SEPARATOR, '/', $relative);

            if (self::isSourcePath($name)) {
                $files[$name] = $this->read($name);
            }
        }

        ksort($files, SORT_STRING);

        return $files;
    }

    /**
     * Write a reproducible, sorted ZIP and verify it before exposing it to a consumer.
     *
     * Fix the entry times and permissions for every regular file. The same checkout
     * can be built twice without making local modification dates part of the release.
     *
     * @param string $destination Final filename in the package output directory.
     *
     * @return void
     *
     * @throws RuntimeException If creation, content verification or final replacement fails.
     */
    public function build(string $destination): void
    {
        $files = $this->files();
        $temporary = tempnam(dirname($destination), '.building-');

        if ($temporary === false) {
            throw new RuntimeException('Cannot allocate a staging file for the package.');
        }

        try {
            $this->writeArchive($temporary, $files);
            $this->verify($temporary, $files);

            if (!rename($temporary, $destination)) {
                throw new RuntimeException('Cannot move the verified package into place.');
            }
        } finally {
            if (is_file($temporary)) {
                unlink($temporary);
            }
        }
    }

    /**
     * Keep ZIP headers independent of the machine's local time zone.
     *
     * Libzip converts Unix seconds to local DOS timestamps when closing
     * the archive. A fixed epoch alone therefore changes the release bytes
     * between builders. Scope UTC to the native writer and restore the
     * process environment even if an entry cannot be written.
     *
     * @param string $temporary Staging file reserved for this build.
     * @param array<string, string> $files Ordered distribution names and their validated contents.
     *
     * @return void The complete archive is ready for independent verification.
     *
     * @throws RuntimeException If UTC cannot be selected or the ZIP writer fails.
     */
    private function writeArchive(string $temporary, array $files): void
    {
        $previousTimezone = getenv('TZ', true);

        if (!putenv('TZ=UTC')) {
            throw new RuntimeException('Cannot select UTC for ZIP timestamps.');
        }

        try {
            $archive = new ZipArchive();

            if ($archive->open($temporary, ZipArchive::OVERWRITE) !== true) {
                throw new RuntimeException('Cannot create the production ZIP.');
            }

            foreach ($files as $name => $contents) {
                if (!$archive->addFromString($name, $contents)) {
                    throw new RuntimeException('Cannot write the distribution entry ' . $name);
                }

                if (!$archive->setMtimeName($name, self::BUILD_TIMESTAMP)) {
                    throw new RuntimeException('Cannot set the timestamp for ' . $name);
                }

                if (!$archive->setExternalAttributesName($name, ZipArchive::OPSYS_UNIX, self::FILE_MODE << 16)) {
                    throw new RuntimeException('Cannot set read-only group and public access for ' . $name);
                }
            }

            if (!$archive->close()) {
                throw new RuntimeException('Could not finalize the production ZIP.');
            }
        } finally {
            putenv($previousTimezone === false ? 'TZ' : 'TZ=' . $previousTimezone);
        }
    }

    /**
     * Inspect every member by index to detect duplicate names as well as extra files.
     *
     * Compare bytes without unpacking any data. Unconsumed names indicate missing entries.
     * Diagnostics identify only the path, keeping file contents out of build logs.
     *
     * @param string $path Location of the closed archive awaiting verification.
     * @param array<string, string> $expected Required paths and contents captured before the build.
     *
     * @return void
     *
     * @throws RuntimeException If the archive is unreadable or differs from the expected distribution.
     */
    public function verify(string $path, array $expected): void
    {
        $archive = new ZipArchive();

        if ($archive->open($path, ZipArchive::RDONLY | ZipArchive::CHECKCONS) !== true) {
            throw new RuntimeException('Cannot read the production ZIP.');
        }

        try {
            for ($index = 0; $index < $archive->numFiles; ++$index) {
                $name = $archive->getNameIndex($index);

                if ($name === false || !isset($expected[$name])) {
                    throw new RuntimeException('Unexpected or duplicate distribution entry.');
                }

                if (!$archive->getExternalAttributesIndex($index, $platform, $attributes)) {
                    throw new RuntimeException('Cannot read permissions for ' . $name);
                }

                if ($platform !== ZipArchive::OPSYS_UNIX || $attributes !== (self::FILE_MODE << 16)) {
                    throw new RuntimeException('Unexpected file type or permissions for ' . $name);
                }

                if ($archive->getFromIndex($index) !== $expected[$name]) {
                    throw new RuntimeException('Incorrect distribution contents for ' . $name);
                }

                unset($expected[$name]);
            }

            if ($expected !== []) {
                throw new RuntimeException('Missing distribution entry ' . array_key_first($expected));
            }
        } finally {
            $archive->close();
        }
    }

    /**
     * Read a single regular file, rejecting links before following their contents.
     *
     * @param string $name Reviewed path relative to the package root.
     *
     * @return string Original file bytes with no newline or encoding conversion.
     *
     * @throws RuntimeException If a file or directory component is a link or the file is unreadable.
     */
    private function read(string $name): string
    {
        $path = $this->root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $name);

        if (realpath($path) !== $path || !is_file($path)) {
            throw new RuntimeException('Expected a regular package file at ' . $name);
        }

        $contents = file_get_contents($path);

        if ($contents === false || str_contains($contents, $this->root)) {
            throw new RuntimeException('Missing or machine-specific content in ' . $name);
        }

        return $contents;
    }
}
