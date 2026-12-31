<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use Composer\Autoload\ClassLoader;
use IEXExchanger\Authenticator\Tests\Consumer\Distribution;
use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

/**
 * Check the distribution boundary from a consumer's working directory.
 *
 * The package must remain installable with a single Composer manifest, without resolving classes from
 * a sibling checkout of the mobile application.
 */
final class PackageStructureTest extends TestCase
{
    private const string SDK_NAMESPACE = 'IEXExchanger\\Authenticator\\';

    /**
     * Confirm that Composer maps the entire SDK namespace to the local source tree.
     *
     * Compare resolved paths because the generated autoloader may contain relative directory segments.
     *
     * @return void
     */
    public function testSdkNamespaceResolvesToTheLocalSourceDirectory(): void
    {
        $packageRoot = dirname(__DIR__, 2);
        $loader = require $packageRoot . '/vendor/autoload.php';

        self::assertInstanceOf(ClassLoader::class, $loader);

        $prefixes = $loader->getPrefixesPsr4();
        self::assertArrayHasKey(self::SDK_NAMESPACE, $prefixes);

        $sourceDirectories = $prefixes[self::SDK_NAMESPACE];
        self::assertCount(1, $sourceDirectories);
        self::assertSame($packageRoot . '/src', realpath($sourceDirectories[0]));
    }

    /**
     * Reject nested manifests that would split the SDK into independently installed components.
     *
     * The optional QR backend follows the same package version as the verification modules.
     *
     * @return void
     */
    public function testSourceModulesShareThePackageManifest(): void
    {
        $packageRoot = dirname(__DIR__, 2);
        $sourceDirectory = new RecursiveDirectoryIterator($packageRoot . '/src');
        $sourceFiles = new RecursiveIteratorIterator($sourceDirectory);

        self::assertFileExists($packageRoot . '/composer.json');

        foreach ($sourceFiles as $file) {
            if ($file instanceof SplFileInfo && $file->getFilename() === 'composer.json') {
                self::fail('Unexpected nested Composer manifest in ' . $file->getPath());
            }
        }
    }

    /**
     * Keep the standalone ZIP independent of the development checkout.
     *
     * Consumers need only the original runtime constraints and PSR-4 mapping.
     * Development commands would reference files intentionally left out of the archive.
     *
     * @return void
     */
    public function testReleaseManifestDescribesOnlyTheRuntimePackage(): void
    {
        $root = dirname(__DIR__, 2);
        $distribution = new Distribution($root);
        $files = $distribution->files();
        $manifest = json_decode($files['composer.json'], true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($manifest);
        self::assertIsArray($manifest['autoload']);
        self::assertSame([self::SDK_NAMESPACE => 'src/'], $manifest['autoload']['psr-4']);
        self::assertSame('iexexchanger/authenticator-php', $manifest['name']);
        self::assertSame('MIT', $manifest['license'] ?? null);
        self::assertArrayHasKey('LICENSE', $files);
        self::assertStringEqualsFile($root . '/LICENSE', $files['LICENSE']);
        self::assertSame(['lock' => false], $manifest['config']);
        self::assertArrayHasKey('src/Authenticator.php', $files);
        self::assertArrayHasKey('src/Configuration.php', $files);
        self::assertArrayHasKey('src/Resources/Totp.php', $files);

        foreach (['scripts', 'require-dev', 'autoload-dev', 'repositories', 'version'] as $field) {
            self::assertArrayNotHasKey($field, $manifest);
        }
    }

    /**
     * Valid source paths follow the package's PSR-4 naming convention.
     *
     * Developer overrides can also have a PHP extension and live below
     * src. Include nested cases so a broad wildcard cannot reintroduce them.
     *
     * @return void
     */
    public function testLocalFilesAreOutsideTheProductionSourceSet(): void
    {
        self::assertTrue(Distribution::isSourcePath('src/Internal/Secret/Base32Codec.php'));

        foreach ([
            'src/.local/Secret.php',
            'src/Resources/.Tools/Debug.php',
            'src/Resources/Helper.local.php',
            'src/Resources/../Other.php',
            'src/Resources/Notes.lock',
            'tests/Consumer/Distribution.php',
            'composer.lock',
        ] as $path) {
            self::assertFalse(Distribution::isSourcePath($path), $path);
        }
    }
}
