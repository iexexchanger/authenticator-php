<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use Composer\Autoload\ClassLoader;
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
}
