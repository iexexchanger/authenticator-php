<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Contract;

use PHPUnit\Framework\TestCase;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionClass;
use ReflectionMethod;
use SplFileInfo;

/**
 * Keep documentation attached to the declarations read by consumers and review tools.
 *
 * Reflection checks the source of truth for names, including inherited interface methods.
 * The test checks structural completeness. Human review determines whether the prose is useful.
 */
final class DocumentationTest extends TestCase
{
    /**
     * Load every production declaration through Composer and inspect the original docblocks.
     *
     * Imported trait methods and inherited methods are checked at their declaration site.
     * PHP supplies the built-in enum methods, which have no source file in this package.
     *
     * @return void
     */
    public function testTypesAndDeclaredMethodsHaveCompleteDocumentation(): void
    {
        $source = dirname(__DIR__, 2) . '/src/';
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($source));
        $inspected = 0;

        foreach ($files as $file) {
            if (!$file instanceof SplFileInfo || $file->getExtension() !== 'php') {
                continue;
            }

            $relativePath = substr($file->getPathname(), strlen($source), -strlen('.php'));
            $class = 'IEXExchanger\\Authenticator\\' . str_replace(DIRECTORY_SEPARATOR, '\\', $relativePath);

            self::assertTrue(
                class_exists($class) || interface_exists($class) || trait_exists($class),
                $relativePath,
            );

            $type = new ReflectionClass($class);
            self::assertSame($class, $type->getName());
            self::assertStringContainsString("\n", (string) $type->getDocComment(), $class);
            ++$inspected;

            foreach ($type->getMethods() as $method) {
                if ($method->getFileName() === $type->getFileName()) {
                    $this->checkMethod($method);
                }
            }
        }

        self::assertGreaterThan(0, $inspected);
    }

    /**
     * Match each documented parameter to its PHP name and require a return tag for ordinary methods.
     *
     * @param ReflectionMethod $method A method declared in the package source tree.
     *
     * @return void
     */
    private function checkMethod(ReflectionMethod $method): void
    {
        $name = $method->getDeclaringClass()->getName() . '::' . $method->getName();
        $documentation = (string) $method->getDocComment();
        self::assertStringContainsString("\n", $documentation, $name);
        $expectedParameters = [];

        foreach ($method->getParameters() as $parameter) {
            $expectedParameters[] = $parameter->getName();
        }

        preg_match_all('/@param\s+[^\n$]+\$(\w+)/', $documentation, $matches);
        self::assertSame($expectedParameters, $matches[1], $name);
        self::assertSame(!$method->isConstructor(), str_contains($documentation, '@return '), $name);
    }
}
