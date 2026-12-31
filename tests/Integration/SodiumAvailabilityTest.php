<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Check optional enrollment delivery on hosts with a restricted PHP configuration.
 *
 * An extension can be loaded even when the runtime administrator has disabled
 * individual functions. Only a fresh interpreter can exercise those settings.
 */
final class SodiumAvailabilityTest extends TestCase
{
    /**
     * Disable each capability separately to cover both initial and final operations.
     *
     * Use an argument vector to avoid shell interpretation. All sample material
     * stays in the consumer process and the parent observes only its exit status.
     *
     * @param string $function Name of the unavailable Sodium operation.
     *
     * @return void
     */
    #[TestWith(['sodium_crypto_aead_xchacha20poly1305_ietf_encrypt'], 'encryption')]
    #[TestWith(['sodium_bin2base64'], 'transport encoding')]
    #[TestWith(['sodium_memzero'], 'key cleanup')]
    public function testIncompleteProviderLeavesCoreVerificationAvailable(string $function): void
    {
        $command = [
            PHP_BINARY,
            '-d',
            'zend.exception_ignore_args=1',
            '-d',
            'disable_functions=' . $function,
            dirname(__DIR__) . '/Consumer/without-sodium.php',
        ];
        $process = proc_open($command, [], $pipes);

        self::assertIsResource($process);
        self::assertSame(0, proc_close($process));
    }
}
