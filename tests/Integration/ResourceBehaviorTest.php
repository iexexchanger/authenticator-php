<?php

declare(strict_types=1);

namespace IEXExchanger\Authenticator\Tests\Integration;

use IEXExchanger\Authenticator\Authenticator;
use IEXExchanger\Authenticator\Exception\InvalidEnrollmentException;
use IEXExchanger\Authenticator\Profile\ChallengeProfile;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

/**
 * Exercise the path from an imported setup link to the resource selected by its issuer.
 *
 * Search hints are display metadata shared by several credential families. Their
 * international spelling and validation must remain independent of the service ID,
 * the challenge protocol and the identity used for batch imports.
 */
final class ResourceBehaviorTest extends TestCase
{
    private const string OCRA_LINK = 'iexauth://ocra-qn08/Example:demo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

    /**
     * Preserve an international suffix and the exact account identity in a mixed import.
     *
     * The OCRA key and answer use the public RFC 6287 example. An imported Scan
     * record has a service ID instead of an account label, even when both records
     * use the same search hint. The hint has no effect on question verification.
     *
     * @return void
     */
    public function testInternationalSearchHintSurvivesARegistrationRoundTrip(): void
    {
        $sdk = new Authenticator();
        $scanLink = 'iexauth://scan-v1/service.test?secret=' . str_repeat('A', 52);
        $hint = '&iex_domain=Demo.B%C3%9CCHER';
        [$ocra, $scan] = $sdk->enrollment->parseBatch([self::OCRA_LINK . $hint, $scanLink . $hint]);

        self::assertSame('demo.xn--bcher-kva', $ocra->searchDomain);
        self::assertSame($ocra->searchDomain, $scan->searchDomain);
        self::assertSame('service.test', $scan->serviceId);
        self::assertSame('Example', $ocra->issuer);
        self::assertSame('demo', $ocra->accountName);

        $resource = $sdk->forProfile(ChallengeProfile::OcraQn08);
        $stored = $resource->import($ocra->uri->reveal());

        self::assertSame($ocra->searchDomain, $stored->searchDomain);
        self::assertTrue($resource->verify($stored->secret, '00000000', '237653'));
        self::assertFalse($resource->verify($stored->secret, '0000000O', '237653'));
    }

    /**
     * Reject accidental whitespace in a host copied from a display label.
     *
     * Account labels can have surrounding spaces trimmed. A search hint is a
     * hostname and must be supplied in full without hidden separators.
     *
     * @param string $encodedHost Host value as it appears in the encoded query.
     *
     * @return void
     */
    #[TestWith(['demo.test%20'], 'trailing space')]
    #[TestWith(['demo%C2%A0.test'], 'nonbreaking space')]
    #[TestWith(['demo%09.test'], 'tab')]
    public function testSearchHintsRequireAnUnbrokenHostname(string $encodedHost): void
    {
        $sdk = new Authenticator();
        $this->expectException(InvalidEnrollmentException::class);

        $sdk->ocra->import(self::OCRA_LINK . '&iex_domain=' . $encodedHost);
    }

    /**
     * Check the exact Scan field budget before importing the next service.
     *
     * The service name occupies the entire label, so only a key and optional
     * domain are allowed. A generic exporter that appends an account issuer
     * would otherwise produce a link with two competing service identities.
     *
     * @return void
     */
    public function testScanAcceptsItsCompleteFieldSetAndRejectsAnExtraIssuer(): void
    {
        $sdk = new Authenticator();
        $link = 'iexauth://scan-v1/service.test?secret=' . str_repeat('A', 52) . '&iex_domain=login.test';
        $record = $sdk->scan->import($link);

        self::assertSame('service.test', $record->serviceId);
        self::assertSame('login.test', $record->searchDomain);

        $this->expectException(InvalidEnrollmentException::class);
        $sdk->scan->import($link . '&issuer=Example');
    }
}
