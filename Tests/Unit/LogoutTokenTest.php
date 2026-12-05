<?php
declare(strict_types=1);

namespace Flownative\OpenIdConnect\Client;

/*
 * This file is part of the Flownative.OpenIdConnect.Client package.
 *
 * (c) Robert Lemke, Flownative GmbH - www.flownative.com
 *
 * This package is Open Source Software. For the full copyright and license
 * information, please view the LICENSE file which was distributed with this
 * source code.
 */

use DateTimeImmutable;
use Flownative\OpenIdConnect\Client\BackChannelLogout\LogoutToken;
use Flownative\OpenIdConnect\Client\BackChannelLogout\LogoutTokenIsInvalid;
use Flownative\OpenIdConnect\Client\BackChannelLogout\SessionTag;
use Flownative\OpenIdConnect\Client\Tests\Unit\Fixtures\JwtFixture;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use stdClass;

class LogoutTokenTest extends TestCase
{
    private const string ISSUER = 'https://id.example.com/';
    private const int NOW = 1_800_000_000;
    private const int LEEWAY = 60;
    private const int MAXIMUM_AGE = 300;
    private const string SERVICE_NAME = 'acme';

    #[Test]
    public function createAcceptsTokenWithSessionIdAndSubject(): void
    {
        $logoutToken = self::createLogoutToken();

        static::assertSame(self::ISSUER, $logoutToken->issuer);
        static::assertSame('alice', $logoutToken->subject);
        static::assertSame('the-session', $logoutToken->sessionId);
        static::assertSame('the-token-id', $logoutToken->identifier);
        static::assertSame(self::NOW - 10, $logoutToken->issuedAt->getTimestamp());
        static::assertSame(self::NOW + 120, $logoutToken->expiration->getTimestamp());
        static::assertEquals([SessionTag::forSessionId(self::SERVICE_NAME, 'the-session'), SessionTag::forSubjectWithoutSessionId(self::SERVICE_NAME, 'alice')], $logoutToken->sessionTags(self::SERVICE_NAME));
    }

    #[Test]
    public function createAcceptsTokenWithOnlySubject(): void
    {
        $logoutToken = self::createLogoutToken(['sid' => null]);

        static::assertNull($logoutToken->sessionId);
        static::assertEquals([SessionTag::forSubject(self::SERVICE_NAME, 'alice')], $logoutToken->sessionTags(self::SERVICE_NAME));
    }

    #[Test]
    public function createAcceptsTokenWithOnlySessionId(): void
    {
        $logoutToken = self::createLogoutToken(['sub' => null]);

        static::assertNull($logoutToken->subject);
        static::assertEquals([SessionTag::forSessionId(self::SERVICE_NAME, 'the-session')], $logoutToken->sessionTags(self::SERVICE_NAME));
    }

    public static function acceptedTypes(): array
    {
        return [
            'no type' => [null],
            'logout+jwt' => ['logout+jwt'],
            'media type' => ['application/logout+jwt'],
            'other case' => ['Logout+JWT'],
            'generic type of a JWT' => ['JWT'],
            'generic type in lower case' => ['jwt'],
        ];
    }

    #[Test]
    #[DataProvider('acceptedTypes')]
    public function createAcceptsTypeOfLogoutTokens(?string $type): void
    {
        static::assertSame('the-token-id', self::createLogoutToken(header: ['typ' => $type])->identifier);
    }

    #[Test]
    public function createAcceptsTimesWithinTheLeeway(): void
    {
        $logoutToken = self::createLogoutToken(['iat' => self::NOW + self::LEEWAY, 'nbf' => self::NOW + self::LEEWAY, 'exp' => self::NOW - self::LEEWAY + 1]);

        static::assertSame(self::NOW - self::LEEWAY + 1, $logoutToken->expiration->getTimestamp());
    }

    #[Test]
    public function createAcceptsTokenIssuedUpToTheMaximumAgeAgo(): void
    {
        $logoutToken = self::createLogoutToken(['iat' => self::NOW - self::MAXIMUM_AGE - self::LEEWAY]);

        static::assertSame(self::NOW - self::MAXIMUM_AGE - self::LEEWAY, $logoutToken->issuedAt->getTimestamp());
    }

    public static function invalidTokens(): array
    {
        return [
            'type of an access token' => [[], ['typ' => 'at+jwt'], LogoutTokenIsInvalid::becauseItHasAnotherType()],
            'type which is not a string' => [[], ['typ' => ['logout+jwt']], LogoutTokenIsInvalid::becauseItHasAnotherType()],
            'missing issuer' => [['iss' => null], [], LogoutTokenIsInvalid::becauseItClaimsNoIssuer()],
            'neither session id nor subject' => [['sid' => null, 'sub' => null], [], LogoutTokenIsInvalid::becauseItClaimsNeitherSessionIdNorSubject()],
            'empty session id and subject' => [['sid' => '', 'sub' => ''], [], LogoutTokenIsInvalid::becauseItClaimsNeitherSessionIdNorSubject()],
            'missing issuing date' => [['iat' => null], [], LogoutTokenIsInvalid::becauseItClaimsNoIssuingDate()],
            'issued in the future' => [['iat' => self::NOW + self::LEEWAY + 1], [], LogoutTokenIsInvalid::becauseItIsIssuedInTheFuture()],
            'issued too long ago' => [['iat' => self::NOW - self::MAXIMUM_AGE - self::LEEWAY - 1], [], LogoutTokenIsInvalid::becauseItIsIssuedTooLongAgo(self::MAXIMUM_AGE)],
            'negative issuing date' => [['iat' => -1], [], LogoutTokenIsInvalid::becauseItClaimsAnImpossibleTime('iat')],
            'expiration beyond any date' => [['exp' => 300000000000], [], LogoutTokenIsInvalid::becauseItClaimsAnImpossibleTime('exp')],
            'expiration beyond any date as string' => [['exp' => '300000000000'], [], LogoutTokenIsInvalid::becauseItClaimsAnImpossibleTime('exp')],
            'not valid since beyond any date' => [['nbf' => 300000000000], [], LogoutTokenIsInvalid::becauseItClaimsAnImpossibleTime('nbf')],
            'not valid yet' => [['nbf' => self::NOW + self::LEEWAY + 1], [], LogoutTokenIsInvalid::becauseItIsNotYetToBeUsed()],
            'missing expiration date' => [['exp' => null], [], LogoutTokenIsInvalid::becauseItClaimsNoExpirationDate()],
            'only just expired' => [['exp' => self::NOW - self::LEEWAY], [], LogoutTokenIsInvalid::becauseItIsExpired()],
            'missing identifier' => [['jti' => null], [], LogoutTokenIsInvalid::becauseItClaimsNoIdentifier()],
            'missing events' => [['events' => null], [], LogoutTokenIsInvalid::becauseItDoesNotDeclareTheNecessaryEvent()],
            'other event' => [['events' => ['http://example.com/other-event' => new stdClass()]], [], LogoutTokenIsInvalid::becauseItDoesNotDeclareTheNecessaryEvent()],
            'event which is not an object' => [['events' => [LogoutToken::EVENT => true]], [], LogoutTokenIsInvalid::becauseItDoesNotDeclareTheNecessaryEvent()],
            'nonce' => [['nonce' => 'the-nonce'], [], LogoutTokenIsInvalid::becauseItClaimsANonce()],
        ];
    }

    #[Test]
    #[DataProvider('invalidTokens')]
    public function createRejectsInvalidToken(array $claims, array $header, LogoutTokenIsInvalid $expectedException): void
    {
        $this->expectExceptionObject($expectedException);

        self::createLogoutToken($claims, $header);
    }

    private static function createLogoutToken(array $claims = [], array $header = []): LogoutToken
    {
        $defaultClaims = [
            'iss' => self::ISSUER,
            'aud' => 'the-client',
            'sub' => 'alice',
            'sid' => 'the-session',
            'iat' => self::NOW - 10,
            'exp' => self::NOW + 120,
            'jti' => 'the-token-id',
            'events' => [LogoutToken::EVENT => new stdClass()],
        ];
        $claims = array_filter(array_merge($defaultClaims, $claims), static fn (mixed $value): bool => $value !== null);
        return LogoutToken::create(IdentityToken::fromJwt(JwtFixture::createSignedJwt($claims, header: array_merge(['typ' => 'logout+jwt'], $header))), new DateTimeImmutable('@' . self::NOW), self::LEEWAY, self::MAXIMUM_AGE);
    }
}
