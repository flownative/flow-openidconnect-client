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

use Flownative\OpenIdConnect\Client\BackChannelLogout\LogoutToken;
use Flownative\OpenIdConnect\Client\BackChannelLogout\SessionTag;
use Flownative\OpenIdConnect\Client\Http\BackChannelLogoutMiddleware;
use Flownative\OpenIdConnect\Client\Tests\Unit\Fixtures\JwtFixture;
use Flownative\OpenIdConnect\Client\Tests\Unit\Fixtures\OpenIdConnectClientFixture;
use GuzzleHttp\Client as HttpClient;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Psr7\Request;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\ServerRequest;
use Neos\Cache\Backend\TransientMemoryBackend;
use Neos\Cache\Exception as CacheException;
use Neos\Cache\Frontend\VariableFrontend;
use Neos\Flow\Session\SessionManagerInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;
use stdClass;

class BackChannelLogoutMiddlewareTest extends TestCase
{
    private const string ENDPOINT = 'https://app.example.com/oidc/backchannellogout/' . OpenIdConnectClientFixture::SERVICE_NAME;

    private VariableFrontend $logoutTokenIdentifiersCache;

    protected function setUp(): void
    {
        $this->logoutTokenIdentifiersCache = new VariableFrontend('logoutTokens', new TransientMemoryBackend());
        $this->logoutTokenIdentifiersCache->initializeObject();
    }

    #[Test]
    public function processDestroysOnlySessionsOfSessionIdIfTokenNamesOne(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->once())->method('destroySessionsByTag')->with(SessionTag::forSessionId(OpenIdConnectClientFixture::SERVICE_NAME, 'the-session')->value)->willReturn(1);

        $response = $this->createMiddleware(sessionManager: $sessionManager)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
        static::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    #[Test]
    public function processDestroysSessionsOfSubjectIfTokenNamesNoSessionId(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->once())->method('destroySessionsByTag')->with(SessionTag::forSubject(OpenIdConnectClientFixture::SERVICE_NAME, 'alice')->value)->willReturn(2);

        $response = $this->createMiddleware(sessionManager: $sessionManager)->process(self::createRequest(self::createLogoutTokenJwt(['sid' => null])), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function processReadsLogoutTokenFromUnparsedBody(): void
    {
        $request = (new ServerRequest('POST', self::ENDPOINT, ['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query(['logout_token' => self::createLogoutTokenJwt()])));

        static::assertSame(200, $this->createMiddleware()->process($request, self::createNextHandler())->getStatusCode());
    }

    public static function requestsForOtherHandlers(): array
    {
        return [
            'other path' => ['https://app.example.com/some/page', []],
            'unknown service' => ['https://app.example.com/oidc/backchannellogout/unknown', []],
            'service without back-channel logout' => [self::ENDPOINT, ['backChannelLogout' => ['enabled' => false]]],
            'service without setting' => [self::ENDPOINT, null],
            'setting which is not true' => [self::ENDPOINT, ['backChannelLogout' => ['enabled' => 'yes']]],
        ];
    }

    #[Test]
    #[DataProvider('requestsForOtherHandlers')]
    public function processPassesOnRequestsForOtherHandlers(string $uri, ?array $serviceSettings): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');
        $request = (new ServerRequest('POST', $uri))->withParsedBody(['logout_token' => self::createLogoutTokenJwt()]);

        $response = $this->createMiddleware(sessionManager: $sessionManager, serviceSettings: $serviceSettings)->process($request, self::createNextHandler());

        static::assertSame(404, $response->getStatusCode());
    }

    public static function invalidRequests(): array
    {
        return [
            'GET request' => [(new ServerRequest('GET', self::ENDPOINT))],
            'no logout token' => [(new ServerRequest('POST', self::ENDPOINT))->withParsedBody([])],
            'logout token which is not a string' => [(new ServerRequest('POST', self::ENDPOINT))->withParsedBody(['logout_token' => ['a', 'b']])],
            'logout token which is no JWT' => [self::createRequest('not-a-jwt')],
            'other issuer' => [self::createRequest(self::createLogoutTokenJwt(['iss' => 'https://evil.example.com/']))],
            'other audience' => [self::createRequest(self::createLogoutTokenJwt(['aud' => 'other-client']))],
            'invalid signature' => [self::createRequest(self::createLogoutTokenJwtWithInvalidSignature())],
            'type of an access token' => [self::createRequest(self::createLogoutTokenJwt(header: ['typ' => 'at+jwt']))],
            'no event' => [self::createRequest(self::createLogoutTokenJwt(['events' => null]))],
            'neither session id nor subject' => [self::createRequest(self::createLogoutTokenJwt(['sid' => null, 'sub' => null]))],
            'nonce' => [self::createRequest(self::createLogoutTokenJwt(['nonce' => 'the-nonce']))],
            'issued in the future' => [self::createRequest(self::createLogoutTokenJwt(['iat' => time() + 3600]))],
            'expired' => [self::createRequest(self::createLogoutTokenJwt(['exp' => time() - 3600]))],
            'no identifier' => [self::createRequest(self::createLogoutTokenJwt(['jti' => null]))],
            'issued too long ago' => [self::createRequest(self::createLogoutTokenJwt(['iat' => time() - 3600]))],
            'expiration beyond any date' => [self::createRequest(self::createLogoutTokenJwt(['exp' => 300000000000]))],
            'validly signed logout token which is too long' => [self::createRequest(self::createLogoutTokenJwt(['padding' => str_repeat('a', 16384)]))],
            'body which is too long' => [new ServerRequest('POST', self::ENDPOINT, ['Content-Type' => 'application/x-www-form-urlencoded'], 'logout_token=' . str_repeat('a', 100000))],
        ];
    }

    #[Test]
    #[DataProvider('invalidRequests')]
    public function processRejectsInvalidRequestWithoutDestroyingSessions(ServerRequestInterface $request): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');

        $response = $this->createMiddleware(sessionManager: $sessionManager)->process($request, self::createNextHandler());

        static::assertSame(400, $response->getStatusCode());
        static::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        static::assertSame('invalid_request', json_decode((string)$response->getBody(), true, 512, JSON_THROW_ON_ERROR)['error']);
    }

    #[Test]
    public function processRejectsReplayedLogoutToken(): void
    {
        $logoutTokenJwt = self::createLogoutTokenJwt();
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->once())->method('destroySessionsByTag')->willReturn(1);
        $middleware = $this->createMiddleware(sessionManager: $sessionManager);

        static::assertSame(200, $middleware->process(self::createRequest($logoutTokenJwt), self::createNextHandler())->getStatusCode());
        static::assertSame(400, $middleware->process(self::createRequest($logoutTokenJwt), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processAcceptsRetryOfLogoutTokenWhoseSessionsCouldNotBeDestroyed(): void
    {
        $logoutTokenJwt = self::createLogoutTokenJwt();
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $calls = 0;
        $sessionManager->expects($this->exactly(2))->method('destroySessionsByTag')->willReturnCallback(static function () use (&$calls): int {
            if (++$calls === 1) {
                throw new RuntimeException('The session storage is not available');
            }
            return 1;
        });
        $middleware = $this->createMiddleware(sessionManager: $sessionManager);

        try {
            $middleware->process(self::createRequest($logoutTokenJwt), self::createNextHandler());
            static::fail('The failure to destroy the sessions was not passed on');
        } catch (RuntimeException) {
        }
        static::assertSame(200, $middleware->process(self::createRequest($logoutTokenJwt), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processAcceptsTheSameTokenIdentifierForAnotherService(): void
    {
        $enabled = ['backChannelLogout' => ['enabled' => true]];
        $middleware = $this->createMiddleware();
        OpenIdConnectClientFixture::inject($middleware, 'serviceSettings', [OpenIdConnectClientFixture::SERVICE_NAME => $enabled, 'other-service' => $enabled]);
        $logoutTokenJwt = self::createLogoutTokenJwt();

        static::assertSame(200, $middleware->process(self::createRequest($logoutTokenJwt), self::createNextHandler())->getStatusCode());
        $requestForOtherService = (new ServerRequest('POST', 'https://app.example.com/oidc/backchannellogout/other-service'))->withParsedBody(['logout_token' => $logoutTokenJwt]);
        static::assertSame(200, $middleware->process($requestForOtherService, self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processExpectsConfiguredIssuerOfLogoutTokensAndDestroysSessionsOfLoginWithClientIssuer(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->once())->method('destroySessionsByTag')->with(SessionTag::forSessionId(OpenIdConnectClientFixture::SERVICE_NAME, 'the-session')->value)->willReturn(1);
        $middleware = $this->createMiddleware(sessionManager: $sessionManager, serviceSettings: ['backChannelLogout' => ['enabled' => true, 'issuer' => 'https://logout.example.com']]);

        static::assertSame(200, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['iss' => 'https://logout.example.com'])), self::createNextHandler())->getStatusCode());
        static::assertSame(400, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['jti' => 'another-token-id'])), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processDestroysLoginsOfSubjectWithoutSessionIdIfNoSessionCarriesTheSessionId(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $destroyedTags = [];
        $sessionManager->expects($this->exactly(2))->method('destroySessionsByTag')->willReturnCallback(static function (string $tag) use (&$destroyedTags): int {
            $destroyedTags[] = $tag;
            return count($destroyedTags) === 1 ? 0 : 1;
        });

        $response = $this->createMiddleware(sessionManager: $sessionManager)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
        static::assertSame([SessionTag::forSessionId(OpenIdConnectClientFixture::SERVICE_NAME, 'the-session')->value, SessionTag::forSubjectWithoutSessionId(OpenIdConnectClientFixture::SERVICE_NAME, 'alice')->value], $destroyedTags);
    }

    #[Test]
    public function processAcceptsOlderLogoutTokenWithinConfiguredMaximumAge(): void
    {
        $middleware = $this->createMiddleware(serviceSettings: ['backChannelLogout' => ['enabled' => true, 'maximumTokenAge' => 7200]]);

        static::assertSame(200, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['iat' => time() - 3600])), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processRejectsValidlySignedLogoutTokenWhichIsTooLong(): void
    {
        $response = $this->createMiddleware()->process(self::createRequest(self::createLogoutTokenJwt(['padding' => str_repeat('a', 16384)])), self::createNextHandler());

        static::assertSame('the logout token is too long', json_decode((string)$response->getBody(), true, 512, JSON_THROW_ON_ERROR)['error_description']);
    }

    #[Test]
    public function processAcceptsConfiguredMaximumAgeFromEnvironmentVariable(): void
    {
        $middleware = $this->createMiddleware(serviceSettings: ['backChannelLogout' => ['enabled' => true, 'maximumTokenAge' => '7200']]);

        static::assertSame(200, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['iat' => time() - 3600])), self::createNextHandler())->getStatusCode());
    }

    public static function invalidMaximumTokenAges(): array
    {
        return [
            'zero' => [0],
            'negative number' => [-300],
            'string which is no number' => ['five minutes'],
            'string of a negative number' => ['-300'],
            'string of a decimal number' => ['300.5'],
            'decimal number' => [300.5],
        ];
    }

    #[Test]
    #[DataProvider('invalidMaximumTokenAges')]
    public function processRefusesInvalidMaximumTokenAge(mixed $maximumTokenAge): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('error')->with(static::stringContains('"backChannelLogout.maximumTokenAge" must be a positive number of seconds'));
        $middleware = $this->createMiddleware(sessionManager: $sessionManager, serviceSettings: ['backChannelLogout' => ['enabled' => true, 'maximumTokenAge' => $maximumTokenAge]], logger: $logger);

        static::assertSame(500, $middleware->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processRemembersLogoutTokenUntilItExpiresAndTheLeewayHasPassed(): void
    {
        $lifetime = null;
        $cache = $this->createStub(VariableFrontend::class);
        $cache->method('has')->willReturn(false);
        $cache->method('set')->willReturnCallback(static function (string $entryIdentifier, mixed $variable, array $tags = [], ?int $lifetimeOfEntry = null) use (&$lifetime): void {
            $lifetime = $lifetimeOfEntry;
        });
        $this->logoutTokenIdentifiersCache = $cache;

        $this->createMiddleware()->process(self::createRequest(self::createLogoutTokenJwt(['exp' => time() + 120])), self::createNextHandler());

        static::assertGreaterThanOrEqual(178, $lifetime);
        static::assertLessThanOrEqual(180, $lifetime);
    }

    #[Test]
    public function processAsksToRetryIfReceivedLogoutTokensCannotBeLookedUp(): void
    {
        $cache = $this->createStub(VariableFrontend::class);
        $cache->method('has')->willThrowException(new RuntimeException('Connection to Redis refused'));
        $this->logoutTokenIdentifiersCache = $cache;
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');

        $response = $this->createMiddleware(sessionManager: $sessionManager)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(503, $response->getStatusCode());
        static::assertSame('60', $response->getHeaderLine('Retry-After'));
    }

    #[Test]
    public function processLogsErrorIfLogoutTokenCannotBeRememberedBecauseTheBackendIsUnavailable(): void
    {
        $cache = $this->createStub(VariableFrontend::class);
        $cache->method('has')->willReturn(false);
        $cache->method('set')->willThrowException(new RuntimeException('Connection to Redis refused'));
        $this->logoutTokenIdentifiersCache = $cache;
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('error')->with(static::stringContains('Could not remember a logout token'));

        $response = $this->createMiddleware(logger: $logger)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function processRefusesClientIssuerWithPlaceholder(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');
        $middleware = $this->createMiddleware(sessionManager: $sessionManager, clientIssuer: 'https://id.example.com/{tenantid}/');

        static::assertSame(500, $middleware->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processLogsErrorIfLogoutTokenCannotBeRemembered(): void
    {
        $cache = $this->createStub(VariableFrontend::class);
        $cache->method('has')->willReturn(false);
        $cache->method('set')->willThrowException(new CacheException('The cache is full'));
        $this->logoutTokenIdentifiersCache = $cache;
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('error')->with(static::stringContains('Could not remember a logout token'));

        $response = $this->createMiddleware(logger: $logger)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function processRefusesConfiguredIssuerWithPlaceholder(): void
    {
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');
        $middleware = $this->createMiddleware(sessionManager: $sessionManager, serviceSettings: ['backChannelLogout' => ['enabled' => true, 'issuer' => 'https://logout.example.com/{tenantid}']]);

        static::assertSame(500, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['iss' => 'https://logout.example.com/{tenantid}'])), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processLogsNoticeIfLogoutTokenMatchesNoSession(): void
    {
        $sessionManager = $this->createStub(SessionManagerInterface::class);
        $sessionManager->method('destroySessionsByTag')->willReturn(0);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('notice')->with(static::logicalAnd(static::stringContains('matched no session by its subject'), static::logicalNot(static::stringContains('alice'))));

        $response = $this->createMiddleware(sessionManager: $sessionManager, logger: $logger)->process(self::createRequest(self::createLogoutTokenJwt(['sid' => null])), self::createNextHandler());

        static::assertSame(200, $response->getStatusCode());
    }

    #[Test]
    public function processAcceptsAnotherLogoutTokenOfTheSameLogin(): void
    {
        $middleware = $this->createMiddleware();

        static::assertSame(200, $middleware->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler())->getStatusCode());
        static::assertSame(200, $middleware->process(self::createRequest(self::createLogoutTokenJwt(['jti' => 'another-token-id'])), self::createNextHandler())->getStatusCode());
    }

    #[Test]
    public function processAsksToRetryIfKeySetCannotBeRetrieved(): void
    {
        $httpClient = $this->createStub(HttpClient::class);
        $httpClient->method('request')->willThrowException(new ConnectException('Connection refused', new Request('GET', OpenIdConnectClientFixture::JWKS_URI)));
        $sessionManager = $this->createMock(SessionManagerInterface::class);
        $sessionManager->expects($this->never())->method('destroySessionsByTag');

        $response = $this->createMiddleware(sessionManager: $sessionManager, jwks: [], httpClient: $httpClient)->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());

        static::assertSame(503, $response->getStatusCode());
        static::assertSame('60', $response->getHeaderLine('Retry-After'));
    }

    #[Test]
    public function processLogsRepeatedFailureToRetrieveKeySetOnlyAsNotice(): void
    {
        $httpClient = $this->createMock(HttpClient::class);
        $httpClient->expects($this->once())->method('request')->willThrowException(new ConnectException('Connection refused', new Request('GET', OpenIdConnectClientFixture::JWKS_URI)));
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects($this->once())->method('error')->with(static::stringContains('Connection refused'));
        $logger->expects($this->once())->method('notice')->with(static::stringContains('failed less than'));
        $middleware = $this->createMiddleware(jwks: [], httpClient: $httpClient, logger: $logger);

        $firstResponse = $middleware->process(self::createRequest(self::createLogoutTokenJwt()), self::createNextHandler());
        $secondResponse = $middleware->process(self::createRequest(self::createLogoutTokenJwt(['jti' => 'another-token'])), self::createNextHandler());

        static::assertSame(503, $firstResponse->getStatusCode());
        static::assertSame(503, $secondResponse->getStatusCode());
    }

    private function createMiddleware(?SessionManagerInterface $sessionManager = null, ?array $serviceSettings = ['backChannelLogout' => ['enabled' => true]], ?array $jwks = null, ?HttpClient $httpClient = null, ?LoggerInterface $logger = null, ?string $clientIssuer = null): BackChannelLogoutMiddleware
    {
        $client = OpenIdConnectClientFixture::createClient($this->createStub(OAuthClient::class), OpenIdConnectClientFixture::createHashService(), $this->createStub(LoggerInterface::class), $jwks ?? JwtFixture::createJwks(), $httpClient, $clientIssuer === null ? [] : ['issuer' => $clientIssuer]);
        $clientFactory = $this->createStub(OpenIdConnectClientFactory::class);
        $clientFactory->method('create')->willReturn($client);

        $middleware = new BackChannelLogoutMiddleware();
        OpenIdConnectClientFixture::inject($middleware, 'serviceSettings', $serviceSettings === null ? [] : [OpenIdConnectClientFixture::SERVICE_NAME => $serviceSettings]);
        OpenIdConnectClientFixture::inject($middleware, 'sessionManager', $sessionManager ?? $this->createStub(SessionManagerInterface::class));
        OpenIdConnectClientFixture::inject($middleware, 'openIdConnectClientFactory', $clientFactory);
        OpenIdConnectClientFixture::inject($middleware, 'identityTokenValidator', new IdentityTokenValidator());
        OpenIdConnectClientFixture::inject($middleware, 'logger', $logger ?? $this->createStub(LoggerInterface::class));
        OpenIdConnectClientFixture::inject($middleware, 'logoutTokenIdentifiersCache', $this->logoutTokenIdentifiersCache);
        return $middleware;
    }

    private static function createRequest(string $logoutTokenJwt): ServerRequestInterface
    {
        return (new ServerRequest('POST', self::ENDPOINT))->withParsedBody(['logout_token' => $logoutTokenJwt]);
    }

    private static function createLogoutTokenJwt(array $claims = [], array $header = []): string
    {
        $defaultClaims = [
            'iss' => OpenIdConnectClientFixture::ISSUER,
            'aud' => OpenIdConnectClientFixture::CLIENT_ID,
            'sub' => 'alice',
            'sid' => 'the-session',
            'iat' => time(),
            'exp' => time() + 120,
            'jti' => 'the-token-id',
            'events' => [LogoutToken::EVENT => new stdClass()],
        ];
        $claims = array_filter(array_merge($defaultClaims, $claims), static fn (mixed $value): bool => $value !== null);
        return JwtFixture::createSignedJwt($claims, header: array_merge(['typ' => 'logout+jwt'], $header));
    }

    private static function createLogoutTokenJwtWithInvalidSignature(): string
    {
        [$header, , $signature] = explode('.', self::createLogoutTokenJwt());
        [, $forgedClaims] = explode('.', self::createLogoutTokenJwt(['sub' => 'mallory']));
        return $header . '.' . $forgedClaims . '.' . $signature;
    }

    private static function createNextHandler(): RequestHandlerInterface
    {
        return new class implements RequestHandlerInterface {
            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return new Response(404);
            }
        };
    }
}
