<?php
declare(strict_types=1);
namespace Flownative\OpenIdConnect\Client\Http;

use DateTimeImmutable;
use Flownative\OpenIdConnect\Client\BackChannelLogout\LogoutToken;
use Flownative\OpenIdConnect\Client\ConfigurationException;
use Flownative\OpenIdConnect\Client\ConnectionException;
use Flownative\OpenIdConnect\Client\IdentityToken;
use Flownative\OpenIdConnect\Client\IdentityTokenRejectedException;
use Flownative\OpenIdConnect\Client\IdentityTokenRequirements;
use Flownative\OpenIdConnect\Client\IdentityTokenValidator;
use Flownative\OpenIdConnect\Client\OpenIdConnectClientFactory;
use Flownative\OpenIdConnect\Client\ServiceException;
use GuzzleHttp\Psr7\Response;
use GuzzleHttp\Psr7\Utils;
use InvalidArgumentException;
use Neos\Cache\Exception as CacheException;
use Neos\Cache\Frontend\VariableFrontend;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Log\Utility\LogEnvironment;
use Neos\Flow\Session\SessionManagerInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;

/**
 * Receives logout tokens from the identity provider and destroys the sessions of the logins they name
 *
 * Only services whose setting "backChannelLogout.enabled" is true have an endpoint; requests for other services pass through.
 *
 * @see https://openid.net/specs/openid-connect-backchannel-1_0.html
 */
final class BackChannelLogoutMiddleware implements MiddlewareInterface
{
    public const string URI_PATH_PREFIX = '/oidc/backchannellogout/';

    /**
     * Seconds which compensate for clock differences between the identity provider and this application
     */
    private const int LEEWAY = 60;

    /**
     * Seconds after its issuing time until which a logout token is accepted, unless "backChannelLogout.maximumTokenAge" is set
     */
    private const int DEFAULT_MAXIMUM_TOKEN_AGE = 300;

    /**
     * Logout tokens are far shorter; a longer one is rejected before it is decoded
     */
    private const int MAXIMUM_LOGOUT_TOKEN_LENGTH = 16384;

    /**
     * Code of the exception which says that the key set is not requested again yet, because its last request failed
     */
    private const int RECENTLY_FAILED_KEY_SET_REQUEST_CODE = 1796638538;

    #[Flow\InjectConfiguration(path: 'services')]
    protected array $serviceSettings = [];

    #[Flow\Inject]
    protected SessionManagerInterface $sessionManager;

    #[Flow\Inject]
    protected OpenIdConnectClientFactory $openIdConnectClientFactory;

    #[Flow\Inject]
    protected IdentityTokenValidator $identityTokenValidator;

    /**
     * Not lazy, because a named injection would otherwise receive a dependency proxy which does not match the type.
     */
    #[Flow\Inject(name: 'Neos.Flow:SecurityLogger', lazy: false)]
    protected ?LoggerInterface $logger = null;

    /**
     * Identifiers of the logout tokens received so far, so that a token can't be replayed
     *
     * @var VariableFrontend
     */
    protected $logoutTokenIdentifiersCache;

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $path = $request->getUri()->getPath();
        if (!str_starts_with($path, self::URI_PATH_PREFIX)) {
            return $handler->handle($request);
        }
        $serviceName = substr($path, strlen(self::URI_PATH_PREFIX));
        if (($this->serviceSettings[$serviceName]['backChannelLogout']['enabled'] ?? false) !== true) {
            return $handler->handle($request);
        }

        if ($request->getMethod() !== 'POST') {
            return self::createErrorResponse('the request must use the method POST');
        }
        $logoutTokenJwt = self::extractLogoutTokenJwt($request);
        if ($logoutTokenJwt === null) {
            return self::createErrorResponse('the request contains no logout token');
        }
        if (strlen($logoutTokenJwt) > self::MAXIMUM_LOGOUT_TOKEN_LENGTH) {
            return self::createErrorResponse('the logout token is too long');
        }

        try {
            $logoutToken = $this->validateLogoutToken($serviceName, IdentityToken::fromJwt($logoutTokenJwt));
            $cacheEntryIdentifier = self::cacheEntryIdentifier($serviceName, $logoutToken);
            if ($this->wasReceivedBefore($cacheEntryIdentifier)) {
                throw new IdentityTokenRejectedException('it was received before', 1796480844);
            }
        } catch (InvalidArgumentException|IdentityTokenRejectedException $exception) {
            $this->logger?->notice(sprintf('OpenID Connect: Rejected a logout token for service "%s", because %s', $serviceName, $exception->getMessage()), LogEnvironment::fromMethodName(__METHOD__));
            return self::createErrorResponse('the logout token is invalid');
        } catch (ConfigurationException $exception) {
            $this->logger?->error(sprintf('OpenID Connect: Could not process a logout token for service "%s": %s', $serviceName, $exception->getMessage()), LogEnvironment::fromMethodName(__METHOD__));
            return (new Response(500))->withHeader('Cache-Control', 'no-store');
        } catch (ConnectionException|ServiceException|CacheException $exception) {
            $message = sprintf('OpenID Connect: Could not verify a logout token for service "%s": %s', $serviceName, $exception->getMessage());
            // The failed request itself was logged as an error already; any token can trigger the repetition, so it must not flood the log
            if ($exception instanceof ConnectionException && $exception->getCode() === self::RECENTLY_FAILED_KEY_SET_REQUEST_CODE) {
                $this->logger?->notice($message, LogEnvironment::fromMethodName(__METHOD__));
            } else {
                $this->logger?->error($message, LogEnvironment::fromMethodName(__METHOD__));
            }
            return (new Response(503))->withHeader('Cache-Control', 'no-store')->withHeader('Retry-After', '60');
        }

        $destroyedSessions = 0;
        foreach ($logoutToken->sessionTags($serviceName) as $sessionTag) {
            $destroyedSessions = $this->sessionManager->destroySessionsByTag($sessionTag->value, 'OpenID Connect back-channel logout');
            if ($destroyedSessions > 0) {
                break;
            }
        }
        if ($destroyedSessions === 0) {
            $this->logger?->notice(sprintf('OpenID Connect: A logout token of service "%s" matched no session by its %s', $serviceName, $logoutToken->sessionId !== null ? 'session id' : 'subject'), LogEnvironment::fromMethodName(__METHOD__));
        } else {
            $this->logger?->info(sprintf('OpenID Connect: Destroyed %d sessions for a logout token of service "%s"', $destroyedSessions, $serviceName), LogEnvironment::fromMethodName(__METHOD__));
        }

        // Remembered only now, so that the identity provider can retry a logout whose sessions could not be destroyed
        try {
            $this->rememberLogoutToken($cacheEntryIdentifier, $logoutToken);
        } catch (CacheException|RuntimeException $exception) {
            $this->logger?->error(sprintf('OpenID Connect: Could not remember a logout token of service "%s", so it could be replayed until it expires: %s', $serviceName, $exception->getMessage()), LogEnvironment::fromMethodName(__METHOD__));
        }

        return (new Response(200))->withHeader('Cache-Control', 'no-store');
    }

    /**
     * The logout token must be issued for the client of the service, by its issuer or the one of "backChannelLogout.issuer", and recently
     *
     * @throws IdentityTokenRejectedException
     * @throws ConfigurationException
     * @throws ConnectionException
     * @throws ServiceException
     * @throws CacheException
     */
    private function validateLogoutToken(string $serviceName, IdentityToken $logoutToken): LogoutToken
    {
        $client = $this->openIdConnectClientFactory->create($serviceName);
        $clientOptions = $client->getOptions();
        $backChannelLogoutSettings = $this->serviceSettings[$serviceName]['backChannelLogout'];
        $issuer = $backChannelLogoutSettings['issuer'] ?? $clientOptions['issuer'] ?? '';
        $maximumTokenAge = self::maximumTokenAge($backChannelLogoutSettings['maximumTokenAge'] ?? self::DEFAULT_MAXIMUM_TOKEN_AGE);
        try {
            // A placeholder would be filled from the token itself and so accept any tenant
            if (is_string($issuer) && str_contains($issuer, '{')) {
                throw new InvalidArgumentException(sprintf('the issuer "%s" must not contain a placeholder for back-channel logout; set a literal "backChannelLogout.issuer"', $issuer), 1796480846);
            }
            $requirements = new IdentityTokenRequirements(
                issuers: [$issuer],
                audiences: [$clientOptions['clientId'] ?? ''],
                authorizedParty: null,
                leeway: self::LEEWAY,
            );
        } catch (InvalidArgumentException $exception) {
            throw new ConfigurationException(sprintf('The service needs an issuer and a client id: %s', $exception->getMessage()), 1796480845, $exception);
        }
        return $this->identityTokenValidator->validateLogoutToken($logoutToken, $client, $requirements, $maximumTokenAge);
    }

    /**
     * @throws CacheException
     */
    private function wasReceivedBefore(string $cacheEntryIdentifier): bool
    {
        try {
            return $this->logoutTokenIdentifiersCache->has($cacheEntryIdentifier);
        } catch (RuntimeException $exception) {
            // Backends such as Redis throw this while their server is unavailable
            throw new CacheException(sprintf('Could not look up the identifier of the logout token: %s', $exception->getMessage()), 1796639664, $exception);
        }
    }

    /**
     * Remembers the identifier of the logout token until it expires
     *
     * @throws CacheException
     */
    private function rememberLogoutToken(string $cacheEntryIdentifier, LogoutToken $logoutToken): void
    {
        $lifetime = max(1, $logoutToken->expiration->getTimestamp() - (new DateTimeImmutable())->getTimestamp() + self::LEEWAY);
        $this->logoutTokenIdentifiersCache->set($cacheEntryIdentifier, true, [], $lifetime);
    }

    /**
     * Accepts a string of digits too, because a value from an environment variable is always a string
     *
     * @throws ConfigurationException
     */
    private static function maximumTokenAge(mixed $value): int
    {
        if (is_string($value) && ctype_digit($value)) {
            $value = (int)$value;
        }
        if (!is_int($value) || $value <= 0) {
            throw new ConfigurationException(sprintf('The setting "backChannelLogout.maximumTokenAge" must be a positive number of seconds, but it is %s', is_scalar($value) ? var_export($value, true) : get_debug_type($value)), 1796638401);
        }
        return $value;
    }

    private static function cacheEntryIdentifier(string $serviceName, LogoutToken $logoutToken): string
    {
        return hash('sha256', $serviceName . "\0" . $logoutToken->issuer . "\0" . $logoutToken->identifier);
    }

    private static function extractLogoutTokenJwt(ServerRequestInterface $request): ?string
    {
        $fields = $request->getParsedBody();
        if (!is_array($fields)) {
            $body = $request->getBody();
            if ($body->isSeekable()) {
                $body->rewind();
            }
            // Cut off, so that a huge body isn't parsed; a token cut off this way is still longer than accepted
            parse_str(Utils::copyToString($body, self::MAXIMUM_LOGOUT_TOKEN_LENGTH + 1024), $fields);
        }
        $logoutTokenJwt = $fields['logout_token'] ?? null;
        return is_string($logoutTokenJwt) && $logoutTokenJwt !== '' ? $logoutTokenJwt : null;
    }

    /**
     * @see https://openid.net/specs/openid-connect-backchannel-1_0.html#BCResponse
     */
    private static function createErrorResponse(string $description): ResponseInterface
    {
        return (new Response(400))
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Content-Type', 'application/json')
            ->withBody(Utils::streamFor(json_encode(['error' => 'invalid_request', 'error_description' => $description], JSON_THROW_ON_ERROR)));
    }
}
