<?php
declare(strict_types=1);

namespace Flownative\OpenIdConnect\Client;

use Doctrine\ORM\Exception\ORMException;
use Doctrine\ORM\OptimisticLockException;
use Exception;
use Flownative\OAuth2\Client\Authorization;
use Flownative\OAuth2\Client\OAuthClientException;
use Flownative\OAuth2\Client\StateSigner;
use Flownative\OAuth2\Client\UnknownAuthorizationHandleException;
use Flownative\OpenIdConnect\Client\Authentication\Nonce;
use Flownative\OpenIdConnect\Client\Authentication\OpenIdConnectToken;
use Flownative\OpenIdConnect\Client\Authentication\TokenArguments;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Psr7\Query;
use GuzzleHttp\Psr7\Uri;
use InvalidArgumentException;
use JsonException;
use League\OAuth2\Client\Provider\Exception\IdentityProviderException;
use League\OAuth2\Client\Token\AccessToken;
use Neos\Cache\Exception as CacheException;
use Neos\Cache\Frontend\VariableFrontend;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Log\Utility\LogEnvironment;
use Neos\Flow\ObjectManagement\ObjectManagerInterface;
use Neos\Flow\Security\Cryptography\HashService;
use Neos\Utility\Arrays;
use Psr\Http\Message\UriInterface;
use Psr\Log\LoggerInterface;
use RuntimeException;
use SodiumException;

final class OpenIdConnectClient
{
    /**
     * Parameters of the authorization request which this client or the OAuth client set themselves
     */
    public const array RESERVED_AUTHORIZATION_PARAMETER_NAMES = ['nonce', 'client_id', 'client_secret', 'redirect_uri', 'response_type', 'response_mode', 'scope', 'state', 'code_challenge', 'code_challenge_method', 'request', 'request_uri'];

    private const array DEFAULT_OPTIONS = [
        'issuer' => '',
        'clientId' => '',
        'clientSecret' => '',
        'authorizationEndpoint' => '',
        'tokenEndpoint' => '',
        'userInfoEndpoint' => '',
        'jwksUri' => '',
        'scopesSupported' => '',
        'endSessionEndpoint' => ''
    ];

    private const array DISCOVERY_OPTIONS_MAPPING = [
        'issuer' => 'issuer',
        'authorization_endpoint' => 'authorizationEndpoint',
        'token_endpoint' => 'tokenEndpoint',
        'userinfo_endpoint' => 'userInfoEndpoint',
        'jwks_uri' => 'jwksUri',
        'scopes_supported' => 'scopesSupported',
        'end_session_endpoint' => 'endSessionEndpoint'
    ];

    private const int ACCESS_TOKEN_RENEWAL_MARGIN = 30; # seconds before expiration

    private const int MINIMUM_JWKS_RELOAD_INTERVAL = 60; # seconds

    private const int FAILED_JWKS_RETRY_INTERVAL = 10; # seconds

    private const int EMPTY_JWKS_LIFETIME = 60; # seconds

    /**
     * Service name which identifies the configuration of this OpenID Connect Client instance
     */
    private string $serviceName;

    private array $options = [];

    private OAuthClient $oAuthClient;

    private ?StateSigner $stateSigner = null;

    #[Flow\InjectConfiguration]
    protected array $settings;

    protected ?ClientInterface $httpClient = null;

    #[Flow\InjectConfiguration(path: 'middleware')]
    protected array $middlewareSettings = [];

    /**
     * Not lazy, because a named injection would otherwise receive a dependency proxy which does not match the type.
     */
    #[Flow\Inject(name: 'Neos.Flow:SecurityLogger', lazy: false)]
    protected ?LoggerInterface $logger = null;

    #[Flow\Inject]
    protected HashService $hashService;

    #[Flow\Inject]
    protected HttpClientFactoryInterface $httpClientFactory;

    #[Flow\Inject]
    protected ObjectManagerInterface $objectManager;

    /**
     * Not typed, because Flow injects the caches configured in Objects.yaml lazily and the dependency proxy would not match the type.
     *
     * @var VariableFrontend
     */
    protected $discoveryCache;

    /**
     * @var VariableFrontend
     */
    protected $jwksCache;

    public function __construct(string $serviceName)
    {
        $this->serviceName = $serviceName;
    }

    /**
     * Prepare options and run auto-discovery, if configured
     *
     * @throws ConnectionException
     * @throws ConfigurationException
     * @throws CacheException
     */
    public function initializeObject(): void
    {
        if (!isset($this->settings['services'][$this->serviceName])) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: No configuration found for service "%s".', $this->serviceName), 1554914085);
        }
        if (!isset($this->settings['services'][$this->serviceName]['options'])) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: Missing options in configuration for service "%s".', $this->serviceName), 1554914112);
        }
        if (!is_array($this->settings['services'][$this->serviceName]['options'])) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: Invalid configuration for service "%s", options must be an array.', $this->serviceName), 1554914157);
        }
        $this->options = Arrays::arrayMergeRecursiveOverrule(self::DEFAULT_OPTIONS, $this->settings['services'][$this->serviceName]['options']);
        if (isset($this->options['discoveryUri'])) {
            $this->amendOptionsWithDiscovery($this->options['discoveryUri']);
        }
        if (empty($this->options['jwksUri'])) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: Option "discoveryUri" or "jwksUri" has to be configured for service "%s".', $this->serviceName), 1554968498);
        }
        $endSessionEndpoint = $this->options['endSessionEndpoint'];
        if ($endSessionEndpoint !== '' && !self::isAbsoluteHttpUri($endSessionEndpoint)) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The end session endpoint of service "%s" is not an absolute URI.', $this->serviceName), 1791540876);
        }
        if ($this->getRedirectUri() !== null && !self::isAbsoluteHttpUri($this->options['redirectUri'])) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The redirect URI of service "%s" is not an absolute URI.', $this->serviceName), 1793956456);
        }
        // The relay receives the code, which must not travel in clear outside of development without HTTPS
        if ($this->getRedirectUri() !== null && parse_url($this->options['redirectUri'], PHP_URL_SCHEME) !== 'https' && CookieSettings::fromMiddlewareSettings($this->middlewareSettings)->secure) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The redirect URI of service "%s" must use HTTPS, unless the login cookies are not secure.', $this->serviceName), 1793957289);
        }
        if (isset($this->options['stateSigning']) && !self::isUnsetStateSigning($this->options['stateSigning'])) {
            $this->stateSigner = $this->createStateSigner($this->options['stateSigning']);
        }

        $this->oAuthClient = new OAuthClient($this->serviceName);
        $this->oAuthClient->setOpenIdConnectClient($this);
    }

    public function getOptions(): array
    {
        return $this->options;
    }

    /**
     * Returns the configured redirect URI of a relay, or null for the finish authorization URI of the current host
     */
    public function getRedirectUri(): ?string
    {
        $redirectUri = $this->options['redirectUri'] ?? '';
        return self::isUnsetRedirectUri($redirectUri) ? null : $redirectUri;
    }

    /**
     * Returns the signer which names the current host in the state, so that a relay can forward the return, or null for a random state
     */
    public function getStateSigner(): ?StateSigner
    {
        if ($this->stateSigner === null && $this->getRedirectUri() !== null && self::isUnsetStateSigning($this->options['stateSigning'] ?? null)) {
            $this->logger?->error(sprintf('OpenID Connect Client: The redirect URI of service "%s" is set, but "keyId" and "secretKey" of "stateSigning" are empty, so no state is signed and a relay can\'t forward the return.', $this->serviceName), LogEnvironment::fromMethodName(__METHOD__));
        }
        return $this->stateSigner;
    }

    /**
     * Returns the address to send the browser to, so that the user signs out at the identity provider as well
     *
     * The endpoint comes from the discovery document, or from the option "endSessionEndpoint" if the identity provider doesn't publish
     * one. Returns null if neither exists; the application then only ends its own login. The post logout redirect URI must be registered
     * for the client at the identity provider.
     *
     * @see https://openid.net/specs/openid-connect-rpinitiated-1_0.html
     */
    public function buildEndSessionUri(?IdentityToken $identityTokenHint = null, ?UriInterface $postLogoutRedirectUri = null, ?string $state = null): ?UriInterface
    {
        $endSessionEndpoint = $this->options['endSessionEndpoint'];
        if (!is_string($endSessionEndpoint) || $endSessionEndpoint === '') {
            return null;
        }
        $endSessionUri = new Uri($endSessionEndpoint);
        $queryParameters = Query::parse($endSessionUri->getQuery());
        $queryParameters['client_id'] = $this->options['clientId'];
        if ($identityTokenHint !== null) {
            $queryParameters['id_token_hint'] = $identityTokenHint->asJwt();
        }
        if ($postLogoutRedirectUri !== null) {
            $queryParameters['post_logout_redirect_uri'] = (string)$postLogoutRedirectUri;
        }
        if ($state !== null) {
            $queryParameters['state'] = $state;
        }
        return $endSessionUri->withQuery(Query::build($queryParameters));
    }

    /**
     * Returns an access token of the Client Credentials Grant for this service, with the client id and secret of its configuration
     *
     * Additional parameters, for example the audience of an API, are taken from the option "additionalParameters" of the service; the
     * given ones take precedence. The token is cached and renewed shortly before it expires, see getAccessToken().
     *
     * @param string $scope Identifiers separated by space. With an empty scope, the identity provider uses its default scope
     * @param array $additionalParameters Parameters for the token request, for example ['audience' => 'https://www.example.com/api/v1']
     * @throws AuthenticationException
     * @throws ConfigurationException
     * @throws ConnectionException
     * @throws IdentityProviderException
     * @throws GuzzleException
     * @throws SodiumException
     */
    public function getClientCredentialsAccessToken(string $scope = '', array $additionalParameters = []): AccessToken
    {
        $clientId = $this->options['clientId'];
        $clientSecret = $this->options['clientSecret'];
        if (!is_string($clientId) || $clientId === '' || !is_string($clientSecret) || $clientSecret === '') {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The service "%s" needs a "clientId" and a "clientSecret" for the Client Credentials Grant.', $this->serviceName), 1791540881);
        }
        $configuredParameters = $this->options['additionalParameters'] ?? [];
        return $this->getAccessToken($this->serviceName, $clientId, $clientSecret, $scope, array_merge(is_array($configuredParameters) ? $configuredParameters : [], $additionalParameters));
    }

    /**
     * Returns an OAuth access token of the Client Credentials Flow for machine-to-machine applications
     *
     * This method will check if an access token already exists (stored in an Authorization record), and
     * requests one via OAuth if it doesn't or if it expires soon. The authorization id which leads to the
     * Authorization record is deterministic and derived from the service name, client id, scope and
     * additional parameters.
     *
     * @deprecated Use getClientCredentialsAccessToken(), which takes the service name, client id and secret of this client
     * @param string $serviceName The service name used in the OAuth configuration
     * @param string $scope The authorization scope. Must be identifiers separated by space. With an empty scope, the identity provider uses its default scope
     * @param array $additionalParameters Additional parameters to provide in the request body while requesting the token. For example ['audience' => 'https://www.example.com/api/v1']
     * @throws AuthenticationException
     * @throws ConnectionException
     * @throws IdentityProviderException
     * @throws GuzzleException
     * @throws SodiumException
     */
    public function getAccessToken(string $serviceName, string $clientId, string $clientSecret, string $scope, array $additionalParameters = []): AccessToken
    {
        $accessToken = null;
        $authorizationId = Authorization::generateAuthorizationIdForClientCredentialsGrant($serviceName, $clientId, $scope, $additionalParameters);
        $authorization = $this->getAuthorization($authorizationId);

        if ($authorization !== null) {
            $accessToken = $authorization->getAccessToken();
            if ($accessToken === null) {
                $this->logger?->warning(sprintf('OpenID Connect Client: Authorization %s for service "%s", clientId "%s" contained no token', $authorizationId, $serviceName, $clientId), LogEnvironment::fromMethodName(__METHOD__));
            } elseif ($this->expiresSoon($authorization, $accessToken)) {
                $this->logger?->info(sprintf('OpenID Connect Client: Access token contained in authorization %s for service "%s", clientId "%s" has expired or expires soon', $authorizationId, $serviceName, $clientId), LogEnvironment::fromMethodName(__METHOD__));
            }
        }

        if ($authorization === null || $accessToken === null || $this->expiresSoon($authorization, $accessToken)) {
            $this->logger?->info(sprintf('OpenID Connect Client: Requesting new access token for service %s using client id %s %s', $serviceName, $clientId, ($scope ? 'requesting scope "' . $scope . '"' : 'requesting no scope')), LogEnvironment::fromMethodName(__METHOD__));

            $this->oAuthClient->requestAccessToken($serviceName, $clientId, $clientSecret, $scope, $additionalParameters);
            $authorization = $this->getAuthorization($authorizationId);
            if ($authorization === null) {
                throw new ConnectionException(sprintf('OpenID Connect Client: Failed retrieving access token for service "%s", clientId "%s": No authorization found for id %s', $serviceName, $clientId, $authorizationId));
            }

            $accessToken = $authorization->getAccessToken();
            if ($accessToken === null) {
                throw new AuthenticationException(sprintf('OpenID Connect Client: Failed retrieving access token for service "%s", clientId "%s": Authorization %s contains no token', $serviceName, $clientId, $authorizationId));
            }
        } else {
            $this->logger?->debug(sprintf('OpenID Connect Client: Using existing access token for service %s using client id %s %s', $serviceName, $clientId, ($scope ? 'with scope "' . $scope . '"' : 'without a scope')), LogEnvironment::fromMethodName(__METHOD__));
        }

        return $accessToken;
    }

    /**
     * Start authorization via OAuth, with the Authorization Code Flow, using an OpenID Connect scope
     *
     * This method is an interactive authorization, which usually requires a browser to work. The response which redirects the browser
     * must also set the cookie of the given nonce, otherwise the login is rejected when the browser returns.
     *
     * @param string $scope The authorization scope. Must be identifiers separated by space. "openid" will automatically be requested
     * @param bool $requestRefreshToken If "offline_access" should be requested, so that an expired identity token can be refreshed
     * @param array<string, string> $authorizationParameters Further parameters of the authorization request, like "prompt", "login_hint" or "ui_locales" (OpenID Connect Core 1.0, section 3.1.2.1), or ones of the identity provider like "screen_hint". Those which the client sets itself are rejected
     * @throws InvalidArgumentException if the authorization parameters contain a reserved name or a value which is not a string
     * @throws OAuthClientException
     */
    public function startAuthorization(UriInterface $returnToUri, string $scope, Nonce $nonce, bool $requestRefreshToken = true, array $authorizationParameters = []): UriInterface
    {
        self::validateAuthorizationParameters($authorizationParameters);

        $returnArguments = (string)TokenArguments::fromArray([TokenArguments::SERVICE_NAME => $this->serviceName, TokenArguments::NONCE => $nonce->value], $this->hashService);
        if (str_starts_with($returnArguments, 'ERROR')) {
            throw new RuntimeException(substr($returnArguments, 6));
        }

        // After a rejected return, the URI still contains the parameters of that login, which must not be passed on again
        $queryParameters = Query::parse($returnToUri->getQuery());
        unset($queryParameters[OAuthClient::generateAuthorizationIdQueryParameterName(OAuthClient::SERVICE_TYPE)]);
        $queryParameters[OpenIdConnectToken::OIDC_PARAMETER_NAME] = $returnArguments;
        $returnToUri = $returnToUri->withQuery(Query::build($queryParameters));

        if (empty($this->options['clientId']) || empty($this->options['clientSecret'])) {
            throw new RuntimeException(sprintf('OpenID Connect Client: Authorization Code Flow requires "clientId" and "clientSecret" to be configured for service "%s".', $this->serviceName), 1596456168);
        }
        $cookieSettings = CookieSettings::fromMiddlewareSettings($this->middlewareSettings);
        if (!$cookieSettings->secure) {
            $this->logger?->warning(sprintf('OpenID Connect Client: The login cookies for service "%s" are not secure. This setting is only meant for development without HTTPS.', $this->serviceName), LogEnvironment::fromMethodName(__METHOD__));
        }
        // The cookie of the nonce also binds the authorization to the browser, so that the code is only redeemed for the browser which started the login
        $browserBinding = $nonce->createBrowserBinding($cookieSettings);
        return $this->oAuthClient->startAuthorization($this->options['clientId'], $returnToUri, $this->buildAuthorizationScope($scope, $requestRefreshToken), $browserBinding, array_merge($authorizationParameters, ['nonce' => $nonce->value]));
    }

    /**
     * Returns the identity token and refresh token of a finished authorization, and removes the authorization
     *
     * The OAuth client hands out the authorization only once, and only to the browser which started it.
     *
     * @param string $authorizationHandle The handle from the return URI of the authorization
     * @param array $cookies The cookies of the current request
     * @throws ServiceException
     * @throws UnknownAuthorizationHandleException
     * @throws SodiumException
     */
    public function getIdentityToken(string $authorizationHandle, array $cookies): TokenSet
    {
        $authorization = $this->oAuthClient->claimAuthorization($authorizationHandle, $cookies);
        try {
            $accessToken = $authorization->getAccessToken();
            if (!$accessToken) {
                throw new ServiceException('OpenID Connect Client: The finished authorization contained no access token', 1567853441);
            }
            $tokenValues = $accessToken->getValues();
            if (!isset($tokenValues['id_token'])) {
                throw new ServiceException('OpenID Connect Client: No id_token found in values of current oAuth token', 1559208674);
            }
            try {
                // Identity providers only issue a refresh token if the login requested one and the provider allows it
                return new TokenSet(
                    IdentityToken::fromJwt($tokenValues['id_token']),
                    $accessToken->getRefreshToken() ?? ''
                );
            } catch (InvalidArgumentException $e) {
                throw new ServiceException('OpenID Connect Client: Failed parsing identity token from JWT', 1602501992, $e);
            }
        } finally {
            try {
                $this->oAuthClient->removeAuthorization($authorization->getAuthorizationId());
            } catch (Exception $exception) {
                // An exception thrown here would replace the one of the token check, and the garbage collection removes the authorization once it expires
                $this->logger?->error(sprintf('OpenID Connect Client: Failed removing the claimed authorization of service "%s": %s', $this->serviceName, $exception->getMessage()), LogEnvironment::fromMethodName(__METHOD__));
            }
        }
    }

    /**
     * Removes the specified authorization, so that it can't be used again
     */
    public function removeAuthorization(string $authorizationIdentifier): void
    {
        $this->oAuthClient->removeAuthorization($authorizationIdentifier);
    }

    /**
     * Retrieves the JSON Web Key Set from the endpoint configured via the "jwksUri" option
     *
     * @throws CacheException
     * @throws ConnectionException
     * @throws ServiceException
     * @see https://tools.ietf.org/html/rfc7517
     */
    public function getJwks(): array
    {
        $jwks = $this->jwksCache->get($this->getJwksCacheIdentifier());
        return is_array($jwks) ? $jwks : $this->fetchJwks();
    }

    /**
     * Retrieves the JSON Web Key Set again, although it is cached, for example because a token names a key which the cached key set doesn't contain
     *
     * The key set is retrieved at most once per minute, so that tokens with made-up key identifiers can't flood the identity provider
     * with requests. Within that minute, the cached key set is returned. A failed request doesn't count, so that a token signed with a
     * rotated key is asked to be retried rather than rejected; it is repeated after a few seconds at the earliest.
     *
     * The limit is kept in the cache of the key set, so it applies per cache: with a cache which isn't shared, per node. Parallel requests
     * may each reload the key set once in the same moment, before one of them has recorded the reload. Both are acceptable for keys.
     *
     * @throws CacheException
     * @throws ConnectionException
     * @throws ServiceException
     */
    public function reloadJwks(): array
    {
        $reloadMarkerIdentifier = $this->getJwksCacheIdentifier() . '_reloaded';
        if ($this->jwksCache->has($reloadMarkerIdentifier)) {
            return $this->getJwks();
        }
        $this->jwksCache->set($reloadMarkerIdentifier, true, [], self::MINIMUM_JWKS_RELOAD_INTERVAL);
        try {
            return $this->fetchJwks();
        } catch (ConnectionException|ServiceException $exception) {
            $this->jwksCache->remove($reloadMarkerIdentifier);
            throw $exception;
        }
    }

    /**
     * @throws ServiceException
     * @throws ConnectionException
     */
    public function refreshIdentityToken(string $refreshToken): TokenSet
    {
        $tokenEndpoint = $this->options['tokenEndpoint'];
        try {
            $response = $this->httpClient()->request('POST', $tokenEndpoint, [
                'form_params' => [
                    'grant_type' => 'refresh_token',
                    'client_id' => $this->options['clientId'],
                    'client_secret' => $this->options['clientSecret'],
                    'refresh_token' => $refreshToken,
                ]
            ]);
        } catch (GuzzleException $e) {
            throw new ConnectionException(sprintf('OpenID Connect Client: Failed refreshing identity token from %s: %s', $tokenEndpoint, $e->getMessage()), 1741193078);
        }

        try {
            $response = json_decode($response->getBody()->getContents(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new ServiceException(sprintf('OpenID Connect Client: Failed decoding response while refreshing identity token from %s', $tokenEndpoint), 1741193238, $e);
        }
        if (!is_array($response) || !is_string($response['id_token'] ?? null)) {
            throw new ServiceException(sprintf('OpenID Connect Client: Invalid response data while refreshing identity token from %s', $tokenEndpoint), 1741193241);
        }

        try {
            // Identity providers which rotate refresh tokens return a new one, and the previous one becomes invalid
            $refreshToken = $response['refresh_token'] ?? '';
            $result = new TokenSet(IdentityToken::fromJwt($response['id_token']), is_string($refreshToken) ? $refreshToken : '');
        } catch (InvalidArgumentException $e) {
            throw new ServiceException(sprintf('OpenID Connect Client: Could not construct identity token from response data while refreshing identity token from %s', $tokenEndpoint), 1741271679, $e);
        }

        return $result;
    }

    /**
     * A failed request is not repeated for a few seconds, so that tokens can't make every request wait for an unavailable identity provider
     *
     * @throws CacheException
     * @throws ConnectionException
     * @throws ServiceException
     */
    private function fetchJwks(): array
    {
        $failureMarkerIdentifier = $this->getJwksCacheIdentifier() . '_failed';
        if ($this->jwksCache->has($failureMarkerIdentifier)) {
            throw new ConnectionException(sprintf('OpenID Connect Client: Retrieving JWKS from %s failed less than %d seconds ago', $this->options['jwksUri'], self::FAILED_JWKS_RETRY_INTERVAL), 1796638538);
        }
        try {
            $jwks = $this->requestJwks();
        } catch (ConnectionException|ServiceException $exception) {
            $this->jwksCache->set($failureMarkerIdentifier, true, [], self::FAILED_JWKS_RETRY_INTERVAL);
            throw $exception;
        }
        // An empty key set is kept only briefly, so that keys published soon after are found without waiting for a reload
        $this->jwksCache->set($this->getJwksCacheIdentifier(), $jwks, [], $jwks === [] ? self::EMPTY_JWKS_LIFETIME : null);
        return $jwks;
    }

    /**
     * @throws ConnectionException
     * @throws ServiceException
     */
    private function requestJwks(): array
    {
        try {
            $response = $this->httpClient()->request('GET', $this->options['jwksUri']);
        } catch (GuzzleException $e) {
            throw new ConnectionException(sprintf('OpenID Connect Client: Failed retrieving JWKS from %s: %s', $this->options['jwksUri'], $e->getMessage()), 1559211266);
        }

        try {
            $response = json_decode($response->getBody()->getContents(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new ServiceException(sprintf('OpenID Connect Client: Failed decoding response while retrieving JWKS from %s', $this->options['jwksUri']), 1739990452, $e);
        }
        if (!is_array($response) || !isset($response['keys']) || !is_array($response['keys'])) {
            throw new ServiceException(sprintf('OpenID Connect Client: Invalid response data while retrieving JWKS from %s', $this->options['jwksUri']), 1559211340);
        }
        return $response['keys'];
    }

    private function getJwksCacheIdentifier(): string
    {
        return sha1($this->options['jwksUri']);
    }

    /**
     * @throws ConnectionException
     * @throws CacheException
     */
    private function amendOptionsWithDiscovery(string $discoveryUri): void
    {
        $cacheIdentifier = md5('options:' . $discoveryUri);
        $discoveredOptions = $this->discoveryCache->get($cacheIdentifier);
        if (empty($discoveredOptions)) {
            try {
                $response = $this->httpClient()->request('GET', $discoveryUri);
            } catch (GuzzleException $e) {
                throw new ConnectionException(sprintf('OpenID Connect Client: Failed discovering options at %s: %s', $discoveryUri, $e->getMessage()), 1554902567);
            }
            try {
                $discoveredOptions = json_decode($response->getBody()->getContents(), true, 512, JSON_THROW_ON_ERROR);
            } catch (JsonException) {
                $discoveredOptions = null;
            }
            if (!is_array($discoveredOptions)) {
                throw new ConnectionException('OpenID Connect Client: Discovery endpoint returned invalid response.', 1554903349);
            }
            $this->discoveryCache->set($cacheIdentifier, $discoveredOptions);
            $this->logger?->info(sprintf('OpenID Connect Client: Auto-discovery via %s succeeded and stored into cache.', $discoveryUri), LogEnvironment::fromMethodName(__METHOD__));
        }

        foreach ($discoveredOptions as $optionName => $optionValue) {
            // Signing out at the identity provider is optional, so an end session endpoint which is empty or not an absolute URI counts as
            // not published, and the configured one stays as the fallback, instead of making the client unusable
            if ($optionName === 'end_session_endpoint' && !self::isAbsoluteHttpUri($optionValue)) {
                continue;
            }
            if (isset(self::DISCOVERY_OPTIONS_MAPPING[$optionName])) {
                $this->options[self::DISCOVERY_OPTIONS_MAPPING[$optionName]] = $optionValue;
            }
        }
    }

    /**
     * Returns the specified authorization
     *
     * @throws ConnectionException
     */
    /**
     * A token which is renewed shortly before its expiration can't expire while a request uses it
     */
    private function expiresSoon(Authorization $authorization, AccessToken $accessToken): bool
    {
        // A token without an expiration time expires with its authorization, after the default token lifetime of the OAuth client
        $expirationTimestamp = $accessToken->getExpires() ?? $authorization->getExpires()?->getTimestamp();
        return $expirationTimestamp !== null && $expirationTimestamp <= time() + self::ACCESS_TOKEN_RENEWAL_MARGIN;
    }

    private function getAuthorization(string $authorizationIdentifier): ?Authorization
    {
        try {
            $authorization = $this->oAuthClient->getAuthorization($authorizationIdentifier);
        } catch (ORMException|OptimisticLockException $exception) {
            throw new ConnectionException(sprintf('OpenID Connect Client: Failed retrieving oAuth token %s: %s', $authorizationIdentifier, $exception->getMessage()), 1559202394);
        }
        return $authorization;
    }

    private function buildAuthorizationScope(string $scope, bool $requestRefreshToken): string
    {
        $requiredScopeIdentifiers = $requestRefreshToken ? ['openid', 'offline_access'] : ['openid'];
        return trim(implode(' ', array_unique(array_merge(explode(' ', $scope), $requiredScopeIdentifiers))));
    }

    /**
     * Created on first use, because the factory is injected only after the constructor
     */
    private function httpClient(): ClientInterface
    {
        return $this->httpClient ??= $this->httpClientFactory->create();
    }

    /**
     * @throws ConfigurationException
     */
    private function createStateSigner(mixed $stateSigningOptions): StateSigner
    {
        if (is_array($stateSigningOptions) && is_string($stateSigningOptions['allowedHostPatterns'] ?? null)) {
            $stateSigningOptions['allowedHostPatterns'] = self::hostPatternsFromString($stateSigningOptions['allowedHostPatterns']);
        }
        $knownTargetHostsObjectName = $stateSigningOptions['knownTargetHosts'] ?? null;
        if ($knownTargetHostsObjectName === '') {
            $knownTargetHostsObjectName = null;
        }
        if (!is_array($stateSigningOptions)
            || !is_string($stateSigningOptions['keyId'] ?? null)
            || !is_string($stateSigningOptions['secretKey'] ?? null)
            || !is_array($stateSigningOptions['allowedHostPatterns'] ?? null)
            || ($knownTargetHostsObjectName !== null && !is_string($knownTargetHostsObjectName))
        ) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The option "stateSigning" of service "%s" needs the strings "keyId" and "secretKey", the list "allowedHostPatterns" and optionally the object name "knownTargetHosts".', $this->serviceName), 1793956457);
        }
        if ($stateSigningOptions['keyId'] === '' || $stateSigningOptions['secretKey'] === '') {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The option "stateSigning" of service "%s" needs both "keyId" and "secretKey", or neither of them to sign no state.', $this->serviceName), 1793980403);
        }
        $wildcardPatterns = array_filter($stateSigningOptions['allowedHostPatterns'], static fn (mixed $pattern): bool => is_string($pattern) && str_starts_with($pattern, '*.'));
        // Without the check, a name under the wildcard which no tenant owns any more would receive the codes of other users
        if ($wildcardPatterns !== [] && $knownTargetHostsObjectName === null) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The option "stateSigning" of service "%s" needs "knownTargetHosts", because its allowed host patterns contain the wildcard "%s".', $this->serviceName, reset($wildcardPatterns)), 1793957288);
        }
        $isKnownTargetHost = null;
        if ($knownTargetHostsObjectName !== null) {
            $knownTargetHosts = $this->objectManager->get($knownTargetHostsObjectName);
            if (!$knownTargetHosts instanceof KnownTargetHostsInterface) {
                throw new ConfigurationException(sprintf('OpenID Connect Client: The known target hosts %s of service "%s" do not implement %s.', $knownTargetHostsObjectName, $this->serviceName, KnownTargetHostsInterface::class), 1793956458);
            }
            $isKnownTargetHost = $knownTargetHosts->isKnownTargetHost(...);
        }
        try {
            return StateSigner::fromBase64EncodedSecretKey($stateSigningOptions['keyId'], $stateSigningOptions['secretKey'], array_values($stateSigningOptions['allowedHostPatterns']), $isKnownTargetHost);
        } catch (InvalidArgumentException $exception) {
            throw new ConfigurationException(sprintf('OpenID Connect Client: The option "stateSigning" of service "%s" is invalid: %s', $this->serviceName, $exception->getMessage()), 1793956459, $exception);
        }
    }

    private static function validateAuthorizationParameters(array $authorizationParameters): void
    {
        $reservedParameterNames = array_intersect(array_keys($authorizationParameters), self::RESERVED_AUTHORIZATION_PARAMETER_NAMES);
        if ($reservedParameterNames !== []) {
            throw new InvalidArgumentException(sprintf('OpenID Connect Client: The authorization parameters must not contain "%s", because the client sets them itself.', implode('", "', $reservedParameterNames)), 1791540882);
        }
        foreach ($authorizationParameters as $name => $value) {
            if (!is_string($name) || $name === '' || !is_string($value)) {
                throw new InvalidArgumentException('OpenID Connect Client: The authorization parameters must be strings with names.', 1791540883);
            }
        }
    }

    /**
     * @return list<string>
     */
    private static function hostPatternsFromString(string $hostPatterns): array
    {
        return array_values(array_filter(array_map(trim(...), explode(',', $hostPatterns)), static fn (string $pattern): bool => $pattern !== ''));
    }

    /**
     * Empty strings stand for an absent key, as environment variables can't leave an option out
     */
    private static function isUnsetStateSigning(mixed $stateSigningOptions): bool
    {
        return is_array($stateSigningOptions) && ($stateSigningOptions['keyId'] ?? null) === '' && ($stateSigningOptions['secretKey'] ?? null) === '';
    }

    /**
     * A bare path stands for an absent URI, as an empty environment variable in front of a fixed path leaves only the path
     */
    private static function isUnsetRedirectUri(mixed $redirectUri): bool
    {
        return $redirectUri === '' || (is_string($redirectUri) && str_starts_with($redirectUri, '/') && parse_url($redirectUri, PHP_URL_SCHEME) === null && parse_url($redirectUri, PHP_URL_HOST) === null);
    }

    private static function isAbsoluteHttpUri(mixed $value): bool
    {
        return is_string($value) && in_array(parse_url($value, PHP_URL_SCHEME), ['https', 'http'], true) && is_string(parse_url($value, PHP_URL_HOST));
    }
}
