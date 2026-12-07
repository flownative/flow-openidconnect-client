<?php
declare(strict_types=1);
namespace Flownative\OpenIdConnect\Client\BackChannelLogout;

use DateTimeImmutable;
use Flownative\OpenIdConnect\Client\IdentityToken;
use Neos\Flow\Annotations as Flow;

/**
 * A logout token whose claims fulfil the back-channel logout specification
 *
 * Creating one checks only the claims: obtain it from IdentityTokenValidator::validateLogoutToken(), which checks the signature, the
 * issuer and the audience first.
 *
 * @see https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken
 */
#[Flow\Proxy(false)]
final readonly class LogoutToken
{
    public const string EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * Latest time claim accepted, the end of the year 9999, so that a time claim always fits a date
     */
    private const int LATEST_TIME = 253402300799;

    private function __construct(
        public string $issuer,
        public ?string $subject,
        public ?string $sessionId,
        public string $identifier,
        public DateTimeImmutable $issuedAt,
        public DateTimeImmutable $expiration,
    ) {
    }

    /**
     * @throws LogoutTokenIsInvalid
     */
    public static function create(IdentityToken $token, DateTimeImmutable $now, int $leeway, int $maximumAge): self
    {
        // The type is only recommended, and some identity providers send the generic "JWT"; the claims checked below tell logout tokens apart
        $type = $token->getHeaderValue('typ');
        if ($type !== null && !in_array(is_string($type) ? strtolower($type) : $type, ['logout+jwt', 'application/logout+jwt', 'jwt'], true)) {
            throw LogoutTokenIsInvalid::becauseItHasAnotherType();
        }

        $issuer = self::nonEmptyString($token->values['iss'] ?? null) ?? throw LogoutTokenIsInvalid::becauseItClaimsNoIssuer();

        $sessionId = self::nonEmptyString($token->values['sid'] ?? null);
        $subject = self::nonEmptyString($token->values['sub'] ?? null);
        if ($sessionId === null && $subject === null) {
            throw LogoutTokenIsInvalid::becauseItClaimsNeitherSessionIdNorSubject();
        }

        $latestAcceptedTime = $now->getTimestamp() + $leeway;
        $issuedAt = self::time($token->values['iat'] ?? null, 'iat') ?? throw LogoutTokenIsInvalid::becauseItClaimsNoIssuingDate();
        if ($issuedAt->getTimestamp() > $latestAcceptedTime) {
            throw LogoutTokenIsInvalid::becauseItIsIssuedInTheFuture();
        }
        if ($issuedAt->getTimestamp() < $now->getTimestamp() - $maximumAge - $leeway) {
            throw LogoutTokenIsInvalid::becauseItIsIssuedTooLongAgo($maximumAge);
        }
        $notBefore = self::time($token->values['nbf'] ?? null, 'nbf');
        if ($notBefore !== null && $notBefore->getTimestamp() > $latestAcceptedTime) {
            throw LogoutTokenIsInvalid::becauseItIsNotYetToBeUsed();
        }
        $expiration = self::time($token->values['exp'] ?? null, 'exp') ?? throw LogoutTokenIsInvalid::becauseItClaimsNoExpirationDate();
        if ($expiration->getTimestamp() <= $now->getTimestamp() - $leeway) {
            throw LogoutTokenIsInvalid::becauseItIsExpired();
        }

        $identifier = self::nonEmptyString($token->values['jti'] ?? null) ?? throw LogoutTokenIsInvalid::becauseItClaimsNoIdentifier();

        $events = $token->values['events'] ?? null;
        if (!is_array($events) || !is_array($events[self::EVENT] ?? null)) {
            throw LogoutTokenIsInvalid::becauseItDoesNotDeclareTheNecessaryEvent();
        }

        // A nonce would make the token usable as an identity token
        if (array_key_exists('nonce', $token->values)) {
            throw LogoutTokenIsInvalid::becauseItClaimsANonce();
        }

        return new self($issuer, $subject, $sessionId, $identifier, $issuedAt, $expiration);
    }

    /**
     * Tags of the sessions to end, to try in this order until one matches a session
     *
     * A session id names a single login; if no session carries it, because the identity token of the login had none, the logins of the
     * subject without a session id are ended. Without a session id, all logins of the subject are ended.
     *
     * @return SessionTag[]
     */
    public function sessionTags(string $serviceName): array
    {
        if ($this->sessionId === null) {
            return [SessionTag::forSubject($serviceName, $this->subject ?? '')];
        }
        $sessionTags = [SessionTag::forSessionId($serviceName, $this->sessionId)];
        if ($this->subject !== null) {
            $sessionTags[] = SessionTag::forSubjectWithoutSessionId($serviceName, $this->subject);
        }
        return $sessionTags;
    }

    private static function nonEmptyString(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }

    /**
     * @throws LogoutTokenIsInvalid
     */
    private static function time(mixed $value, string $claimName): ?DateTimeImmutable
    {
        if (!is_int($value) && !is_float($value) && !(is_string($value) && is_numeric($value))) {
            return null;
        }
        if ($value < 0 || $value > self::LATEST_TIME) {
            throw LogoutTokenIsInvalid::becauseItClaimsAnImpossibleTime($claimName);
        }
        return new DateTimeImmutable('@' . (int)$value);
    }
}
