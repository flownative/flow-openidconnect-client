<?php
declare(strict_types=1);
namespace Flownative\OpenIdConnect\Client\BackChannelLogout;

use Flownative\OpenIdConnect\Client\IdentityTokenRejectedException;

/**
 * Thrown if a logout token, whose signature, issuer and audience are valid, lacks a claim or carries one it must not
 */
final class LogoutTokenIsInvalid extends IdentityTokenRejectedException
{
    public static function becauseItHasAnotherType(): self
    {
        return new self('it has a type other than "logout+jwt"', 1796480717);
    }

    public static function becauseItDoesNotDeclareTheNecessaryEvent(): self
    {
        return new self('its events claim does not contain the event ' . LogoutToken::EVENT, 1788168736);
    }

    public static function becauseItClaimsANonce(): self
    {
        return new self('it claims a nonce but must not', 1788169899);
    }

    public static function becauseItClaimsNoIssuer(): self
    {
        return new self('it claims no issuer', 1788170101);
    }

    public static function becauseItClaimsNoIdentifier(): self
    {
        return new self('it claims no identifier', 1788170224);
    }

    public static function becauseItClaimsNeitherSessionIdNorSubject(): self
    {
        return new self('it claims neither session id nor subject', 1788171885);
    }

    public static function becauseItClaimsNoExpirationDate(): self
    {
        return new self('it claims no expiration date', 1788182557);
    }

    public static function becauseItClaimsNoIssuingDate(): self
    {
        return new self('it claims no issuing date', 1789063325);
    }

    public static function becauseItIsExpired(): self
    {
        return new self('it is expired', 1789115546);
    }

    public static function becauseItIsIssuedInTheFuture(): self
    {
        return new self('it was issued in the future', 1789115846);
    }

    public static function becauseItIsNotYetToBeUsed(): self
    {
        return new self('it is not valid yet', 1789115956);
    }

    public static function becauseItIsIssuedTooLongAgo(int $maximumAge): self
    {
        return new self(sprintf('it was issued more than %d seconds ago', $maximumAge), 1796638399);
    }

    public static function becauseItClaimsAnImpossibleTime(string $claimName): self
    {
        return new self(sprintf('its claim "%s" is not a time between 1970 and 9999', $claimName), 1796638400);
    }
}
