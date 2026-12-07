<?php
declare(strict_types=1);
namespace Flownative\OpenIdConnect\Client\BackChannelLogout;

use Flownative\OpenIdConnect\Client\IdentityToken;
use Neos\Flow\Annotations as Flow;

/**
 * Tag of the sessions which a logout token for a service and a subject or session id ends
 *
 * The provider tags each session at login, and the back-channel logout destroys the sessions with the tags of a valid logout token. Tags
 * name the service rather than the issuer, because a service may issue logout tokens under another issuer than identity tokens.
 */
#[Flow\Proxy(false)]
final readonly class SessionTag
{
    private const string PREFIX = 'Flownative-OpenIdConnect-';

    private function __construct(
        public string $value,
    ) {
    }

    /**
     * Returns the tags for the session id and the subject of the login, leaving out what is not given
     *
     * @return self[]
     */
    public static function allForIdentityToken(string $serviceName, IdentityToken $identityToken): array
    {
        $sessionId = $identityToken->values['sid'] ?? null;
        $subject = $identityToken->values['sub'] ?? null;
        $hasSessionId = is_string($sessionId) && $sessionId !== '';
        $tags = [];
        if ($hasSessionId) {
            $tags[] = self::forSessionId($serviceName, $sessionId);
        }
        if (is_string($subject) && $subject !== '') {
            $tags[] = self::forSubject($serviceName, $subject);
            if (!$hasSessionId) {
                $tags[] = self::forSubjectWithoutSessionId($serviceName, $subject);
            }
        }
        return $tags;
    }

    public static function isOfService(string $tag, string $serviceName): bool
    {
        return str_starts_with($tag, self::servicePrefix($serviceName));
    }

    public static function forSubject(string $serviceName, string $subject): self
    {
        return new self(self::servicePrefix($serviceName) . 'sub-' . hash('sha256', $subject));
    }

    /**
     * Tag of the logins of the subject whose identity token had no session id, which a logout token with a session id can't name otherwise
     */
    public static function forSubjectWithoutSessionId(string $serviceName, string $subject): self
    {
        return new self(self::servicePrefix($serviceName) . 'nosid-' . hash('sha256', $subject));
    }

    public static function forSessionId(string $serviceName, string $sessionId): self
    {
        return new self(self::servicePrefix($serviceName) . 'sid-' . hash('sha256', $sessionId));
    }

    /**
     * Hashed, because a session tag allows fewer characters than a service name
     */
    private static function servicePrefix(string $serviceName): string
    {
        return self::PREFIX . substr(hash('sha256', $serviceName), 0, 16) . '-';
    }
}
