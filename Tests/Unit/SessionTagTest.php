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

use Flownative\OpenIdConnect\Client\BackChannelLogout\SessionTag;
use Flownative\OpenIdConnect\Client\Tests\Unit\Fixtures\JwtFixture;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

class SessionTagTest extends TestCase
{
    #[Test]
    public function allForIdentityTokenNamesTheServiceInsteadOfTheIssuer(): void
    {
        $tagsOfOneIssuer = SessionTag::allForIdentityToken('acme', IdentityToken::fromJwt(JwtFixture::createSignedJwt(['iss' => 'https://id.example.com/', 'sub' => 'alice', 'sid' => 'the-session'])));
        $tagsOfOtherIssuer = SessionTag::allForIdentityToken('acme', IdentityToken::fromJwt(JwtFixture::createSignedJwt(['iss' => 'https://other.example.com/', 'sub' => 'alice', 'sid' => 'the-session'])));

        static::assertEquals([SessionTag::forSessionId('acme', 'the-session'), SessionTag::forSubject('acme', 'alice')], $tagsOfOneIssuer);
        static::assertEquals($tagsOfOneIssuer, $tagsOfOtherIssuer);
    }

    #[Test]
    public function allForIdentityTokenMarksLoginWithoutSessionId(): void
    {
        $tags = SessionTag::allForIdentityToken('acme', IdentityToken::fromJwt(JwtFixture::createSignedJwt(['sub' => 'alice'])));

        static::assertEquals([SessionTag::forSubject('acme', 'alice'), SessionTag::forSubjectWithoutSessionId('acme', 'alice')], $tags);
    }

    #[Test]
    public function isOfServiceTellsTheTagsOfServicesApart(): void
    {
        $tag = SessionTag::forSubject('acme', 'alice')->value;

        static::assertTrue(SessionTag::isOfService($tag, 'acme'));
        static::assertFalse(SessionTag::isOfService($tag, 'other'));
        static::assertFalse(SessionTag::isOfService('Some-Other-Tag', 'acme'));
    }

    #[Test]
    public function tagsFitTheCharactersAndLengthOfSessionTags(): void
    {
        $tag = SessionTag::forSubjectWithoutSessionId('Some.Package:Service With Spaces', str_repeat('x', 1000))->value;

        static::assertMatchesRegularExpression('/^[a-zA-Z0-9_%\-&]{1,250}$/', $tag);
    }
}
