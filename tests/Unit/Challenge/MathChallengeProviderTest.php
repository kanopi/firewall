<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Challenge;

use Kanopi\Firewall\Challenge\MathChallengeProvider;
use Kanopi\Firewall\Challenge\TokenManager;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;

final class MathChallengeProviderTest extends AbstractTestCase
{
    private const SECRET = 'math-test-secret-value';

    public function testRenderProducesExpectedFields(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        $request = $this->getRequest('10.0.0.5');

        $html = $provider->renderInterstitial($request, [
            'submit_url' => '/_firewall/challenge',
            'redirect_to' => '/wanted-page',
            'ttl' => '900',
            'cookie_name' => 'fw_pass',
            'header_name' => 'X-FW',
        ]);

        $this->assertStringContainsString('<form', $html);
        $this->assertStringContainsString('action="/_firewall/challenge"', $html);
        $this->assertStringContainsString('name="' . MathChallengeProvider::ANSWER_FIELD . '"', $html);
        $this->assertStringContainsString('name="' . MathChallengeProvider::STATE_FIELD . '"', $html);
        $this->assertStringContainsString('name="' . MathChallengeProvider::REDIRECT_FIELD . '"', $html);
        $this->assertStringContainsString('name="' . MathChallengeProvider::TTL_FIELD . '"', $html);
        $this->assertStringContainsString('value="/wanted-page"', $html);
        $this->assertStringContainsString('value="900"', $html);
        // Posed question must reach the body so a visitor can read it.
        $this->assertMatchesRegularExpression('/What is \d \+ \d\?/', $html);
    }

    public function testRenderEscapesContextValues(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        $request = $this->getRequest('10.0.0.5');

        $html = $provider->renderInterstitial($request, [
            'submit_url' => '/_firewall/challenge',
            'redirect_to' => '/"><script>alert(1)</script>',
            'ttl' => '60',
            'cookie_name' => 'fw_pass',
            'header_name' => 'X-FW',
        ]);

        $this->assertStringNotContainsString('<script>alert(1)</script>', $html);
        $this->assertStringContainsString('&lt;script&gt;', $html);
    }

    public function testVerifyAcceptsCorrectAnswer(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        // Extract the signed state + the expected answer from rendered HTML.
        [$state, $answer] = $this->renderAndExtractSolution($provider);

        $request = $this->makeSubmissionRequest($state, $answer);

        $this->assertTrue($provider->verifySolution($request));
    }

    public function testVerifyRejectsWrongAnswer(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        [$state, $answer] = $this->renderAndExtractSolution($provider);
        $wrong = (string) ((int) $answer + 1);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, $wrong)));
    }

    public function testVerifyRejectsMissingFields(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest('', '5')));
        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest('a.b', '')));
        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest('no-dot', '5')));
    }

    public function testVerifyRejectsTamperedState(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        [$state, $answer] = $this->renderAndExtractSolution($provider);
        [$exp, $signature] = explode('.', $state, 2);

        // Push the expiry out: the signature covers it, so it no longer matches.
        $tampered = ((int) $exp + 3600) . '.' . $signature;

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($tampered, $answer)));
    }

    public function testVerifyRejectsExpiredState(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        // Hand-craft an expired (but properly signed) state.
        $exp = (string) (time() - 60);
        $expired = $exp . '.' . $tokenManager->sign('math|5|' . $exp);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($expired, '5')));
    }

    /**
     * The page must not carry the answer (#487).
     *
     * Before #487 the state was `answer|exp.signature`, and posting its first
     * segment back passed every time. Nothing in the state may now equal the
     * answer, and nothing a script can lift from it may pass.
     */
    public function testTheStateDoesNotCarryTheAnswer(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        [$state, $answer] = $this->renderAndExtractSolution($provider);

        $this->assertStringNotContainsString('|', $state);
        [$exp, ] = explode('.', $state, 2);
        $this->assertNotSame($answer, $exp);

        foreach (preg_split('/[.|]/', $state) ?: [] as $segment) {
            if ($segment === $answer) {
                continue;
            }

            $this->assertFalse(
                $provider->verifySolution($this->makeSubmissionRequest($state, $segment)),
                'A segment of the state passed as the answer.'
            );
        }

        $this->assertTrue($provider->verifySolution($this->makeSubmissionRequest($state, $answer)));
    }

    /**
     * An interstitial rendered before the upgrade is refused, not misread.
     *
     * Its state is `answer|exp.signature`, correctly signed in the old format.
     * Posting the right answer to it must fail: accepting it would keep the
     * leak open for as long as old pages are in circulation.
     */
    public function testAStateInThePre487FormatIsRefused(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        $data = '14|' . (time() + 300);
        $legacy = $data . '.' . $tokenManager->sign($data);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($legacy, '14')));
    }

    /**
     * A signature made by the same secret for something else does not pass.
     *
     * Without the `math|` prefix, a value signed as `answer|exp` elsewhere
     * would be accepted here as a solved sum.
     */
    public function testASignatureOverUnprefixedDataIsRefused(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        $exp = (string) (time() + 300);
        $state = $exp . '.' . $tokenManager->sign('14|' . $exp);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, '14')));
    }

    /**
     * A state signed by another secret does not pass with the right answer.
     */
    public function testAStateFromAnotherSecretIsRefused(): void
    {
        $other = new MathChallengeProvider(new TokenManager('a-different-secret'));
        [$state, $answer] = $this->renderAndExtractSolution($other);

        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, $answer)));
    }

    public function testGetNameReturnsMath(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        $this->assertSame('math', $provider->getName());
    }

    /**
     * @return array{0: string, 1: string} [signed state, correct answer]
     */
    private function renderAndExtractSolution(MathChallengeProvider $provider): array
    {
        $request = $this->getRequest('10.0.0.5');
        $html = $provider->renderInterstitial($request, [
            'submit_url' => '/_firewall/challenge',
            'redirect_to' => '/x',
            'ttl' => '60',
            'cookie_name' => 'c',
            'header_name' => 'h',
        ]);

        // Extract the signed state from the hidden input.
        $stateField = MathChallengeProvider::STATE_FIELD;
        preg_match('/name="' . preg_quote($stateField, '/') . '" value="([^"]+)"/', $html, $stateMatch);
        $this->assertNotEmpty($stateMatch, 'Hidden state field missing from rendered HTML');
        $state = $stateMatch[1];

        // The state no longer carries the answer (#487), so solve the
        // question the way a visitor does.
        preg_match('/What is (\d+) \+ (\d+)\?/', $html, $question);
        $this->assertNotEmpty($question, 'Question missing from rendered HTML');

        return [$state, (string) ((int) $question[1] + (int) $question[2])];
    }

    /**
     * States that are not `exp.signature` with a whole-number expiry.
     *
     * @return array<string, array{0: string}>
     */
    public static function malformedStateDataProvider(): array
    {
        return [
            'empty expiry' => [''],
            'expiry is not a number' => ['soon'],
            'signed expiry carries a separator' => ['7|9999999999'],
            'negative expiry' => ['-9999999999'],
        ];
    }

    /**
     * A state signed with the real secret can still be the wrong shape.
     *
     * Each is signed over exactly what verification would recompute, with the
     * right answer, so the only thing left to refuse it is the shape check on
     * the expiry.
     */
    #[DataProvider('malformedStateDataProvider')]
    public function testCorrectlySignedMalformedStateIsRejected(string $data): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        $state = $data . '.' . $tokenManager->sign('math|7|' . $data);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, '7')));
    }

    /**
     * Each hostile field on its own, so neither can mask the other.
     *
     * @return array<string, array{0: array<string, mixed>}>
     */
    public static function arrayValuedFieldProvider(): array
    {
        return [
            'state is an array' => [[
                MathChallengeProvider::STATE_FIELD => ['x'],
                MathChallengeProvider::ANSWER_FIELD => '7',
            ]],
            'answer is an array' => [[
                MathChallengeProvider::STATE_FIELD => '9999999999.sig',
                MathChallengeProvider::ANSWER_FIELD => ['7'],
            ]],
            'both are arrays' => [[
                MathChallengeProvider::STATE_FIELD => ['x'],
                MathChallengeProvider::ANSWER_FIELD => ['7'],
            ]],
        ];
    }

    /**
     * An array-valued field is a rejection, not an exception (#130).
     *
     * `InputBag::get()` raises BadRequestException on a non-scalar, and
     * `verifySolution()` is contractually forbidden from throwing —
     * `Firewall::handleChallengeSubmission()` does not catch, so a throw here
     * reaches the host application as a 500 for one crafted POST field.
     *
     * @param array<string, mixed> $fields
     */
    #[DataProvider('arrayValuedFieldProvider')]
    public function testArrayValuedFieldIsRejectedWithoutThrowing(array $fields): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        $request = Request::create(
            '/_firewall/challenge',
            'POST',
            $fields,
            [],
            [],
            ['REMOTE_ADDR' => '10.0.0.5']
        );

        $this->assertFalse($provider->verifySolution($request));
    }

    private function makeSubmissionRequest(string $state, string $answer): Request
    {
        return Request::create(
            '/_firewall/challenge',
            'POST',
            [
                MathChallengeProvider::STATE_FIELD => $state,
                MathChallengeProvider::ANSWER_FIELD => $answer,
            ],
            [],
            [],
            ['REMOTE_ADDR' => '10.0.0.5']
        );
    }
}
