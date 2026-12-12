<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Challenge;

use Kanopi\Firewall\Challenge\MathChallengeProvider;
use Kanopi\Firewall\Challenge\TokenManager;
use Kanopi\Firewall\Exception\ConfigurationException;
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
        [$exp, $salt, $tag, $signature] = explode('.', $state, 4);

        // Push the expiry out: the tag and signature cover it, so neither matches.
        $tampered = ((int) $exp + 3600) . '.' . $salt . '.' . $tag . '.' . $signature;

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($tampered, $answer)));
    }

    public function testVerifyRejectsExpiredState(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        // Hand-craft an expired (but properly signed) state.
        $exp = (string) (time() - 60);
        $expired = $this->craftState($tokenManager, $exp, 'salt', '5');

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
        [$exp, $salt] = explode('.', $state, 3);
        $this->assertNotSame($answer, $exp);
        $this->assertNotSame($answer, $salt);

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
        $state = $exp . '.salt.' . $tokenManager->sign('math-state|' . $exp . '|salt')
            . '.' . $tokenManager->sign('14|' . $exp . '|salt');

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, '14')));
    }

    /**
     * An interstitial rendered before #511 is refused once, like one from before #487.
     *
     * Its state is `exp.signature`, correctly signed in that format.
     */
    public function testAStateInThePre511FormatIsRefused(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        $exp = (string) (time() + 300);
        $legacy = $exp . '.' . $tokenManager->sign('math|14|' . $exp);

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($legacy, '14')));
        $this->assertNull($provider->getAttemptReceipt($this->makeSubmissionRequest($legacy, '14')));
    }

    /**
     * No two renders share a state, so spending one never refuses another (#511).
     */
    public function testEveryRenderHasItsOwnState(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        $states = [];
        for ($i = 0; $i < 20; ++$i) {
            [$states[]] = $this->renderAndExtractSolution($provider);
        }

        $this->assertCount(20, array_unique($states));
    }

    public function testASolvedStateHasAReceiptToSpend(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        [$state, $answer] = $this->renderAndExtractSolution($provider);
        [$exp, $salt] = explode('.', $state, 3);

        $request = $this->makeSubmissionRequest($state, $answer);

        $this->assertSame(['id' => 'math|' . $exp . '.' . $salt, 'expires' => (int) $exp], $provider->getSolutionReceipt($request));
    }

    /**
     * Attempts are counted per state, whatever the answer.
     */
    public function testAttemptsAreCountedAgainstTheStateNotTheAnswer(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        [$state, $answer] = $this->renderAndExtractSolution($provider);

        $right = $provider->getAttemptReceipt($this->makeSubmissionRequest($state, $answer));
        $wrong = $provider->getAttemptReceipt($this->makeSubmissionRequest($state, '99'));

        $this->assertNotNull($right);
        $this->assertSame($right, $wrong);
    }

    /**
     * A state this firewall did not issue writes no counter.
     *
     * The salt is the client's to change, so without the tag a script could
     * post a new salt every time and fill the store with counters.
     */
    public function testAStateWithAForgedTagHasNoAttemptReceipt(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));
        [$state, $answer] = $this->renderAndExtractSolution($provider);
        [$exp, , $tag, $signature] = explode('.', $state, 4);

        $forged = $exp . '.another-salt.' . $tag . '.' . $signature;

        $this->assertNull($provider->getAttemptReceipt($this->makeSubmissionRequest($forged, $answer)));
        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($forged, $answer)));
    }

    public function testAStateWithAnEmptySaltIsRefused(): void
    {
        $tokenManager = new TokenManager(self::SECRET);
        $provider = new MathChallengeProvider($tokenManager);

        $state = $this->craftState($tokenManager, (string) (time() + 300), '', '7');

        $this->assertNull($provider->getAttemptReceipt($this->makeSubmissionRequest($state, '7')));
        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, '7')));
    }

    public function testMaxAttemptsDefaultsToThree(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET));

        $this->assertSame(MathChallengeProvider::DEFAULT_MAX_ATTEMPTS, $provider->getMaxAttempts());
        $this->assertSame(3, $provider->getMaxAttempts());
    }

    public function testMaxAttemptsIsConfigurable(): void
    {
        $provider = new MathChallengeProvider(new TokenManager(self::SECRET), ['max_attempts' => 5]);

        $this->assertSame(5, $provider->getMaxAttempts());
        $this->assertStringContainsString('var attemptsLeft = 5;', $this->render($provider));
    }

    /**
     * @return array<string, array{0: mixed, 1: string}>
     */
    public static function invalidMaxAttemptsProvider(): array
    {
        return [
            'zero' => [0, 'got 0'],
            'above the ceiling' => [21, 'got 21'],
            'negative' => [-1, 'got -1'],
            'a string' => ['3', 'got string'],
            'a float' => [2.5, 'got float'],
        ];
    }

    #[DataProvider('invalidMaxAttemptsProvider')]
    public function testAnInvalidMaxAttemptsIsRefused(mixed $value, string $said): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($said);

        new MathChallengeProvider(new TokenManager(self::SECRET), ['max_attempts' => $value]);
    }

    /**
     * A state in the current format, signed over exactly what verification recomputes.
     */
    private function craftState(TokenManager $tokenManager, string $exp, string $salt, string $answer): string
    {
        return $exp . '.' . $salt
            . '.' . $tokenManager->sign('math-state|' . $exp . '|' . $salt)
            . '.' . $tokenManager->sign('math|' . $answer . '|' . $exp . '|' . $salt);
    }

    private function render(MathChallengeProvider $provider): string
    {
        return $provider->renderInterstitial($this->getRequest('10.0.0.5'), [
            'submit_url' => '/_firewall/challenge',
            'redirect_to' => '/x',
            'ttl' => '60',
        ]);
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
     * Expiries that are not a whole number in the future.
     *
     * @return array<string, array{0: string}>
     */
    public static function malformedStateDataProvider(): array
    {
        return [
            'empty expiry' => [''],
            'expiry is not a number' => ['soon'],
            'signed expiry carries a separator' => ['7|9999999999'],
            'expired' => ['1'],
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

        $state = $this->craftState($tokenManager, $data, 'salt', '7');

        $this->assertFalse($provider->verifySolution($this->makeSubmissionRequest($state, '7')));
        $this->assertNull($provider->getAttemptReceipt($this->makeSubmissionRequest($state, '7')));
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
