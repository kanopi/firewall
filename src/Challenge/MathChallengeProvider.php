<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Challenge;

use Kanopi\Firewall\Traits\RequestFieldTrait;
use Symfony\Component\HttpFoundation\Request;

/**
 * Built-in arithmetic challenge.
 *
 * Renders "What is A + B?" where A and B are small random integers. The
 * expected answer is bound into a hidden form field (`challenge_state`)
 * with a short embedded expiry, so the server stays stateless between
 * the render and verify steps — there is no per-challenge record to
 * store or look up.
 *
 * Wire format of the state: `exp.signature`
 *   exp       = unix timestamp after which the challenge is stale
 *   signature = HMAC over "math|answer|exp" via TokenManager::sign()
 *
 * The answer is an input to the signature and never part of the state.
 * Before #487 the state was `answer|exp.signature`, which put the expected
 * answer in the page in plain text: a script posted the state's first
 * segment back and passed without doing any arithmetic. Verification now
 * recomputes the HMAC from the *posted* answer, so only the right answer
 * reproduces the signature. The answer space is tiny, so the digest has
 * to be keyed: a plain hash of `answer|exp` would be reversed by trying
 * every sum.
 *
 * The `math|` prefix keeps a signature made here from standing in for
 * anything else signed with the same secret, and the reverse.
 *
 * The challenge_state lifetime is short (5 minutes) — long enough that a
 * legitimate visitor can read and type, short enough that a precomputed
 * answer harvested from a bot farm goes stale before it can be replayed
 * at scale.
 *
 * This is deliberately a low-friction proof-of-effort, not a CAPTCHA, and
 * it is weak even at that: the question is in the page, so a script that
 * reads the label and adds two numbers passes. It stops clients that do
 * not parse the page at all. `ConfigLinter` says so wherever it is in
 * effect; `altcha` is the built-in alternative with no third party.
 */
final class MathChallengeProvider implements ChallengeProviderInterface
{
    use RequestFieldTrait;

    /**
     * Form field that carries the `exp.signature` state from render → verify.
     */
    public const STATE_FIELD = 'challenge_state';

    /**
     * Form field that carries the visitor's typed answer.
     */
    public const ANSWER_FIELD = 'challenge_answer';

    private const STATE_LIFETIME = 300;

    /**
     * Constructs a new MathChallengeProvider object.
     *
     * @param TokenManager $tokenManager
     *   Shared HMAC manager. Binds the expected answer to the expiry embedded
     *   in the interstitial, which is what keeps this provider stateless —
     *   the expected answer never has to be stored server-side, nor sent.
     */
    public function __construct(private readonly TokenManager $tokenManager)
    {
    }

    /**
     * {@inheritdoc}
     */
    public function getName(): string
    {
        return 'math';
    }

    /**
     * {@inheritdoc}
     */
    public function renderInterstitial(Request $request, array $context): string
    {
        $a = random_int(1, 9);
        $b = random_int(1, 9);
        $expected = (string) ($a + $b);
        $exp = time() + self::STATE_LIFETIME;

        $signedState = $exp . '.' . $this->tokenManager->sign($this->signedData($expected, (string) $exp));

        $question = InterstitialRenderer::escapeHtml(sprintf('What is %d + %d?', $a, $b));
        $answerField = InterstitialRenderer::escapeHtml(self::ANSWER_FIELD);
        $stateField = InterstitialRenderer::escapeHtml(self::STATE_FIELD);
        $state = InterstitialRenderer::escapeHtml($signedState);

        return InterstitialRenderer::render([
            'notices' => InterstitialRenderer::notices($context),
            'page' => ChallengePage::fromContext($context),
            'intro' => 'Please answer the question below to continue.',
            'extra_styles' => '    label { display: block; font-weight: 600; margin-bottom: 0.5rem; }'
                . "\n" . '    input[type="text"] { width: 100%; padding: 0.6rem 0.75rem; font-size: 1rem; '
                . 'border: 1px solid var(--fw-input-border); border-radius: 4px; box-sizing: border-box; }'
                . "\n" . '    button { margin-top: 1rem; }',
            'extra_head' => '',
            'form_fields' => <<<FIELDS
      <label for="answer">{$question}</label>
      <input type="text" id="answer" name="{$answerField}" inputmode="numeric" autocomplete="off" autofocus required>
      <input type="hidden" name="{$stateField}" value="{$state}">
FIELDS,
            'submit_disabled' => false,
            'error_message' => 'Incorrect answer. Please try again.',
            'submit_guard' => '',
            'extra_script' => '',
            'submit_url' => $context['submit_url'] ?? '',
            'redirect_to' => $context['redirect_to'] ?? '/',
            'ttl' => $context['ttl'] ?? '3600',
            'header_name' => $context['header_name'] ?? '',
            'redirect_field' => self::REDIRECT_FIELD,
            'ttl_field' => self::TTL_FIELD,
            'provider_field' => self::PROVIDER_FIELD,
            'provider_token' => $context['provider_token'] ?? '',
        ]);
    }

    /**
     * {@inheritdoc}
     *
     * Rejects the solution unless every check passes: the state is
     * well-formed, it has not gone stale (`exp`), and the HMAC recomputed from
     * the posted answer matches the one in the state. A wrong answer and a
     * tampered state fail the same way, by producing a different HMAC, and
     * `verifySignature()` compares in constant time.
     */
    public function verifySolution(Request $request): bool
    {
        // Read through the raw bag: an array-valued field would make
        // InputBag::get() throw, and this method may not (#130).
        $state = $this->postedString($request, self::STATE_FIELD, false);
        $answer = $this->postedString($request, self::ANSWER_FIELD);

        if ($state === '' || $answer === '' || substr_count($state, '.') !== 1) {
            return false;
        }

        [$exp, $signature] = explode('.', $state, 2);

        // A state from before #487 (`answer|exp.signature`) fails here, so an
        // interstitial rendered before the upgrade is refused once and the
        // visitor is asked again.
        if (!ctype_digit($exp) || (int) $exp <= time()) {
            return false;
        }

        return $this->tokenManager->verifySignature($this->signedData($answer, $exp), $signature);
    }

    /**
     * What the signature covers: the answer and when it stops counting.
     */
    private function signedData(string $answer, string $exp): string
    {
        return 'math|' . $answer . '|' . $exp;
    }
}
