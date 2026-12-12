<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Challenge;

use Kanopi\Firewall\Exception\ConfigurationException;
use Kanopi\Firewall\Traits\RequestFieldTrait;
use Symfony\Component\HttpFoundation\Request;

/**
 * Built-in arithmetic challenge.
 *
 * Renders "What is A + B?" where A and B are small random integers. The
 * expected answer is bound into a hidden form field (`challenge_state`)
 * with a short embedded expiry, so nothing has to be stored to render one:
 * storage is touched only when it is answered.
 *
 * Wire format of the state: `exp.salt.tag.signature`
 *   exp       = unix timestamp after which the challenge is stale
 *   salt      = random per render, so no two states are the same
 *   tag       = HMAC over "math-state|exp|salt", which proves the state was
 *               issued here without saying anything about the answer
 *   signature = HMAC over "math|answer|exp|salt" via TokenManager::sign()
 *
 * The answer is an input to the signature and never part of the state.
 * Before #487 the state was `answer|exp.signature`, which put the expected
 * answer in the page in plain text: a script posted the state's first
 * segment back and passed without doing any arithmetic. Verification
 * recomputes the HMAC from the *posted* answer, so only the right answer
 * reproduces the signature. The answer space is tiny, so the digest has
 * to be keyed: a plain hash of `answer|exp` would be reversed by trying
 * every sum.
 *
 * The answer space is also small enough to guess online: at most 17 sums.
 * So, since #511, a state is limited twice, both through the firewall's
 * storage:
 *
 * - **Single use** (`SingleUseSolutionInterface`): a solved state is spent,
 *   so one solve cannot be reposted or handed to other clients until `exp`.
 *   This needs the salt: without it, two visitors served in the same second
 *   with the same sum got the same state, and spending one would refuse the
 *   other.
 * - **Attempts** (`AttemptLimitedSolutionInterface`): a state accepts at most
 *   `max_attempts` answers (default 3), and the next is refused right or
 *   wrong. Guessing all 17 sums then takes a new interstitial every three.
 *   The count is keyed by the tag-checked `exp.salt`, so a client cannot
 *   invent states to count against.
 *
 * The `math|` and `math-state|` prefixes keep a signature made here from
 * standing in for anything else signed with the same secret, and the
 * reverse.
 *
 * The challenge_state lifetime is short (5 minutes) — long enough that a
 * legitimate visitor can read and type, short enough that a state left in
 * a page does not stay answerable for long.
 *
 * This is deliberately a low-friction proof-of-effort, not a CAPTCHA, and
 * it is weak even at that: the question is in the page, so a script that
 * reads the label and adds two numbers passes. It stops clients that do
 * not parse the page at all. `ConfigLinter` says so wherever it is in
 * effect; `altcha` is the built-in alternative with no third party.
 */
final class MathChallengeProvider implements ChallengeProviderInterface, SingleUseSolutionInterface, AttemptLimitedSolutionInterface
{
    use RequestFieldTrait;

    /**
     * Form field that carries the `exp.salt.tag.signature` state from render → verify.
     */
    public const STATE_FIELD = 'challenge_state';

    /**
     * Form field that carries the visitor's typed answer.
     */
    public const ANSWER_FIELD = 'challenge_answer';

    /**
     * Answers one state accepts when `max_attempts` is not set.
     */
    public const DEFAULT_MAX_ATTEMPTS = 3;

    /**
     * The most `max_attempts` may be.
     *
     * Each answer claims one numbered slot in storage, so this bounds the
     * storage calls one submission can make. 17 already lets every sum be
     * tried, so anything above it is the same as no cap.
     */
    public const MAX_ATTEMPTS_CEILING = 20;

    private const STATE_LIFETIME = 300;

    /**
     * Answers one state accepts before it is refused.
     */
    private readonly int $maxAttempts;

    /**
     * Constructs a new MathChallengeProvider object.
     *
     * @param TokenManager $tokenManager
     *   Shared HMAC manager. Binds the expected answer to the expiry embedded
     *   in the interstitial, so the expected answer never has to be stored
     *   server-side, nor sent.
     * @param array<string, mixed> $options
     *   Provider options from `challenge.provider_options` (or
     *   `challenge.provider_options.math`):
     *     - max_attempts: answers one rendered question accepts, right or
     *                     wrong, before it is refused (#511). A whole number
     *                     from 1 to MAX_ATTEMPTS_CEILING; default 3.
     *
     * @throws ConfigurationException
     *   When `max_attempts` is not a whole number in that range.
     */
    public function __construct(private readonly TokenManager $tokenManager, array $options = [])
    {
        $maxAttempts = $options['max_attempts'] ?? self::DEFAULT_MAX_ATTEMPTS;

        if (!is_int($maxAttempts) || $maxAttempts < 1 || $maxAttempts > self::MAX_ATTEMPTS_CEILING) {
            throw new ConfigurationException(sprintf(
                "The math challenge's `max_attempts` must be a whole number from 1 to %d, got %s.",
                self::MAX_ATTEMPTS_CEILING,
                is_int($maxAttempts) ? (string) $maxAttempts : get_debug_type($maxAttempts)
            ));
        }

        $this->maxAttempts = $maxAttempts;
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
        $exp = (string) (time() + self::STATE_LIFETIME);
        $salt = bin2hex(random_bytes(12));

        $signedState = $exp . '.' . $salt
            . '.' . $this->tokenManager->sign($this->stateData($exp, $salt))
            . '.' . $this->tokenManager->sign($this->signedData($expected, $exp, $salt));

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
            // A question takes `max_attempts` answers (#511). Once this page has
            // used them, another try on it is refused whatever the answer, so go
            // back for the page the visitor wanted, which serves a new question.
            // `replace()` for the reasons AltchaChallengeProvider gives.
            'submit_failure' => <<<'FAILURE'
        attemptsLeft -= 1;
        if (attemptsLeft <= 0) {
          submit.disabled = true;
          err.textContent = 'Too many incorrect answers. Fetching a new question…';
          window.setTimeout(function () { window.location.replace(redirectTo); }, 2000);
        }
FAILURE,
            'extra_script' => '      var attemptsLeft = ' . $this->maxAttempts . ";\n",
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
     * well-formed and issued here, it has not gone stale (`exp`), and the
     * HMAC recomputed from the posted answer matches the one in the state. A
     * wrong answer and a tampered state fail the same way, by producing a
     * different HMAC, and `verifySignature()` compares in constant time.
     */
    public function verifySolution(Request $request): bool
    {
        $state = $this->parseState($request);
        $answer = $this->postedString($request, self::ANSWER_FIELD);

        if ($state === null || $answer === '') {
            return false;
        }

        return $this->tokenManager->verifySignature(
            $this->signedData($answer, $state['exp'], $state['salt']),
            $state['signature']
        );
    }

    /**
     * {@inheritdoc}
     *
     * The state's `exp.salt`, which is unique per render. Only called once
     * the answer verified, so the state is known to be good.
     */
    public function getSolutionReceipt(Request $request): ?array
    {
        return $this->receipt($request);
    }

    /**
     * {@inheritdoc}
     *
     * The same `exp.salt` as the solution receipt, so attempts are counted
     * per rendered question. NULL for a state that is stale, malformed or
     * not issued here: no answer can pass it, so there is nothing to count.
     */
    public function getAttemptReceipt(Request $request): ?array
    {
        return $this->receipt($request);
    }

    /**
     * {@inheritdoc}
     */
    public function getMaxAttempts(): int
    {
        return $this->maxAttempts;
    }

    /**
     * Identify the posted state, if it is one this firewall issued.
     *
     * @return array{id: string, expires: int}|null
     *   The receipt, or NULL when the state is not usable.
     */
    private function receipt(Request $request): ?array
    {
        $state = $this->parseState($request);

        return $state === null
            ? null
            : ['id' => 'math|' . $state['exp'] . '.' . $state['salt'], 'expires' => (int) $state['exp']];
    }

    /**
     * Read the posted state, refusing one that cannot verify whatever the answer.
     *
     * Checks the shape, the expiry, and the tag, which says the state was
     * issued here and says nothing about the answer.
     *
     * @return array{exp: string, salt: string, signature: string}|null
     *   The state's parts, or NULL.
     */
    private function parseState(Request $request): ?array
    {
        // Read through the raw bag: an array-valued field would make
        // InputBag::get() throw, and this method may not (#130).
        $state = $this->postedString($request, self::STATE_FIELD, false);

        if (substr_count($state, '.') !== 3) {
            return null;
        }

        [$exp, $salt, $tag, $signature] = explode('.', $state, 4);

        // A state from before #511 (`exp.signature`) or before #487
        // (`answer|exp.signature`) fails here, so an interstitial rendered
        // before the upgrade is refused once and the visitor is asked again.
        if (!ctype_digit($exp) || (int) $exp <= time() || $salt === '') {
            return null;
        }

        if (!$this->tokenManager->verifySignature($this->stateData($exp, $salt), $tag)) {
            return null;
        }

        return ['exp' => $exp, 'salt' => $salt, 'signature' => $signature];
    }

    /**
     * What the tag covers: the state alone, not the answer.
     */
    private function stateData(string $exp, string $salt): string
    {
        return 'math-state|' . $exp . '|' . $salt;
    }

    /**
     * What the signature covers: the answer, when it stops counting, and the salt.
     */
    private function signedData(string $answer, string $exp, string $salt): string
    {
        return 'math|' . $answer . '|' . $exp . '|' . $salt;
    }
}
