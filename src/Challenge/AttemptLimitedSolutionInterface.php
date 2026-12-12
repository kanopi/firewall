<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Challenge;

use Symfony\Component\HttpFoundation\Request;

/**
 * Opt-in contract for providers whose answers can be guessed (#511).
 *
 * A provider with a small answer space, such as the math challenge, can be
 * passed without solving anything: post every possible answer against one
 * rendered challenge until one verifies. Providers that implement this hand
 * `Firewall` an identifier for the challenge being answered, and `Firewall`,
 * which owns the storage, allows at most `getMaxAttempts()` answers to it.
 * The next is refused without being checked, right or wrong, so a script has
 * to fetch a new challenge every few guesses.
 *
 * Attempts are counted before the answer is checked, not after it fails, so
 * posting every guess at once does not get them all checked before the first
 * failure is recorded.
 *
 * Separate from `ChallengeProviderInterface` for the same reason as
 * `SingleUseSolutionInterface`: existing custom providers keep working, and a
 * provider whose answers cannot be guessed has no use for it.
 */
interface AttemptLimitedSolutionInterface
{
    /**
     * Identify the challenge this request answers, before checking the answer.
     *
     * Must not depend on the answer, and should return NULL for a challenge
     * that could not verify whatever the answer (stale, malformed, not signed
     * by this firewall). An identifier the client can choose freely would let
     * it write as many counters as it likes.
     *
     * @param Request $request
     *   The POST request carrying the visitor's answer.
     *
     * @return array{id: string, expires: int}|null
     *   `id` identifies the rendered challenge; `expires` is the unix
     *   timestamp after which it would be refused anyway, which bounds how
     *   long the count is kept. NULL counts nothing.
     */
    public function getAttemptReceipt(Request $request): ?array;

    /**
     * How many answers one challenge accepts before it is refused.
     *
     * @return int
     *   At least 1.
     */
    public function getMaxAttempts(): int;
}
