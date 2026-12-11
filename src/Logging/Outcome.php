<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Logging;

/**
 * What the firewall did to a request, as a word a query can group by (#490).
 *
 * Every record that carries a verdict puts one of these in its context under
 * `outcome` (see `Outcome::KEY`). Before, the verdict lived only in the message,
 * so telling an enforced block from an observed match or a log-mode "would
 * block" meant matching message strings -- and a reader doing that had to treat
 * the wording as load-bearing. The message stays as it was; this is the part
 * meant to be counted.
 *
 * One record per verdict carries it. A block also writes "Request blocked
 * without recording" and "Sending blocking response", and those carry no
 * outcome, so `COUNT(*) ... GROUP BY outcome` counts each request once.
 *
 * The `Would*` cases are `global.mode: log`: the rule matched and nothing was
 * done. `Observed` is a rule in observe mode, which matched and was not
 * enforced while the rest of the firewall was.
 */
enum Outcome: string
{
    /**
     * The context key the outcome is written under.
     */
    public const KEY = 'outcome';

    case Blocked = 'blocked';
    case WouldBlock = 'would_block';
    case Blocklist = 'blocklist';
    case WouldBlocklist = 'would_blocklist';
    case Challenged = 'challenged';
    case WouldChallenge = 'would_challenge';
    case Redirected = 'redirected';
    case WouldRedirect = 'would_redirect';
    case Held = 'held';
    case WouldHold = 'would_hold';
    case Lockdown = 'lockdown';
    case WouldLockdown = 'would_lockdown';
    case Recorded = 'recorded';
    case Marked = 'marked';
    case Observed = 'observed';
}
