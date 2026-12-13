<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Diagnostics;

use Kanopi\Firewall\Challenge\ChallengePage;
use Kanopi\Firewall\Challenge\MathChallengeProvider;
use Kanopi\Firewall\Exception\ConfigurationException;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Page\BlockPage;
use Kanopi\Firewall\Plugins\IpAddress;
use Kanopi\Firewall\Plugins\PluginInterface;
use Kanopi\Firewall\Source\Fetcher\LocalFetcher;
use Kanopi\Firewall\Source\SourceCache;
use Kanopi\Firewall\Source\SourceLoader;
use Kanopi\Firewall\Source\SourceManager;
use Kanopi\Firewall\Utility\Config;
use Kanopi\Firewall\Utility\Connections;
use Kanopi\Firewall\Tarpit\TarpitGate;
use Kanopi\Firewall\Utility\Schedule;
use Kanopi\Firewall\Utility\PluginConfigNormalizer;
use Kanopi\Firewall\Utility\RuleDiagnostics;
use Kanopi\Firewall\Utility\ReverseDns\ReverseDnsSettings;

/**
 * Read a configuration and report what it says that it does not mean.
 *
 * The static half of the pair. `Doctor` asks what is wrong with this *environment* --
 * whether the database answers, whether the GeoIP file is there. This asks what is wrong
 * with the *rules*, and the answer does not depend on where it runs: a rule that cannot
 * match anything cannot match anything on any machine (#216).
 *
 * ## Why this exists when startup already warns
 *
 * #173 made an unmatchable rule loud -- but loud *at startup*, in a log, on a running site.
 * An operator editing a config wants the answer before the deploy, and a CI job wants it
 * without standing up a firewall. Everything here runs against the configuration alone.
 *
 * ## What it deliberately does not do
 *
 * It does not decide whether one rule's matches are a subset of another's. "This block rule
 * is shadowed by that allow rule" is only answerable by understanding what each rule
 * matches, which is specific to every plugin and, done approximately, produces confident
 * warnings about rules that are fine. The one shadowing case reported here is the
 * unambiguous one: an allow rule that matches every address, which nothing after it can be
 * reached past.
 */
class ConfigLinter
{
    /**
     * Rules that match every possible client, by plugin class and rule.
     *
     * Deliberately a short, literal list rather than anything clever. Each entry is a rule
     * whose match set is provably everything, so a rule ordered after it is unreachable --
     * no interpretation required, and no way to be wrong about it.
     *
     * @var array<string, array<int, string>>
     */
    private const CATCH_ALL_RULES = [
        \Kanopi\Firewall\Plugins\IpAddress::class => ['0.0.0.0/0', '::/0', '*'],
        \Kanopi\Firewall\Plugins\Url::class => ['path@regex:/.*/', 'path@contains:'],
    ];

    /**
     * @param array<int, string|array<string, mixed>|null> $configs
     *   Configuration sources, as `Firewall::create()` takes them.
     */
    public function __construct(private readonly array $configs)
    {
    }

    /**
     * Inspect the configuration.
     *
     * @return array<int, Diagnosis>
     *   Every finding. Empty findings of `ok` are included, so a clean config
     *   still reports what was looked at.
     */
    public function run(): array
    {
        Config::clearLoadErrors();
        $config = Config::load($this->configs);

        $findings = [];

        foreach (Config::getLoadErrors() as $error) {
            $findings[] = Diagnosis::error(
                'Config file failed to load: ' . $error['file'],
                $error['message'],
                'configuration/loading-and-includes.md'
            );
        }

        // A retired preset, among others, is a warning rather than an error: it
        // loads, as nothing, and says what to do instead (#500).
        foreach (Config::getLoadWarnings() as $warning) {
            $findings[] = Diagnosis::warning(
                'Config loaded with a warning: ' . $warning['file'],
                $warning['message'],
                'configuration/loading-and-includes.md'
            );
        }

        // Before the rules, and whether or not there are any: a storage or a
        // logger can name a connection as well. Checked without building one --
        // a lint should not open connections (#395).
        foreach (Connections::undeclaredReferences($config) as $name) {
            $findings[] = Diagnosis::error(
                sprintf('Connection "%s" is referenced but not declared', $name),
                'A %connection(name)% reference names an entry under connections:. The firewall '
                . 'refuses to start with an undeclared one.',
                'configuration/connections.md'
            );
        }

        $plugins = $this->declaredPlugins($config);

        // Before the rules, and whether or not there are any: a lockdown page
        // is served with no rules at all (#452).
        foreach ($this->checkRefusalPages($config, $plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        // Before the rules too: the firewall refuses to start with a reverse DNS setting
        // it cannot use, whatever the rules are (#473).
        foreach ($this->checkReverseDns($config, $plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        if ($plugins === []) {
            $findings[] = Diagnosis::warning(
                'No rules are configured',
                'A firewall with no rules allows everything.',
                'configuration/index.md'
            );

            return $findings;
        }

        foreach ($this->checkNames($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkEmptyRuleLists($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkShadowing($config) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkRules($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkNegationInOr($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkLiteralWildcards($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkServedInsteadOfBlock($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkRateKeyCoverage($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkSchedules($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkBotScoreDirection($plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkChallengeTtl($config, $plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkMathProvider($config, $plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkChallengePage($config) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        foreach ($this->checkTarpit($config, $plugins) as $diagnosi) {
            $findings[] = $diagnosi;
        }

        // A notice is not a problem with the rules, so it leaves this line in.
        $problems = array_filter(
            $findings,
            static fn(Diagnosis $diagnosis): bool => !in_array($diagnosis->status, [Diagnosis::OK, Diagnosis::NOTICE], true)
        );

        if ($problems === []) {
            $findings[] = Diagnosis::ok(
                sprintf('%d rule%s inspected', count($plugins), count($plugins) === 1 ? '' : 's'),
                'Nothing that cannot match, nothing unreachable, no duplicate names'
            );
        }

        return $findings;
    }

    /**
     * Every plugin entry the configuration declares, as maps.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration.
     *
     * @return array<int, array<string, mixed>>
     *   Plugin entries.
     */
    private function declaredPlugins(array $config): array
    {
        $declared = is_array($config['plugins'] ?? null) ? $config['plugins'] : [];
        $plugins = [];

        foreach ($declared as $entry) {
            if (is_array($entry)) {
                $plugins[] = $entry;
            }
        }

        return $plugins;
    }

    /**
     * The name a rule will be known by, resolved the way `getName()` resolves it.
     *
     * @param array<string, mixed> $plugin
     *   A plugin entry.
     *
     * @return string
     *   Its name.
     */
    private function nameOf(array $plugin): string
    {
        $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
        $declared = $metadata['name'] ?? null;

        if (is_string($declared) && $declared !== '') {
            return $declared;
        }

        $class = is_string($plugin['plugin'] ?? null) ? $plugin['plugin'] : '(no class)';

        return substr((string) strrchr('\\' . $class, '\\'), 1);
    }

    /**
     * Two rules sharing a name.
     *
     * Nothing the firewall *does* depends on the name, so this is a warning --
     * but everything said about it afterwards does, and a log line naming a
     * rule that could be either of two is worth less than one that cannot.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Plugin entries.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkNames(array $plugins): array
    {
        $seen = [];

        foreach ($plugins as $plugin) {
            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            $declared = $metadata['name'] ?? null;
            // Only names somebody chose. Two IpAddress rules with no name both
            // resolve to "IpAddress", which is the default and is #182's
            // problem to solve, not a mistake in this configuration.
            if (!is_string($declared)) {
                continue;
            }

            if ($declared === '') {
                continue;
            }

            $seen[$declared] = ($seen[$declared] ?? 0) + 1;
        }

        $findings = [];

        foreach ($seen as $name => $count) {
            if ($count > 1) {
                $findings[] = Diagnosis::warning(
                    sprintf('Two rules are named "%s"', $name),
                    'A log line naming this rule will not say which one fired.',
                    'plugins/index.md'
                );
            }
        }

        return $findings;
    }

    /**
     * A rule list with nothing in it.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Plugin entries.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkEmptyRuleLists(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            if (!($plugin['enable'] ?? true)) {
                continue;
            }

            $rules = $plugin['config'] ?? null;
            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            // A plugin drawing its rules from a source has an empty `config:`
            // legitimately, and one that takes no rules at all -- a CRS engine,
            // a reputation lookup -- never had any.
            if (!is_array($rules)) {
                continue;
            }

            if ($rules !== []) {
                continue;
            }

            if (isset($metadata['sources'])) {
                continue;
            }

            $findings[] = Diagnosis::warning(
                sprintf('Rule "%s" has an empty rule list', $this->nameOf($plugin)),
                'It declares `config: []` and no `metadata.sources`, so it can never match.',
                'configuration/index.md'
            );
        }

        return $findings;
    }

    /**
     * Rules ordered after an allow rule that matches everything.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkShadowing(array $config): array
    {
        // Partitioned and sorted the way the firewall will consult them, so
        // "after" here means what it means at runtime rather than what the file
        // happens to look like.
        $partitioned = PluginConfigNormalizer::partitionAndSort(
            is_array($config['plugins'] ?? null) ? $config['plugins'] : []
        );

        $catchAll = null;

        foreach ($partitioned['allow'] as $plugin) {
            if ($catchAll === null && $this->matchesEverything($plugin)) {
                $catchAll = $plugin;
            }
        }

        if ($catchAll === null) {
            return [];
        }

        $shadowed = count($partitioned['block']) + count($partitioned['challenge']);

        if ($shadowed === 0) {
            return [];
        }

        return [Diagnosis::error(
            sprintf('Rule "%s" allows every request', $this->nameOf($catchAll)),
            sprintf(
                '%d block or challenge rule%s can never be reached, because allow rules are '
                . 'consulted first and this one matches everything.',
                $shadowed,
                $shadowed === 1 ? '' : 's'
            ),
            'configuration/index.md'
        )];
    }

    /**
     * Whether a plugin entry matches every possible request.
     *
     * @param array<string, mixed> $plugin
     *   A plugin entry.
     *
     * @return bool
     *   TRUE when one of its rules is a known catch-all.
     */
    private function matchesEverything(array $plugin): bool
    {
        $class = is_string($plugin['plugin'] ?? null) ? ltrim($plugin['plugin'], '\\') : '';
        $catchAlls = self::CATCH_ALL_RULES[$class] ?? [];

        if ($catchAlls === []) {
            return false;
        }

        $rules = is_array($plugin['config'] ?? null) ? $plugin['config'] : [];

        foreach ($rules as $rule) {
            if (is_string($rule) && in_array($rule, $catchAlls, true)) {
                return true;
            }
        }

        return false;
    }

    /**
     * A wildcard written into a rule that matches literally.
     *
     * `variable:value` is an exact comparison. `path:/wp-admin/*` therefore
     * matches the literal path `/wp-admin/*` and nothing else -- it reads like
     * a glob, it is not one, and it fails by quietly never matching.
     *
     * Found by writing it myself while testing this command, which is the best
     * argument for the check existing: nothing about the rule looks wrong, the
     * variable is valid, and #173's inspection passes it because `path` is a
     * variable it knows.
     *
     * A warning rather than an error, and only for `*`. Matching a literal
     * asterisk is conceivable, so this says what it suspects rather than
     * refusing the config over it -- and only errors fail the command.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Plugin entries.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkLiteralWildcards(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            $rules = is_array($plugin['config'] ?? null) ? $plugin['config'] : [];

            foreach ($rules as $rule) {
                if (!is_string($rule)) {
                    continue;
                }

                if (!str_contains($rule, ':')) {
                    continue;
                }

                [$variable, $value] = explode(':', $rule, 2);
                // An `@operator` is the pattern-matching form and means what it
                // says, so `path@contains:*` is somebody's business.
                if (str_contains($variable, '@')) {
                    continue;
                }

                if (!str_contains($value, '*')) {
                    continue;
                }

                $findings[] = Diagnosis::warning(
                    sprintf('Rule "%s" compares exactly against a value containing *', $this->nameOf($plugin)),
                    sprintf(
                        '%s — `%s:` is an exact match, so this matches the literal text and never a pattern. '
                        . 'Did you mean %s@starts_with: or %s@regex:?',
                        json_encode($rule, JSON_UNESCAPED_SLASHES),
                        $variable,
                        $variable,
                        $variable
                    ),
                    'configuration/conditional-logic.md'
                );
            }
        }

        return $findings;
    }

    /**
     * The earlier entry that stops this one from ever running, if one certainly does (#437).
     *
     * `RateLimit` uses the first entry whose pattern matches, so a later entry never runs
     * when an earlier pattern matches every path it covers. Reported only when that is
     * certain, because a warning that is sometimes wrong gets ignored:
     *
     * - a later **exact** path is shadowed by any earlier exact or wildcard pattern that
     *   matches it, tested with the regex the runtime itself builds;
     * - a later **wildcard** is shadowed by an earlier `*`, or by an earlier `prefix*` that
     *   it starts with (`/api*` before `/api/v1/*`);
     * - patterns written as a regex are left alone, on either side. Whether one arbitrary
     *   regex covers another cannot be decided reliably.
     *
     * @param string $path
     *   The entry's pattern.
     * @param array<int, string> $earlier
     *   The patterns before it in the same rule.
     *
     * @return string|null
     *   The earlier pattern that shadows it, or NULL.
     */
    private function shadowedBy(string $path, array $earlier): ?string
    {
        if (\Kanopi\Firewall\Plugins\RateLimit::isRegexPattern($path)) {
            return null;
        }

        foreach ($earlier as $candidate) {
            if (\Kanopi\Firewall\Plugins\RateLimit::isRegexPattern($candidate)) {
                continue;
            }

            if (!str_contains($path, '*')) {
                if (preg_match(\Kanopi\Firewall\Plugins\RateLimit::patternToRegex($candidate), $path) === 1) {
                    return $candidate;
                }

                continue;
            }

            if (strcasecmp($candidate, $path) === 0) {
                return $candidate;
            }

            // A later wildcard: only an earlier single trailing `*` whose prefix
            // the later pattern starts with is certain to cover it.
            $prefix = strtolower(substr($candidate, 0, -1));

            if (substr_count($candidate, '*') === 1 && str_ends_with($candidate, '*') && str_starts_with(strtolower($path), $prefix)) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * A path rate-limited only by something other than the address, and entries that can
     * never run.
     *
     * `key: [post.name]` counts attempts against an account from anywhere, which is what
     * stops credential stuffing -- and it gives **every account its own budget**, so one
     * address walking a username list is never limited by it. Each name is a fresh bucket,
     * and because a non-address key does not record, that address is never banned either.
     *
     * Replacing an address-keyed rule with an account-keyed one therefore removes
     * brute-force protection while looking like it tightens it. The two are complements:
     * one catches many addresses against one account, the other one address against many
     * accounts.
     *
     * **The pair has to be two rules** (#424). `RateLimit` uses the first entry in its
     * `config:` whose path matches and stops, so a second entry for the same path in the
     * same rule never runs. That was the pairing the docs showed, and this check used to
     * count it as covered. Now the later entry is reported as unreachable, and coverage
     * counts only the entry that runs.
     *
     * Both are warnings, not errors. Limiting by address only somewhere else, or in front of
     * the application entirely, is a legitimate configuration (#200).
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkRateKeyCoverage(array $plugins): array
    {
        $findings = [];
        $byAddress = [];
        $byOther = [];

        // Keyed by the lower-cased path, because rate-limit paths ignore case
        // (#426): `/login` in one rule and `/LOGIN` in another are one path.
        $shown = [];

        foreach ($plugins as $plugin) {
            if (($plugin['plugin'] ?? null) !== \Kanopi\Firewall\Plugins\RateLimit::class) {
                continue;
            }

            // A disabled rule limits nothing, so it covers nothing (#438). The
            // runtime reads a missing `enable` as on.
            if (($plugin['enable'] ?? true) === false) {
                continue;
            }

            $rules = is_array($plugin['config'] ?? null) ? $plugin['config'] : [];
            $default = is_array($plugin['metadata']['default_key'] ?? null)
                ? $plugin['metadata']['default_key']
                : null;
            // The entries before this one in the same rule, in order.
            $earlier = [];

            foreach ($rules as $rule) {
                if (!is_array($rule)) {
                    continue;
                }

                if (!is_string($rule['path'] ?? null)) {
                    continue;
                }

                $path = $rule['path'];
                $shadow = $this->shadowedBy($path, $earlier);
                $earlier[] = $path;

                if ($shadow !== null) {
                    $findings[] = $shadow === $path
                        ? Diagnosis::warning(
                            sprintf('Rule "%s" has more than one entry for %s; only the first ever runs', $this->nameOf($plugin), $path),
                            sprintf(
                                'A rate limit uses the first entry in its config: whose path matches, so the '
                                . 'later %1$s entry is never reached. To limit %1$s by address and by identity, '
                                . 'put each in its own rule (a separate plugin entry).',
                                $path
                            ),
                            'plugins/rate-limit.md#what-a-limit-counts-by'
                        )
                        : Diagnosis::warning(
                            sprintf('Rule "%s": the entry for %s never runs, because %s comes first and matches it', $this->nameOf($plugin), $path, $shadow),
                            sprintf(
                                'A rate limit uses the first entry in its config: whose path matches, and '
                                . 'patterns ignore case. Every request %1$s would match reaches %2$s instead. Put '
                                . '%1$s before %2$s, or in its own rule.',
                                $path,
                                $shadow
                            ),
                            'plugins/rate-limit.md#what-a-limit-counts-by'
                        );

                    continue;
                }

                $lower = strtolower($path);
                $shown[$lower] ??= $path;

                $key = is_array($rule['key'] ?? null) ? $rule['key'] : $default;

                if ($key === null) {
                    // Nothing declared: the default key includes the address.
                    $byAddress[$lower] = true;
                    continue;
                }

                $names = array_map(
                    static fn(mixed $c): string => is_string($c) ? strtolower(trim($c)) : '',
                    $key
                );

                if (in_array('client_ip', $names, true)) {
                    $byAddress[$lower] = true;
                } else {
                    $byOther[$lower] = true;
                }
            }
        }

        foreach (array_keys(array_diff_key($byOther, $byAddress)) as $lower) {
            $path = $shown[$lower];

            $findings[] = Diagnosis::warning(
                sprintf('%s is rate limited by identity, but not by address', $path),
                sprintf(
                    'Every value of that key gets its own budget, so one address trying many of '
                    . 'them is never limited -- and a non-address key does not ban an address '
                    . 'either. Add a second, looser rule for %s keyed on client_ip to keep '
                    . 'brute-force protection alongside it.',
                    $path
                ),
                'plugins/rate-limit.md#what-a-limit-counts-by'
            );
        }

        return $findings;
    }

    /**
     * Rules that cannot match anything.
     *
     * Constructing a plugin is what inspects its rules (#173), and the report
     * goes to the log. So this constructs each one against a handler of its own
     * and reads what came out, rather than reimplementing the inspection --
     * which would drift from the one that actually runs.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Plugin entries.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkRules(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            $class = is_string($plugin['plugin'] ?? null) ? ltrim($plugin['plugin'], '\\') : '';
            if ($class === '') {
                continue;
            }

            if (!class_exists($class)) {
                continue;
            }

            if (!in_array(PluginInterface::class, (array) class_implements($class), true)) {
                continue;
            }

            $rules = is_array($plugin['config'] ?? null) ? $plugin['config'] : [];
            if ($rules === []) {
                continue;
            }

            if (!array_is_list($rules)) {
                continue;
            }

            $known = $this->knownVariablesOf($class);

            if ($known === []) {
                continue;
            }

            foreach (RuleDiagnostics::inspect($rules, $known)['issues'] as $issue) {
                $findings[] = Diagnosis::error(
                    sprintf('Rule "%s" contains something that cannot match', $this->nameOf($plugin)),
                    sprintf(
                        '%s — %s',
                        json_encode($issue['rule'], JSON_UNESCAPED_SLASHES),
                        $issue['reason']
                    ),
                    'configuration/conditional-logic.md'
                );
            }
        }

        return $findings;
    }

    /**
     * Challenge and redirect rules that are served instead of a block rule (#489, #501).
     *
     * Buckets run in a fixed order: challenge, then redirect, then block. A request
     * matching a challenge or redirect rule **and** a block rule never reaches the
     * block. A challenge serves an interstitial, usually a 200 and on hosts that bill
     * per visit a billed one; a redirect sends a 30x, and records nothing unless it
     * says `record: true`. Where the operator wrote a rule expecting a 403 and a ban,
     * there is neither. Weights only sort within a bucket, so nothing in the block
     * rule can win this.
     *
     * Reported when the two can provably match one request (see `RuleOverlap`):
     * typically one scoped by path and the block scoped by user agent, which share no
     * variable to tell them apart. Once the earlier rule carries the block's
     * condition negated, or a bound the block's contradicts (`<= 10` beside `> 10`),
     * they cannot both match and this stays quiet. Anything the comparison cannot
     * reason about -- two regexes, `#all` -- counts as no overlap, so the error is a
     * missed overlap rather than an invented one.
     *
     * A challenge in front of a redirect is not a warning. A solved challenge skips
     * the challenge bucket, so the visitor still reaches the redirect: "prove you
     * are a person, then go there" is a common intent, not a rule that never runs.
     * It is a **notice**, though (#513): a later release runs the redirect bucket
     * before the challenge bucket, and then those requests are redirected without a
     * challenge. Same comparison, one notice per challenge rule naming every
     * redirect rule it runs in front of.
     *
     * Every rule must be a rule list the linter can read, enabled, and enforcing: a
     * `mode: log` rule serves nothing. One finding per earlier rule, naming every
     * block rule it hides.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkServedInsteadOfBlock(array $plugins): array
    {
        $earlier = ['challenge' => [], 'redirect' => []];
        $blocks = [];

        foreach ($plugins as $plugin) {
            $matcher = $this->enforcedMatcher($plugin);
            if ($matcher === null) {
                continue;
            }

            $response = $plugin['response'] ?? 'block';
            if ($response === 'block') {
                $blocks[] = [$plugin, $matcher];
            } elseif (is_string($response) && isset($earlier[$response])) {
                $earlier[$response][] = [$plugin, $matcher];
            }
        }

        $findings = [];

        foreach ($earlier as $response => $rules) {
            foreach ($rules as [$rule, $matcher]) {
                $hidden = [];

                foreach ($blocks as [$block, $blockMatcher]) {
                    if ($this->canBothMatch($rule, $matcher, $block, $blockMatcher)) {
                        $hidden[] = '"' . $this->nameOf($block) . '"';
                    }
                }

                if ($hidden === []) {
                    continue;
                }

                $findings[] = Diagnosis::warning(
                    sprintf(
                        '%s rule "%s" is served instead of block rule%s %s for requests matching both',
                        ucfirst($response),
                        $this->nameOf($rule),
                        count($hidden) === 1 ? '' : 's',
                        implode(', ', $hidden)
                    ),
                    $response === 'challenge'
                        ? 'Challenge rules run before block rules, whatever their weights, so those requests get the '
                        . 'challenge page rather than a 403, and nothing is written to the block list. To let the block win, add its '
                        . 'condition, negated, to the challenge rule in a `type: AND` group, or bound the challenge '
                        . 'so the two cannot both match.'
                        : 'Redirect rules run before block rules, whatever their weights, so those requests are sent to '
                        . '`metadata.redirect_to` rather than refused, and nothing is written to the block list unless the redirect '
                        . 'sets `metadata.record: true`. To let the block win, add its condition, negated, to the redirect rule '
                        . 'in a `type: AND` group, or bound the redirect so the two cannot both match.',
                    $response === 'challenge'
                        ? 'reference/evaluation-order.md#a-challenge-rule-beats-a-block-rule-on-the-same-request'
                        : 'reference/evaluation-order.md#a-redirect-rule-beats-a-block-rule-on-the-same-request'
                );
            }
        }

        foreach ($earlier['challenge'] as [$rule, $matcher]) {
            $redirects = [];

            foreach ($earlier['redirect'] as [$redirect, $redirectMatcher]) {
                if ($this->canBothMatch($rule, $matcher, $redirect, $redirectMatcher)) {
                    $redirects[] = '"' . $this->nameOf($redirect) . '"';
                }
            }

            if ($redirects === []) {
                continue;
            }

            $findings[] = Diagnosis::notice(
                sprintf(
                    'Challenge rule "%s" runs before redirect rule%s %s for requests matching both; a later release reverses that',
                    $this->nameOf($rule),
                    count($redirects) === 1 ? '' : 's',
                    implode(', ', $redirects)
                ),
                'Today those requests are challenged, and a visitor who passes is then redirected. A later release '
                . 'runs redirect rules before challenge rules, so they will be redirected without a challenge. If '
                . 'that is what you want, there is nothing to do. To keep a challenge in front of where they end up, '
                . 'challenge the destination instead: a challenge rule on the path in `metadata.redirect_to` runs '
                . "after the redirect in either order. To take the new order now, add the redirect's condition, "
                . 'negated, to the challenge rule in a `type: AND` group.',
                'reference/evaluation-order.md#a-challenge-rule-runs-before-a-redirect-rule-for-now'
            );
        }

        return $findings;
    }

    /**
     * What a rule matches on, if it enforces and the linter can read it.
     *
     * A rule list, as `RuleOverlap` reads one; or an `IpAddress` rule's address
     * list (#503). Anything else -- `Crs`, `RateLimit`, a plugin's own config shape
     * -- is not compared.
     *
     * @param array<string, mixed> $plugin
     *   A declared rule.
     *
     * @return array{0: string, 1: array<int, mixed>}|null
     *   `rules` or `addresses`, and the list.
     */
    private function enforcedMatcher(array $plugin): ?array
    {
        $rules = $this->enforcedRuleList($plugin);
        if ($rules !== null) {
            return ['rules', $rules];
        }

        if ($this->classOf($plugin) !== IpAddress::class || !$this->enforces($plugin)) {
            return null;
        }

        $addresses = $plugin['config'] ?? [];
        if (!is_array($addresses) || !array_is_list($addresses)) {
            return null;
        }

        $addresses = array_merge($this->sourceEntries($plugin), $addresses);

        return $addresses === [] ? null : ['addresses', $addresses];
    }

    /**
     * The entries a rule's `metadata.sources` contribute, without fetching anything (#502).
     *
     * A local list is read and decoded the way the runtime decodes it: `LocalFetcher`
     * for the bytes, `SourceLoader::pipeline()` for the format, selection, template and
     * validation. A remote one is read from the source cache if it is there. Nothing is
     * fetched and nothing is written: a linter that warmed the cache, or reached the
     * network, would be doing the firewall's job at the wrong time.
     *
     * A source that cannot be read this way -- remote and never fetched, missing,
     * malformed -- contributes nothing. That makes the comparison miss overlaps rather
     * than invent them, as everywhere else in it. Entries come first, as
     * `mergeSourceEntries()` puts them.
     *
     * @param array<string, mixed> $plugin
     *   A declared rule.
     *
     * @return array<int, mixed>
     *   Entries, in declaration order.
     */
    private function sourceEntries(array $plugin): array
    {
        $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
        $declared = $metadata['sources'] ?? null;
        if (!is_array($declared) || $declared === []) {
            return [];
        }

        try {
            $definitions = (new SourceManager())->definitions($declared);
        } catch (\Throwable) {
            return [];
        }

        $entries = [];
        $sourceLoader = new SourceLoader();
        $sourceCache = new SourceCache();

        foreach ($definitions as $definition) {
            try {
                $loaded = $definition->isRemote()
                    ? $sourceCache->entries($definition)
                    : $sourceLoader->pipeline($definition, (string) (new LocalFetcher())->fetch($definition)->body);
            } catch (\Throwable) {
                continue;
            }

            array_push($entries, ...array_values($loaded ?? []));
        }

        return $entries;
    }

    /**
     * Whether two rules can provably match one request.
     *
     * @param array<string, mixed> $a
     *   A declared rule.
     * @param array{0: string, 1: array<int, mixed>} $matcherA
     *   What it matches on.
     * @param array<string, mixed> $b
     *   Another.
     * @param array{0: string, 1: array<int, mixed>} $matcherB
     *   What that matches on.
     */
    private function canBothMatch(array $a, array $matcherA, array $b, array $matcherB): bool
    {
        [$kindA, $listA] = $matcherA;
        [$kindB, $listB] = $matcherB;

        return match (true) {
            $kindA === 'rules' && $kindB === 'rules' => RuleOverlap::canBothMatch($this->classOf($a), $listA, $this->classOf($b), $listB),
            $kindA === 'addresses' && $kindB === 'addresses' => RuleOverlap::canBothMatchAddresses($listA, $listB),
            $kindA === 'addresses' => RuleOverlap::canMatchBesideAddresses($listA, $this->classOf($b), $listB),
            default => RuleOverlap::canMatchBesideAddresses($listB, $this->classOf($a), $listA),
        };
    }

    /**
     * Whether a rule is enabled and enforcing: a `mode: log` rule serves nothing.
     *
     * @param array<string, mixed> $plugin
     *   A declared rule.
     */
    private function enforces(array $plugin): bool
    {
        if (!($plugin['enable'] ?? true)) {
            return false;
        }

        $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
        $mode = $metadata['mode'] ?? null;

        return !is_string($mode) || strtolower(trim($mode)) !== 'log';
    }

    /**
     * A plugin's rule list, as it runs, if it enforces and is a rule list at all.
     *
     * @param array<string, mixed> $plugin
     *   A declared rule.
     *
     * @return array<int, mixed>|null
     *   The rules, with what `RuleDiagnostics` repairs repaired; NULL to leave the
     *   plugin out.
     */
    private function enforcedRuleList(array $plugin): ?array
    {
        if (!$this->enforces($plugin)) {
            return null;
        }

        $rules = $plugin['config'] ?? [];
        if (!is_array($rules) || !array_is_list($rules)) {
            return null;
        }

        $known = $this->knownVariablesOf($this->classOf($plugin));
        if ($known === []) {
            return null;
        }

        $rules = array_merge($this->sourceEntries($plugin), $rules);
        if ($rules === []) {
            return null;
        }

        return array_values(RuleDiagnostics::inspect($rules, $known)['rules']);
    }

    /**
     * @param array<string, mixed> $plugin
     *   A declared rule.
     */
    private function classOf(array $plugin): string
    {
        return is_string($plugin['plugin'] ?? null) ? ltrim($plugin['plugin'], '\\') : '';
    }

    /**
     * A negated condition beside a plain one, where either is enough (#488).
     *
     * "Path is /search **or** user agent is **not** Lightpanda" is true for every
     * request that is not Lightpanda, on every path: the negated condition alone
     * matches nearly everything, and the plain one beside it says the author meant
     * something narrower. It comes from a common move: challenge rules run before
     * block rules, so to let a block win you add the block's signal, negated, to the
     * challenge rule. Done on a rule whose conditions are alternatives, it turns a
     * path-scoped challenge into a site-wide one, and that happened on a production
     * site with nothing to say so.
     *
     * Alternatives are a plugin's own `config:` list, which is first-match-wins (that
     * is `match_type: any` in the Drupal and WordPress UIs), and any `type: OR` group,
     * at any depth.
     *
     * Not reported:
     * - a negated `exists`: "no user agent, OR a blank one, OR a scanner's" is the
     *   deliberate idiom for a missing header;
     * - a list of only negated conditions: with nothing narrower beside it, matching
     *   everything but X is more likely what was meant ("any method but GET").
     *
     * A negation is a leading `!`, `negate: true`, the `not_equals` operator, or
     * `#none` / `matches: none` on a list of values (on a single value the rule
     * ignores it). Two of them cancel, as they do when the rule runs.
     *
     * A warning rather than an error: the rule does what it says, and sometimes that
     * is what was meant.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkNegationInOr(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            $class = is_string($plugin['plugin'] ?? null) ? ltrim($plugin['plugin'], '\\') : '';
            $rules = $plugin['config'] ?? null;
            // Only plugins whose config is a rule list: one that resolves no variables
            // -- IpAddress, whose config is bare addresses -- has no conditions to read.
            if (!is_array($rules)) {
                continue;
            }

            if ($rules === []) {
                continue;
            }

            if (!array_is_list($rules)) {
                continue;
            }

            if ($this->knownVariablesOf($class) === []) {
                continue;
            }

            foreach ($this->negatedAlternatives($rules) as $negated) {
                $findings[] = Diagnosis::warning(
                    sprintf('Rule "%s" matches nearly every request: a negated condition is one of its alternatives', $this->nameOf($plugin)),
                    sprintf(
                        '%s is true for every request it does not describe, and its siblings are alternatives to it, '
                        . 'so the rule matches all of those whatever the others say. To require both, put the '
                        . 'conditions in a `type: AND` group (`match_type: all` in the Drupal and WordPress UIs).',
                        implode(', ', array_map(
                            static fn(mixed $rule): string => (string) json_encode($rule, JSON_UNESCAPED_SLASHES),
                            $negated
                        ))
                    ),
                    'configuration/conditional-logic.md#a-negated-condition-among-alternatives'
                );
            }
        }

        return $findings;
    }

    /**
     * The negated conditions of each set of alternatives that also holds a plain one.
     *
     * @param array<array-key, mixed> $alternatives
     *   Conditions any one of which is enough.
     *
     * @return array<int, array<int, mixed>>
     *   One entry per offending set: its negated conditions, as written.
     */
    private function negatedAlternatives(array $alternatives): array
    {
        $offending = [];
        $negated = [];
        $plain = 0;

        foreach ($alternatives as $alternative) {
            if (is_array($alternative) && isset($alternative['type'], $alternative['rules']) && is_array($alternative['rules'])) {
                // A group is a condition here, and a narrowing one.
                ++$plain;

                if (is_string($alternative['type']) && strtoupper($alternative['type']) === 'OR') {
                    array_push($offending, ...$this->negatedAlternatives($alternative['rules']));
                } else {
                    foreach ($alternative['rules'] as $member) {
                        if (is_array($member) && isset($member['type'], $member['rules']) && is_array($member['rules'])) {
                            array_push($offending, ...$this->negatedAlternatives([$member]));
                        }
                    }
                }

                continue;
            }

            match ($this->negation($alternative)) {
                true => $negated[] = $alternative,
                false => ++$plain,
                null => null,
            };
        }

        if ($negated !== [] && $plain > 0) {
            array_unshift($offending, $negated);
        }

        return $offending;
    }

    /**
     * Whether a condition is negated, read the way `EvaluateTrait` reads it.
     *
     * @return bool|null
     *   TRUE for a negation that is not a negated `exists`, FALSE for a plain
     *   condition, NULL for a negated `exists` (the missing-header idiom) and for
     *   anything that is not a condition at all.
     */
    private function negation(mixed $rule): ?bool
    {
        if (is_string($rule)) {
            $expression = trim($rule);
            $bang = str_starts_with($expression, '!');
            $expression = $bang ? substr($expression, 1) : $expression;

            $matches = null;
            if (preg_match('/#(any|all|none|some)$/i', $expression, $mode) === 1) {
                $matches = strtolower($mode[1]);
                $expression = substr($expression, 0, -strlen($mode[0]));
            }

            // As `parseSimpleStringRule()` splits it: on the first `@`, then the first
            // `:`. Without an `@` it is `equals`, or a `>=`-style comparison whose value
            // has no `:` -- so no value here, and no list.
            if (str_contains($expression, '@')) {
                [$operator, $value] = array_pad(explode(':', explode('@', $expression, 2)[1], 2), 2, null);
                $operator = trim((string) $operator);
            } else {
                $operator = 'equals';
                $value = explode(':', $expression, 2)[1] ?? null;
            }

            // The value becomes a list -- the only thing a matches mode applies to --
            // when it has a comma and the operator is one that splits on it.
            $list = is_string($value) && str_contains($value, ',')
                && in_array($operator, ['in', 'matches_any', 'equals', 'contains', 'starts_with', 'ends_with'], true);
        } elseif (is_array($rule) && isset($rule['variable'], $rule['operator'])) {
            $bang = !empty($rule['negate']);
            $operator = is_string($rule['operator']) ? $rule['operator'] : '';
            $matches = is_string($rule['matches'] ?? null) ? strtolower($rule['matches']) : null;
            $list = is_array($rule['value'] ?? null);
        } else {
            return null;
        }

        // `none` negates only a list: on a single value `EvaluateTrait` ignores it.
        // Parenthesised: `xor` binds more loosely than `=`.
        $negated = ($bang xor $operator === 'not_equals' xor ($list && $matches === 'none'));

        if ($negated && $operator === 'exists') {
            return null;
        }

        return $negated;
    }

    /**
     * The rule variables a plugin class understands, without building one.
     *
     * `knownRuleVariables()` is an instance method, and the obvious way to reach
     * it is to construct the plugin -- which is what this did, and what made
     * linting anything but static.
     *
     * **Constructing a plugin touches the environment.** A rate limit rule
     * builds its storage backend, which opens a connection and creates its
     * table; a rule with `metadata.sources` fetches them. So `--lint` on a
     * production config, run from a laptop, created tables in that production
     * database and pulled every remote list -- from a command documented as
     * saying nothing about the environment, and reasonably expected to be safe
     * to run against anything.
     *
     * `newInstanceWithoutConstructor()` gives an object to call the method on
     * without any of that. Every implementation in this package returns a
     * constant list, so there is no constructor state to miss -- and a plugin
     * that does need some returns nothing rather than misreporting, which
     * leaves its rules uninspected instead of wrongly condemned.
     *
     * @param class-string $class
     *   The plugin class.
     *
     * @return array<int, string>
     *   Variables it understands, or empty when they cannot be read.
     */
    private function knownVariablesOf(string $class): array
    {
        try {
            $instance = (new \ReflectionClass($class))->newInstanceWithoutConstructor();
            $reflectionMethod = new \ReflectionMethod($instance, 'knownRuleVariables');

            $known = $reflectionMethod->invoke($instance);
        } catch (\Throwable) {
            return [];
        }

        if (!is_array($known)) {
            return [];
        }

        return array_values(array_filter($known, is_string(...)));
    }

    /**
     * Schedules that will not do what they say, or anything at all.
     *
     * A rule with an unreadable `active:` block refuses to start, which is
     * deliberate (#205) and expensive to discover in production. Every message
     * a schedule can throw is a static fact about the configuration, so all of
     * them are available here, before the deploy.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkSchedules(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];

            if (!isset($metadata['active'])) {
                continue;
            }

            try {
                $schedule = Schedule::fromMetadata($metadata['active']);
            } catch (\InvalidArgumentException $invalidArgumentException) {
                $findings[] = Diagnosis::error(
                    sprintf('Rule "%s" has a schedule that cannot be read', $this->nameOf($plugin)),
                    $invalidArgumentException->getMessage() . ' The rule will not start.',
                    'configuration/time-windows.md'
                );

                continue;
            }

            if (!$schedule instanceof Schedule || $schedule->isAlwaysActive()) {
                // Readable, and constraining nothing: `active: {}`, or an
                // `active:` holding only a timezone. The rule runs exactly as
                // it would with no schedule at all, which is not what somebody
                // who wrote one expects, and is silent in every other surface.
                $findings[] = Diagnosis::warning(
                    sprintf('Rule "%s" has an empty `active:` block', $this->nameOf($plugin)),
                    'It constrains nothing, so the rule runs at all times. Give it `days`, `hours`, '
                    . '`from` or `until`, or remove it.',
                    'configuration/time-windows.md'
                );

                continue;
            }

            $active = is_array($metadata['active']) ? $metadata['active'] : [];
            $declared = $active['timezone'] ?? null;

            if (is_string($declared) && trim($declared) !== '') {
                continue;
            }

            // The window is being read in UTC. That is a fixed default rather
            // than the host's zone, so it means the same thing everywhere the
            // config is deployed -- but "business hours" in UTC is hours off
            // for most of the world, and nothing about the configuration or
            // the logs would look wrong. Saying which zone it was read in is
            // the cheapest place to catch that (#205).
            $findings[] = Diagnosis::warning(
                sprintf('Rule "%s" is scheduled without naming a timezone', $this->nameOf($plugin)),
                "Its window is read in UTC. That is deliberate -- the server's zone is never used, "
                . 'so the rule means the same thing on every host -- but if the window means business '
                . 'hours somewhere, name that zone: `timezone: America/Los_Angeles`.',
                'configuration/time-windows.md'
            );
        }

        return $findings;
    }

    /**
     * Bot score rules pointing the wrong way up (#206).
     *
     * Cloudflare's bot score is **1 for a certain bot and 99 for a certain
     * human** -- the opposite direction to every other score in this library,
     * where high is bad. `bot_score > 30` reads like "block the bots" and
     * blocks everybody who is not one.
     *
     * The mistake is invisible afterwards. The rule matches, the block page is
     * served, the log says a rule fired, and the only symptom is that real
     * visitors are gone -- so this is worth catching in the one place it is
     * still cheap.
     *
     * Only on rules that refuse. `response: allow` with `bot_score > 30` is
     * "let the humans past", which is the same comparison meaning the right
     * thing.
     *
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkBotScoreDirection(array $plugins): array
    {
        $findings = [];

        foreach ($plugins as $plugin) {
            if (($plugin['plugin'] ?? null) !== \Kanopi\Firewall\Plugins\EdgeSignal::class) {
                continue;
            }

            // `record`, `redirect` and `mark` refuse nothing, and `allow` wants
            // the comparison this is looking for.
            if (!in_array($plugin['response'] ?? 'block', ['block', 'challenge'], true)) {
                continue;
            }

            $rules = is_array($plugin['config'] ?? null) ? $plugin['config'] : [];

            foreach ($rules as $rule) {
                $written = $this->botScoreComparison($rule);

                if ($written === null) {
                    continue;
                }

                $findings[] = Diagnosis::warning(
                    sprintf('Rule "%s" blocks traffic with a HIGH bot score', $this->nameOf($plugin)),
                    sprintf(
                        'A CDN bot score runs from 1 (certainly a bot) to 99 (certainly a human), so `%s` '
                        . 'refuses the visitors most likely to be people. To block bots, compare the other '
                        . 'way: `bot_score <= 5`.',
                        $written
                    ),
                    'plugins/edge-signals.md#the-scale-runs-the-other-way'
                );
            }
        }

        return $findings;
    }

    /**
     * A rule comparing `bot_score` upwards, written back as configured.
     *
     * Both shapes, because a check that only read the simple string form would
     * be silent on exactly the configuration somebody wrote carefully.
     *
     * @param mixed $rule
     *   One entry of the rule list.
     *
     * @return string|null
     *   The comparison, or NULL when the rule is not one.
     */
    private function botScoreComparison(mixed $rule): ?string
    {
        if (is_string($rule)) {
            return preg_match('/^\s*bot_score\s*(>=?)\s*(\d+)\s*$/', $rule, $matches) === 1
                ? trim($rule)
                : null;
        }

        if (!is_array($rule) || ($rule['variable'] ?? null) !== 'bot_score') {
            return null;
        }

        $operator = $rule['operator'] ?? null;

        if (!is_string($operator) || !in_array($operator, ['greater_than', 'greater_than_or_equal', '>', '>='], true)) {
            return null;
        }

        return sprintf('bot_score %s %s', $operator, is_scalar($rule['value'] ?? null) ? (string) $rule['value'] : '?');
    }

    /**
     * A block or lockdown page the firewall would refuse to start with (#452).
     *
     * `global.block_page`, `global.lockdown_page` and each rule's `metadata.block_page`,
     * with the checks `Firewall::create()` makes, one finding per problem.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration.
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkRefusalPages(array $config, array $plugins): array
    {
        $global = is_array($config['global'] ?? null) ? $config['global'] : [];
        $findings = [];

        $settings = [
            '`global.block_page`' => $global['block_page'] ?? null,
            '`global.lockdown_page`' => $global['lockdown_page'] ?? null,
        ];

        $merged = [];

        foreach ($plugins as $plugin) {
            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            $label = sprintf('`metadata.block_page` on rule "%s"', $this->nameOf($plugin));
            $settings[$label] = $metadata['block_page'] ?? null;
            $merged[$label] = BlockPage::mergedProblems($global['block_page'] ?? null, $metadata['block_page'] ?? null);
        }

        foreach ($settings as $label => $declared) {
            foreach ([...BlockPage::problems($declared), ...($merged[$label] ?? [])] as $problem) {
                $findings[] = Diagnosis::error(
                    $label . ' cannot be used: ' . $problem,
                    'The firewall refuses to start with it.',
                    'configuration/global.md#block-and-lockdown-pages'
                );
            }

            // A template that never shows the message shows the same words for
            // every rule, which may be the point -- so a warning (#456).
            if (BlockPage::templateLacksMessage($declared)) {
                $findings[] = Diagnosis::warning(
                    $label . ' has a template without {{page.message}}',
                    "Every block shows the template's own text, whatever message the page or the rule sets.",
                    'configuration/global.md#your-own-template'
                );
            }
        }

        return $findings;
    }

    /**
     * A `challenge.page` the firewall would refuse to start with (#451).
     *
     * The same checks `Firewall::create()` makes, reported one per line instead of as the
     * first exception: an unknown key, text that is not text, a language tag of the wrong
     * shape, CSS that would close its style block, a stylesheet that is not a path or an
     * `https:` URL.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration, for its `challenge:` section.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkChallengePage(array $config): array
    {
        $challenge = is_array($config['challenge'] ?? null) ? $config['challenge'] : [];

        $findings = array_map(
            static fn(string $problem): Diagnosis => Diagnosis::error(
                '`challenge.page` cannot be used: ' . $problem,
                'The firewall refuses to start with it while any rule uses `response: challenge`.',
                'plugins/challenges.md#wording-language-and-styling'
            ),
            ChallengePage::problems($challenge['page'] ?? null)
        );

        // Checked the way the firewall checks it at startup (#514).
        if (array_key_exists('cookie_path', $challenge)) {
            try {
                Firewall::challengeCookiePath($challenge['cookie_path']);
            } catch (ConfigurationException $configurationException) {
                $findings[] = Diagnosis::error(
                    '`challenge.cookie_path` cannot be used',
                    $configurationException->getMessage() . ' The firewall refuses to start with it while any rule uses `response: challenge`.',
                    'plugins/challenges.md#where-the-pass-is-sent'
                );
            }
        }

        // The same check, for the status the interstitial is sent with (#531).
        if (array_key_exists('status_code', $challenge)) {
            try {
                Firewall::challengeStatusCode($challenge['status_code']);
            } catch (ConfigurationException $configurationException) {
                $findings[] = Diagnosis::error(
                    '`challenge.status_code` cannot be used',
                    $configurationException->getMessage() . ' The firewall refuses to start with it while any rule uses `response: challenge`.',
                    'plugins/challenges.md#the-status-it-is-sent-with'
                );
            }
        }

        if (array_key_exists('retry_after', $challenge)) {
            try {
                Firewall::challengeRetryAfterSeconds($challenge['retry_after']);
            } catch (ConfigurationException $configurationException) {
                $findings[] = Diagnosis::error(
                    '`challenge.retry_after` cannot be used',
                    $configurationException->getMessage() . ' The firewall refuses to start with it while any rule uses `response: challenge`.',
                    'plugins/challenges.md#the-status-it-is-sent-with'
                );
            }
        }

        return $findings;
    }

    /**
     * `global.reverse_dns` settings the firewall would refuse to start with (#473).
     *
     * The same check `Firewall::create()` makes, from the same place, so the two cannot
     * disagree: a provider name that does not exist, `provider` and `resolver` both set, a
     * resolver class that cannot be loaded, an endpoint template that cannot make both
     * lookups.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration.
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules, for their `verify_provider`.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkReverseDns(array $config, array $plugins): array
    {
        $global = is_array($config['global'] ?? null) ? $config['global'] : [];

        return array_map(
            static fn(string $problem): Diagnosis => Diagnosis::error(
                'global.reverse_dns cannot be used: ' . $problem,
                'The firewall refuses to start with it.',
                'configuration/reverse-dns.md'
            ),
            ReverseDnsSettings::problems($global, $plugins)
        );
    }

    /**
     * Challenge rules asking for a longer pass than `challenge.ttl` allows (#367).
     *
     * `challenge.ttl` is the default for challenge rules that name no lifetime **and** the
     * ceiling for the ones that do — including the lifetime posted back by the interstitial,
     * which is the reason it is a ceiling and not just a default. A rule declaring more than
     * the ceiling is clamped at runtime and logs a warning when it fires; that log line is on
     * a running site, arrives one request at a time, and says nothing before the deploy.
     *
     * Reported as a warning rather than an error because the firewall works either way: the
     * pass is shorter than the rule asked for, so visitors are challenged again sooner. It is
     * a rule that does not do what it says, which is worth one line in CI.
     *
     * Only `response: challenge` rules. On a block or record rule
     * `default_expiration_time` is a ban length and has nothing to do with this.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration, for its `challenge:` section.
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkChallengeTtl(array $config, array $plugins): array
    {
        $challenge = is_array($config['challenge'] ?? null) ? $config['challenge'] : [];
        $declared = $challenge['ttl'] ?? null;
        $findings = [];

        if ($declared !== null && !is_numeric($declared)) {
            // Treated as absent at runtime rather than cast to zero, which is the
            // right behaviour and an invisible one: the firewall runs on the
            // built-in hour and nothing says the key was discarded.
            $findings[] = Diagnosis::warning(
                '`challenge.ttl` is not a number',
                'It is ignored, and challenge passes last the built-in 3600 seconds. '
                . 'Give it a whole number of seconds.',
                'plugins/challenges.md'
            );
        }

        $ceiling = is_numeric($declared) ? (int) $declared : 0;
        if ($ceiling <= 0) {
            $ceiling = 3600;
        }

        foreach ($plugins as $plugin) {
            if (($plugin['response'] ?? 'block') !== 'challenge') {
                continue;
            }

            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            $wanted = $metadata['default_expiration_time'] ?? null;
            if (!is_numeric($wanted)) {
                continue;
            }

            if ((int) $wanted <= $ceiling) {
                continue;
            }

            $findings[] = Diagnosis::warning(
                sprintf('Rule "%s" asks for a longer challenge pass than `challenge.ttl` allows', $this->nameOf($plugin)),
                sprintf(
                    'It sets `default_expiration_time: %d` and the ceiling is %d seconds, so its passes '
                    . 'last %d. Raise `challenge.ttl`, or lower the rule to match it.',
                    (int) $wanted,
                    $ceiling,
                    $ceiling
                ),
                'plugins/challenges.md'
            );
        }

        return $findings;
    }

    /**
     * Challenge rules answered by the math provider (#487).
     *
     * The math interstitial asks "What is A + B?" in the page, so anything that reads
     * the page passes: it stops clients that do not parse HTML, and nothing else. That is
     * true of the provider however it is built, which is why this is a lint finding and
     * not a fix.
     *
     * Reported for each rule whose challenge the math provider would answer: the ones
     * naming it in `metadata.challenge_provider`, and the ones that name nothing while
     * `challenge.provider` is `math` or unset. Unset is the case that matters most,
     * because `math` is the default and an operator who never chose it never read why
     * they might not want it. One finding for all of them, since the advice is the same.
     *
     * A warning, not an error: on a rule meant only to slow the laziest crawlers, it is a
     * reasonable choice. Not reported when nothing challenges, because then the provider
     * is never asked.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration, for its `challenge:` section.
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkMathProvider(array $config, array $plugins): array
    {
        $challenge = is_array($config['challenge'] ?? null) ? $config['challenge'] : [];
        $declared = $challenge['provider'] ?? null;
        $default = is_string($declared) && $declared !== '' ? $declared : 'math';

        $rules = [];
        foreach ($plugins as $plugin) {
            if (($plugin['response'] ?? 'block') !== 'challenge') {
                continue;
            }

            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            $provider = $metadata['challenge_provider'] ?? null;
            $provider = is_string($provider) && $provider !== '' ? $provider : $default;

            if ($provider === 'math' || ltrim($provider, '\\') === MathChallengeProvider::class) {
                $rules[] = '"' . $this->nameOf($plugin) . '"';
            }
        }

        if ($rules === []) {
            return [];
        }

        $options = $this->mathOptions($challenge, $default);
        $maxAttempts = $options['max_attempts'] ?? MathChallengeProvider::DEFAULT_MAX_ATTEMPTS;
        $findings = [];

        // The provider refuses to construct with it, so the firewall would not
        // start. Said here too, so it is found before the deploy (#511).
        if (!is_int($maxAttempts) || $maxAttempts < 1 || $maxAttempts > MathChallengeProvider::MAX_ATTEMPTS_CEILING) {
            $findings[] = Diagnosis::error(
                sprintf(
                    "The math challenge's `max_attempts` must be a whole number from 1 to %d, got %s",
                    MathChallengeProvider::MAX_ATTEMPTS_CEILING,
                    is_scalar($maxAttempts) ? var_export($maxAttempts, true) : get_debug_type($maxAttempts)
                ),
                'It is how many answers one question takes before it is refused. Leave it out for the default, '
                . MathChallengeProvider::DEFAULT_MAX_ATTEMPTS . '. The firewall will not start with this value.',
                'plugins/challenges.md#built-in-providers'
            );
            $maxAttempts = MathChallengeProvider::DEFAULT_MAX_ATTEMPTS;
        }

        $findings[] = Diagnosis::warning(
            sprintf(
                'The math challenge only stops clients that do not read the page: %s',
                implode(', ', $rules)
            ),
            'The question is in the page, so a script that reads it and adds two numbers passes. '
            . sprintf('Guessing is capped at %d answers per question, which only makes a guesser fetch more pages. ', $maxAttempts)
            . ($declared === null || $declared === ''
                ? '`math` is the provider when `challenge.provider` is not set. '
                : '')
            . 'Use `altcha` for a challenge that costs a bot real work with no third party involved: '
            . 'set `challenge.provider: altcha`, or `metadata.challenge_provider: altcha` on the rule.',
            'plugins/challenges.md#built-in-providers'
        );

        return $findings;
    }

    /**
     * The math provider's options, read the way `ChallengeProviderRegistry::optionsFor()` reads them.
     *
     * A `math:` block wins; otherwise a flat `provider_options` belongs to math
     * only when math is the default provider.
     *
     * @param array<mixed> $challenge
     *   The `challenge:` section.
     * @param string $default
     *   The default provider's name.
     *
     * @return array<mixed>
     *   The options, or an empty array.
     */
    private function mathOptions(array $challenge, string $default): array
    {
        $options = is_array($challenge['provider_options'] ?? null) ? $challenge['provider_options'] : [];

        if (is_array($options['math'] ?? null)) {
            return $options['math'];
        }

        return $default === 'math' || ltrim($default, '\\') === MathChallengeProvider::class ? $options : [];
    }

    /**
     * Tarpit rules that would hold more workers than the site has (#329).
     *
     * `TarpitGate` caps how many holds run at once, and the number that matters is
     * `pm.max_children`, which nothing here can see. What it can see is the shape of the
     * mistake: a cap that is large, a hold that is long, or the two multiplied.
     *
     * Reported as warnings rather than errors because none of it is wrong on its own — a
     * cap of 50 is fine on a pool of 400 — and this cannot know which. What it can do is
     * make the operator do the arithmetic before the deploy rather than during an incident.
     *
     * The unambiguous case is an error: a tarpit rule that names no duration is a rule
     * that holds a worker and, because a hold of zero is read as the minimum, does the
     * slowest possible version of nothing.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration, for its `tarpit:` section.
     * @param array<int, array<string, mixed>> $plugins
     *   The declared rules.
     *
     * @return array<int, Diagnosis>
     *   Findings.
     */
    private function checkTarpit(array $config, array $plugins): array
    {
        $tarpits = array_values(array_filter(
            $plugins,
            static fn(array $plugin): bool => ($plugin['response'] ?? 'block') === 'tarpit'
        ));

        if ($tarpits === []) {
            return [];
        }

        $findings = [];
        $tarpit = is_array($config['tarpit'] ?? null) ? $config['tarpit'] : [];
        $maxConcurrent = is_numeric($tarpit['max_concurrent'] ?? null)
            ? (int) $tarpit['max_concurrent']
            : TarpitGate::DEFAULT_MAX_CONCURRENT;
        $maxSeconds = is_numeric($tarpit['max_seconds'] ?? null)
            ? (int) $tarpit['max_seconds']
            : TarpitGate::DEFAULT_MAX_SECONDS;

        foreach ($tarpits as $plugin) {
            $metadata = is_array($plugin['metadata'] ?? null) ? $plugin['metadata'] : [];
            $seconds = $metadata['tarpit_seconds'] ?? null;

            if (!is_numeric($seconds) || (int) $seconds < 1) {
                $findings[] = Diagnosis::error(
                    sprintf('Rule "%s" is a tarpit that names no duration', $this->nameOf($plugin)),
                    'Give it `metadata.tarpit_seconds`. A hold of zero is read as one second, so the rule '
                    . 'takes a worker out of the pool to achieve nothing.',
                    'plugins/tarpit.md'
                );

                continue;
            }

            if ((int) $seconds > $maxSeconds) {
                $findings[] = Diagnosis::warning(
                    sprintf('Rule "%s" asks for a longer hold than tarpit.max_seconds allows', $this->nameOf($plugin)),
                    sprintf(
                        'It sets `tarpit_seconds: %d` and the ceiling is %d, so its holds last %d. Raise '
                        . '`tarpit.max_seconds`, or lower the rule to match it.',
                        (int) $seconds,
                        $maxSeconds,
                        $maxSeconds
                    ),
                    'plugins/tarpit.md'
                );
            }
        }

        // The arithmetic that matters, done once rather than per rule: this many workers can
        // be held, for this long, and if that number is close to `pm.max_children` the tarpit
        // is the outage rather than the defence.
        $findings[] = Diagnosis::warning(
            sprintf('Tarpit rules can hold %d workers at once', $maxConcurrent),
            sprintf(
                'For up to %ds each. Check that against your `pm.max_children` — a cap near the size of '
                . 'the worker pool means a handful of requests can take the site down, which is the '
                . 'failure a tarpit is supposed to prevent rather than cause. A tenth of the pool is a '
                . 'reasonable starting point.',
                $maxSeconds
            ),
            'plugins/tarpit.md'
        );

        return $findings;
    }
}
