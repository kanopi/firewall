<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Diagnostics;

use Kanopi\Firewall\Challenge\MathChallengeProvider;
use Kanopi\Firewall\Diagnostics\ConfigLinter;
use Kanopi\Firewall\Diagnostics\Diagnosis;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Static analysis of a configuration (#216).
 *
 * The counterpart to `DoctorTest`. Nothing here touches the environment,
 * because none of these answers depend on it: a rule that cannot match cannot
 * match on any machine.
 */
class ConfigLinterTest extends AbstractTestCase
{
    /**
     * @param array<string, mixed> $config
     *
     * @return array<int, Diagnosis>
     */
    private function lint(array $config): array
    {
        return (new ConfigLinter([$config]))->run();
    }

    /**
     * @param array<int, Diagnosis> $findings
     *
     * @return array<int, string>
     */
    private function titles(array $findings, ?string $status = null): array
    {
        $matching = $status === null
            ? $findings
            : array_filter($findings, static fn(Diagnosis $d): bool => $d->status === $status);

        return array_values(array_map(static fn(Diagnosis $d): string => $d->title, $matching));
    }

    /**
     * @return array<string, mixed>
     */
    private function goodConfig(): array
    {
        return [
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'block',
                'enable' => true,
                'metadata' => ['name' => 'admin-paths'],
                'config' => ['path:/wp-admin'],
            ]],
        ];
    }

    /**
     * A configuration with nothing wrong says so, and says what it looked at.
     */
    public function testACleanConfigReportsWhatWasInspected(): void
    {
        $findings = $this->lint($this->goodConfig());

        $this->assertSame([], $this->titles($findings, Diagnosis::ERROR));
        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
        $this->assertContains('1 rule inspected', $this->titles($findings));
    }

    /**
     * A rule naming a variable that does not exist cannot match.
     *
     * #173 already detects this at construction; the linter's contribution is
     * answering before a firewall is running, from the config alone.
     */
    public function testAnUnknownVariableIsAnError(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = ['nonsense.thing:x'];

        $errors = $this->titles($this->lint($config), Diagnosis::ERROR);

        $this->assertSame(['Rule "admin-paths" contains something that cannot match'], $errors);
    }

    /**
     * A wildcard in an exact-match rule matches literally, and never matches.
     *
     * `path:/wp-admin/*` reads like a glob and is not one. Nothing about it
     * looks wrong -- the variable is valid, so #173's inspection passes it.
     */
    public function testAWildcardInAnExactMatchIsAWarning(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = ['path:/wp-admin/*'];

        $warnings = $this->titles($this->lint($config), Diagnosis::WARNING);

        $this->assertSame(
            ['Rule "admin-paths" compares exactly against a value containing *'],
            $warnings
        );
    }

    /**
     * The `@operator` forms mean what they say and are left alone.
     */
    public function testAWildcardIsNotFlaggedWhenAnOperatorIsUsed(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = ['path@regex:/^\\/wp-admin\\/.*$/', 'path@contains:*'];

        $this->assertSame([], $this->titles($this->lint($config), Diagnosis::WARNING));
    }

    /**
     * Two rules given the same name.
     */
    public function testDuplicateNamesAreReported(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][] = $config['plugins'][0];

        $this->assertContains(
            'Two rules are named "admin-paths"',
            $this->titles($this->lint($config), Diagnosis::WARNING)
        );
    }

    /**
     * Two unnamed rules of the same class are not a duplicate-name problem.
     *
     * They both resolve to the class name, which is the default and #182's
     * business, not a mistake in this configuration.
     */
    public function testUnnamedRulesAreNotReportedAsDuplicates(): void
    {
        $config = $this->goodConfig();
        unset($config['plugins'][0]['metadata']);
        $config['plugins'][] = $config['plugins'][0];

        $this->assertSame([], array_filter(
            $this->titles($this->lint($config), Diagnosis::WARNING),
            static fn(string $t): bool => str_contains($t, 'named')
        ));
    }

    /**
     * A rule list with nothing in it can never match.
     */
    public function testAnEmptyRuleListIsReported(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = [];

        $this->assertContains(
            'Rule "admin-paths" has an empty rule list',
            $this->titles($this->lint($config), Diagnosis::WARNING)
        );
    }

    /**
     * An empty list is fine when the rules come from a source.
     */
    public function testAnEmptyRuleListIsFineWithSources(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = [];
        $config['plugins'][0]['metadata']['sources'] = ['/tmp/list.txt'];

        $this->assertSame([], array_filter(
            $this->titles($this->lint($config), Diagnosis::WARNING),
            static fn(string $t): bool => str_contains($t, 'empty rule list')
        ));
    }

    /**
     * A disabled rule with an empty list is not a problem.
     */
    public function testADisabledRuleWithNoRulesIsNotReported(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = [];
        $config['plugins'][0]['enable'] = false;

        $this->assertSame([], array_filter(
            $this->titles($this->lint($config), Diagnosis::WARNING),
            static fn(string $t): bool => str_contains($t, 'empty rule list')
        ));
    }

    /**
     * An allow rule matching every address makes everything after it dead.
     *
     * The one shadowing case reported, because it is the one that needs no
     * interpretation: allow rules are consulted first, and `0.0.0.0/0` matches
     * every client there is.
     */
    public function testAnAllowAllRuleShadowsEverythingAfterIt(): void
    {
        $config = $this->goodConfig();
        array_unshift($config['plugins'], [
            'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
            'response' => 'allow',
            'weight' => -100,
            'enable' => true,
            'metadata' => ['name' => 'everyone'],
            'config' => ['0.0.0.0/0'],
        ]);

        $this->assertContains(
            'Rule "everyone" allows every request',
            $this->titles($this->lint($config), Diagnosis::ERROR)
        );
    }

    /**
     * A narrow allow rule shadows nothing.
     *
     * The check must not fire on the ordinary case, which is an allow list
     * ahead of the block rules — that is how the firewall is meant to be used.
     */
    public function testANarrowAllowRuleIsNotShadowing(): void
    {
        $config = $this->goodConfig();
        array_unshift($config['plugins'], [
            'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
            'response' => 'allow',
            'weight' => -100,
            'enable' => true,
            'metadata' => ['name' => 'office'],
            'config' => ['198.51.100.0/24'],
        ]);

        $this->assertSame([], $this->titles($this->lint($config), Diagnosis::ERROR));
    }

    /**
     * An allow-all with nothing after it is not shadowing anything.
     */
    public function testAnAllowAllWithNothingAfterItIsNotReported(): void
    {
        $config = [
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
                'response' => 'allow',
                'enable' => true,
                'config' => ['0.0.0.0/0'],
            ]],
        ];

        $this->assertSame([], $this->titles($this->lint($config), Diagnosis::ERROR));
    }

    /**
     * A configuration with no rules at all allows everything.
     */
    public function testAConfigWithNoRulesIsAWarning(): void
    {
        $findings = $this->lint(['global' => ['mode' => 'block'], 'plugins' => []]);

        $this->assertSame(['No rules are configured'], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * A config file that could not be read is an error.
     */
    public function testAConfigThatFailedToLoadIsAnError(): void
    {
        $findings = (new ConfigLinter([sys_get_temp_dir() . '/definitely-not-here-' . uniqid() . '.yml']))->run();

        $this->assertNotSame([], array_filter(
            $this->titles($findings, Diagnosis::ERROR),
            static fn(string $t): bool => str_contains($t, 'failed to load')
        ));
    }

    /**
     * A config that loaded with a warning, such as a retired preset, is a warning (#500).
     */
    public function testAConfigThatLoadedWithAWarningIsAWarning(): void
    {
        $file = sys_get_temp_dir() . '/fw-lint-retired-' . uniqid() . '.yml';
        file_put_contents($file, "retired: 'Use the other one.'\n");

        try {
            $findings = (new ConfigLinter([$file]))->run();
        } finally {
            @unlink($file);
        }

        $warnings = array_values(array_filter(
            $findings,
            static fn(Diagnosis $d): bool => $d->status === Diagnosis::WARNING && str_contains($d->title, 'loaded with a warning')
        ));
        $this->assertCount(1, $warnings);
        $this->assertStringContainsString('Use the other one.', (string) $warnings[0]->detail);
    }

    /**
     * Junk among the plugins is stepped over.
     */
    public function testMalformedEntriesAreSkipped(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][] = 'not a plugin map';
        $config['plugins'][] = ['plugin' => 'Not\\A\\Real\\Class', 'config' => []];
        $config['plugins'][] = ['plugin' => \stdClass::class, 'config' => []];

        $findings = $this->lint($config);

        $this->assertNotSame([], $findings, 'It produced a report rather than dying');
    }

    /**
     * Every odd shape a hand-edited config can hold is stepped over.
     *
     * A linter is run on configs somebody is unsure about, so the shapes below
     * are its working conditions rather than edge cases: a name that is not a
     * string, `config:` written as a scalar, a rule that is not a string, an
     * entry with no class, a class that does not exist, one that is not a
     * plugin, and one whose constructor throws.
     */
    public function testEveryMalformedShapeIsSteppedOver(): void
    {
        $config = [
            'global' => ['mode' => 'block'],
            'plugins' => [
                // A name that is not a string, and rules that are not strings.
                [
                    'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                    'response' => 'block',
                    'enable' => true,
                    'metadata' => ['name' => 123],
                    'config' => [42, ['nested' => true], 'path:/ok'],
                ],
                // `config:` as a scalar, and a name explicitly set to empty --
                // which is not a name, so it is not two rules sharing one.
                [
                    'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                    'response' => 'block',
                    'enable' => true,
                    'metadata' => ['name' => ''],
                    'config' => 'not a list',
                ],
                [
                    'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                    'response' => 'block',
                    'enable' => true,
                    'metadata' => ['name' => ''],
                    'config' => ['path:/also-ok'],
                ],
                // An allow rule whose class has no known catch-all form.
                [
                    'plugin' => 'Kanopi\\Firewall\\Plugins\\UserAgent',
                    'response' => 'allow',
                    'enable' => true,
                    'config' => ['bot'],
                ],
                // No class at all, a class that does not exist, and one that is
                // not a plugin.
                ['response' => 'block', 'enable' => true, 'config' => []],
                ['plugin' => 'Not\\A\\Real\\Class', 'config' => []],
                ['plugin' => \stdClass::class, 'config' => []],
                // A plugin whose constructor throws: the doctor's question,
                // not the linter's.
                ['plugin' => \Kanopi\Firewall\Tests\Plugins\TestThrowingPlugin::class, 'config' => []],
            ],
        ];

        $findings = $this->lint($config);

        $this->assertNotSame([], $findings, 'It produced a report rather than dying');

        // Some of these *are* reported, and correctly: a rule of `42` or a
        // nested map cannot match anything, which is the linter doing its job
        // rather than tripping over the shape. What matters is that it reached
        // the end and said something about each plugin it could read.
        $this->assertNotSame(
            [],
            array_filter(
                $this->titles($findings, Diagnosis::ERROR),
                static fn(string $t): bool => str_contains($t, 'cannot match')
            ),
            'A rule that is not a rule is reported rather than skipped silently'
        );

        $this->assertSame(
            [],
            array_filter(
                $this->titles($findings, Diagnosis::WARNING),
                static fn(string $t): bool => str_contains($t, 'Two rules are named')
            ),
            'Two rules with an empty name are not two rules sharing a name'
        );
    }

    /**
     * A rule list written as a map is left alone.
     *
     * `config:` is a list. Written as a map -- `config: { a: "path:/x" }` --
     * the rule inspection cannot read it as rules, and guessing at the shape
     * would produce complaints about a config whose real problem is elsewhere.
     */
    public function testARuleListWrittenAsAMapIsSkipped(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][0]['config'] = ['first' => 'nonsense.thing:x'];

        $this->assertSame(
            [],
            array_filter(
                $this->titles($this->lint($config), Diagnosis::ERROR),
                static fn(string $t): bool => str_contains($t, 'cannot match')
            ),
            'A keyed map is not inspected as a rule list'
        );
    }

    /**
     * A class that cannot be instantiated at all is skipped.
     *
     * `AbstractPluginBase` passes both earlier checks -- it exists, and it
     * implements the interface -- and then cannot be reflected into an
     * instance. Naming a base class in `plugins:` is an ordinary mistake, and
     * the linter has to survive it rather than fatal on the reflection.
     */
    public function testAnAbstractPluginClassIsSkipped(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][] = [
            'plugin' => \Kanopi\Firewall\Plugins\AbstractPluginBase::class,
            'response' => 'block',
            'enable' => true,
            'config' => ['nonsense.thing:x'],
        ];

        $findings = $this->lint($config);

        $this->assertNotSame([], $findings, 'It produced a report rather than dying');
        $this->assertSame(
            [],
            array_filter(
                $this->titles($findings, Diagnosis::ERROR),
                static fn(string $t): bool => str_contains($t, 'cannot match')
            ),
            'Its rules are left uninspected rather than wrongly condemned'
        );
    }

    /**
     * A plugin whose declared variables are not a list is declined.
     *
     * `knownRuleVariables()` is reached by reflection, so nothing enforces its
     * return type at the call site — a plugin outside this package can return
     * anything. Declining leaves its rules uninspected, which is the safe
     * direction: the alternative is condemning valid rules on the strength of
     * a value that was never a variable list.
     */
    public function testAPluginWithUnreadableVariablesIsDeclined(): void
    {
        $config = $this->goodConfig();
        $config['plugins'][] = [
            'plugin' => \Kanopi\Firewall\Tests\Plugins\TestOddVariablesPlugin::class,
            'response' => 'block',
            'enable' => true,
            'config' => ['nonsense.thing:x'],
        ];

        $this->assertSame(
            [],
            array_filter(
                $this->titles($this->lint($config), Diagnosis::ERROR),
                static fn(string $t): bool => str_contains($t, 'cannot match')
            )
        );
    }

    /**
     * Linting touches nothing.
     *
     * It read #173's rule inspection by *constructing* each plugin, and
     * constructing a plugin touches the environment: a rate limit rule builds
     * its storage backend, which opens a connection and creates its table.
     *
     * So `--lint` against a production config, run from a laptop, created
     * tables in that production database -- from a command documented as
     * saying nothing about the environment and reasonably expected to be safe
     * to run against anything.
     */
    public function testLintingDoesNotCreateADatabase(): void
    {
        $database = sys_get_temp_dir() . '/fw-lint-sideeffect-' . uniqid() . '.sqlite';

        $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\RateLimit',
                'response' => 'block',
                'enable' => true,
                'metadata' => ['storage' => [
                    'type' => 'Kanopi\\Firewall\\RateLimitStorage\\DatabaseRateLimitStorage',
                    'config' => ['connection' => ['driver' => 'pdo_sqlite', 'path' => $database]],
                ]],
                'config' => [],
            ]],
        ]);

        $this->assertFileDoesNotExist($database, 'Linting must not build storage backends');

        @unlink($database);
    }

    /**
     * Nor does it fetch a rule source.
     *
     * The same cause: building a plugin loads its `metadata.sources`. A linter
     * that pulled every remote list somebody had configured would be a poor
     * thing to run in a loop, or against somebody else's config.
     */
    public function testLintingDoesNotFetchSources(): void
    {
        $list = sys_get_temp_dir() . '/fw-lint-list-' . uniqid() . '.txt';
        file_put_contents($list, "203.0.113.9\n");

        $cache = sys_get_temp_dir() . '/kanopi-firewall-sources';
        $before = is_dir($cache) ? count(glob($cache . '/*') ?: []) : 0;

        $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
                'response' => 'block',
                'enable' => true,
                'metadata' => ['sources' => [$list]],
                'config' => [],
            ]],
        ]);

        $after = is_dir($cache) ? count(glob($cache . '/*') ?: []) : 0;

        $this->assertSame($before, $after, 'Linting must not fetch rule sources');

        @unlink($list);
    }

    /**
     * A rate limit rule, as the linter reads it.
     *
     * @param array<int, array<string, mixed>> $rules
     * @param array<int, mixed>|null           $default
     *
     * @return array<int, Diagnosis>
     */
    private function lintRateRules(array $rules, ?array $default = null): array
    {
        $metadata = ['name' => 'limits'];

        if ($default !== null) {
            $metadata['default_key'] = $default;
        }

        return $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\RateLimit::class,
                'response' => 'block',
                'enable' => true,
                'metadata' => $metadata,
                'config' => $rules,
            ]],
        ]);
    }

    /**
     * Counting by account without also counting by address is the quiet hole.
     *
     * Every value of an identity key gets its own budget, so one address
     * walking a username list is never limited by it -- and because a
     * non-address key does not record an offense, that address is never banned
     * either. Somebody who *replaces* their IP-keyed rule with an account-keyed
     * one has removed brute-force protection while believing they tightened it,
     * which is exactly the shape a linter exists to catch (#200).
     */
    public function testAnIdentityKeyWithoutAnAddressKeyWarns(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 5, 'sample' => 300, 'key' => ['post.name']],
        ]);

        $this->assertSame(
            ['/login is rate limited by identity, but not by address'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * Two entries for one path in one rule are not a pair (#424).
     *
     * `RateLimit` uses the first entry whose path matches and stops, so the address-keyed
     * entry below never runs. This used to be silent, and it was the shape the docs showed.
     */
    public function testTwoEntriesForOnePathInOneRuleAreNotAPair(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 5, 'sample' => 300, 'key' => ['post.name']],
            ['path' => '/login', 'rate' => 50, 'sample' => 300],
        ]);

        $this->assertSame(
            [
                'Rule "limits" has more than one entry for /login; only the first ever runs',
                '/login is rate limited by identity, but not by address',
            ],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * The unreachable entry is reported whichever key it has.
     */
    public function testAnUnreachableAddressEntryIsReportedEvenWhenItComesFirst(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 50, 'sample' => 300],
            ['path' => '/login', 'rate' => 5, 'sample' => 300, 'key' => ['post.name']],
        ]);

        // The address entry runs, so /login is covered by address; the identity
        // entry never does.
        $this->assertSame(
            ['Rule "limits" has more than one entry for /login; only the first ever runs'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * The pair as two rules is the supported shape, so it is silent.
     */
    public function testAnIdentityRuleAlongsideAnAddressRuleIsFine(): void
    {
        $rule = static fn(array $config): array => [
            'plugin' => \Kanopi\Firewall\Plugins\RateLimit::class,
            'response' => 'block',
            'enable' => true,
            'config' => [$config],
        ];

        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [
                $rule(['path' => '/login', 'rate' => 5, 'sample' => 300, 'key' => ['post.name']]) + ['metadata' => ['name' => 'by account']],
                $rule(['path' => '/login', 'rate' => 50, 'sample' => 300]) + ['metadata' => ['name' => 'by address']],
            ],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * An earlier pattern that certainly covers a later entry hides it, and the warning
     * names which (#437). Coverage is then judged by the entry that runs, so the example
     * no longer reports "identity, but not by address" -- the reverse of what happens.
     *
     * @param array<int, array<string, mixed>> $rules
     * @param array<int, string> $expected
     */
    #[DataProvider('shadowedEntries')]
    public function testAnEntryAnEarlierPatternCoversIsReported(array $rules, array $expected): void
    {
        $this->assertSame($expected, $this->titles($this->lintRateRules($rules), Diagnosis::WARNING));
    }

    /**
     * @return array<string, array{array<int, array<string, mixed>>, array<int, string>}>
     */
    public static function shadowedEntries(): array
    {
        $never = static fn(string $later, string $earlier): string
            => sprintf('Rule "limits": the entry for %s never runs, because %s comes first and matches it', $later, $earlier);

        return [
            'a wildcard before an exact path' => [
                [['path' => '/log*', 'rate' => 50], ['path' => '/login', 'rate' => 5, 'key' => ['post.name']]],
                [$never('/login', '/log*')],
            ],
            'a case variant' => [
                [['path' => '/login', 'rate' => 50], ['path' => '/LOGIN', 'rate' => 5, 'key' => ['post.name']]],
                [$never('/LOGIN', '/login')],
            ],
            'a catch-all before a wildcard' => [
                [['path' => '*', 'rate' => 50], ['path' => '/api/*', 'rate' => 5]],
                [$never('/api/*', '*')],
            ],
            'a wider prefix before a narrower wildcard' => [
                [['path' => '/api*', 'rate' => 50], ['path' => '/api/v1/*', 'rate' => 5]],
                [$never('/api/v1/*', '/api*')],
            ],
            'a wildcard with a star inside, twice' => [
                [['path' => '/api/*/users', 'rate' => 50], ['path' => '/API/*/users', 'rate' => 5]],
                [$never('/API/*/users', '/api/*/users')],
            ],
            'an exact duplicate keeps its own wording' => [
                [['path' => '/login', 'rate' => 50], ['path' => '/login', 'rate' => 5]],
                ['Rule "limits" has more than one entry for /login; only the first ever runs'],
            ],
        ];
    }

    /**
     * Only what is certain is reported.
     *
     * @param array<int, array<string, mixed>> $rules
     */
    #[DataProvider('entriesThatRun')]
    public function testAnEntryThatCanRunIsNotReported(array $rules): void
    {
        $this->assertSame([], $this->titles($this->lintRateRules($rules), Diagnosis::WARNING));
    }

    /**
     * @return array<string, array{array<int, array<string, mixed>>}>
     */
    public static function entriesThatRun(): array
    {
        return [
            'the exact path first' => [[['path' => '/login', 'rate' => 5], ['path' => '/log*', 'rate' => 50]]],
            'the narrower wildcard first' => [[['path' => '/api/v1/*', 'rate' => 5], ['path' => '/api/*', 'rate' => 50]]],
            'a later wider wildcard' => [[['path' => '/api/*', 'rate' => 5], ['path' => '/api*', 'rate' => 50]]],
            'unrelated wildcards' => [[['path' => '/api/*', 'rate' => 5], ['path' => '/admin/*', 'rate' => 50]]],
            // Regex coverage cannot be decided reliably, so neither side is judged.
            'an earlier regex' => [[['path' => '#^/log#', 'rate' => 50], ['path' => '/login', 'rate' => 5]]],
            'a later regex' => [[['path' => '/login', 'rate' => 50], ['path' => '#^/login$#', 'rate' => 5]]],
        ];
    }

    /**
     * A disabled rule limits nothing, so it covers nothing (#438).
     */
    public function testADisabledRuleDoesNotCountAsCoverage(): void
    {
        $rule = static fn(array $config, string $name, ?bool $enable): array => [
            'plugin' => \Kanopi\Firewall\Plugins\RateLimit::class,
            'response' => 'block',
            'metadata' => ['name' => $name],
            'config' => [$config],
        ] + ($enable === null ? [] : ['enable' => $enable]);

        $account = ['path' => '/login', 'rate' => 5, 'key' => ['post.name']];
        $address = ['path' => '/login', 'rate' => 50];

        $lint = fn(array ...$plugins): array => $this->titles(
            $this->lint(['global' => ['mode' => 'block'], 'plugins' => $plugins]),
            Diagnosis::WARNING
        );

        $this->assertSame(
            ['/login is rate limited by identity, but not by address'],
            $lint($rule($account, 'by-account', true), $rule($address, 'by-address', false)),
            'A disabled address rule used to silence this.'
        );

        $this->assertSame(
            [],
            $lint($rule($account, 'by-account', false)),
            'A disabled identity rule is nothing to warn about.'
        );

        $this->assertSame(
            [],
            $lint($rule($account, 'by-account', true), $rule($address, 'by-address', null)),
            'A missing enable is on, as the firewall reads it.'
        );
    }

    /**
     * Paths ignore case across rules too, as they do at runtime (#426).
     */
    public function testCoverageAcrossRulesIgnoresCase(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [
                ['plugin' => \Kanopi\Firewall\Plugins\RateLimit::class, 'response' => 'block', 'enable' => true, 'metadata' => ['name' => 'a'], 'config' => [['path' => '/login', 'rate' => 5, 'key' => ['post.name']]]],
                ['plugin' => \Kanopi\Firewall\Plugins\RateLimit::class, 'response' => 'block', 'enable' => true, 'metadata' => ['name' => 'b'], 'config' => [['path' => '/LOGIN', 'rate' => 50]]],
            ],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * Different paths in one rule are what one rule is for.
     */
    public function testDifferentPathsInOneRuleAreFine(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 5],
            ['path' => '/register', 'rate' => 5],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * The component name is read the way the plugin reads it.
     *
     * `Client_IP` and `  client_ip ` are the same component to `RateLimit`, and
     * a linter that disagreed with the code it is linting would send somebody
     * to add a rule they already have.
     */
    public function testTheAddressComponentIsMatchedLoosely(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 5, 'key' => [' Client_IP ', 'post.name']],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * A plugin-wide default key is what an undeclared rule inherits.
     *
     * Reading the rule alone would call this one address-keyed -- it declares
     * no key at all -- when `default_key` has already taken the address out of
     * it for every rule in the plugin.
     */
    public function testAnIdentityDefaultKeyAppliesToRulesThatDeclareNone(): void
    {
        $findings = $this->lintRateRules(
            [['path' => '/login', 'rate' => 5]],
            ['post.name']
        );

        $this->assertSame(
            ['/login is rate limited by identity, but not by address'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * Only components that are strings are components.
     *
     * A malformed key is somebody else's finding; this check's job is not to
     * mistake `key: [123]` for an address and stay quiet about a path that has
     * no address-keyed rule.
     */
    public function testANonStringKeyComponentIsNotAnAddress(): void
    {
        $findings = $this->lintRateRules([
            ['path' => '/login', 'rate' => 5, 'key' => [123]],
        ]);

        $this->assertSame(
            ['/login is rate limited by identity, but not by address'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * Rules the check cannot read are left to the checks that can.
     *
     * A rule that is not an array, or whose path is not a string, is already
     * broken in ways the linter reports elsewhere. Counting it here would
     * either warn twice or warn about a path that does not exist.
     */
    public function testRulesWithoutAReadablePathAreSkipped(): void
    {
        $findings = $this->lintRateRules([
            'path:/login',
            ['rate' => 5, 'key' => ['post.name']],
            ['path' => 404, 'rate' => 5, 'key' => ['post.name']],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * Nothing about this check fires on a plugin that does not rate limit.
     *
     * `key` means something different to other plugins, and a URL rule keyed on
     * a header is not missing a companion rule.
     */
    public function testTheCheckOnlyReadsRateLimitRules(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'block',
                'enable' => true,
                'metadata' => ['name' => 'admin-paths'],
                'config' => [['path' => '/wp-admin', 'key' => ['post.name']]],
            ]],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * A rate limit plugin with an unreadable config list has no rules to read.
     */
    public function testARateLimitPluginWithoutRulesIsSkipped(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\RateLimit::class,
                'response' => 'block',
                'enable' => true,
                'metadata' => ['name' => 'limits', 'default_key' => 'post.name'],
                'config' => 'not-a-list',
            ]],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * A schedule, on a rule the linter will read.
     *
     * @param mixed $active
     *   The `metadata.active` block as configured.
     *
     * @return array<int, Diagnosis>
     */
    private function lintSchedule(mixed $active): array
    {
        return $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
                'response' => 'block',
                'enable' => true,
                'metadata' => ['name' => 'after-hours', 'active' => $active],
                'config' => ['203.0.113.5'],
            ]],
        ]);
    }

    /**
     * A schedule that cannot be read stops the rule, so say so before the deploy.
     *
     * Every message `Schedule` can throw is a static fact about the configuration -- no
     * clock, no environment -- which makes all of them available here, where finding out
     * is cheap (#205).
     */
    public function testAScheduleThatCannotBeReadIsAnError(): void
    {
        $findings = $this->lintSchedule(['timezone' => 'UTC', 'days' => ['funday']]);

        $this->assertSame(
            ['Rule "after-hours" has a schedule that cannot be read'],
            $this->titles($findings, Diagnosis::ERROR)
        );

        $detail = array_values(array_filter(
            $findings,
            static fn(Diagnosis $d): bool => $d->status === Diagnosis::ERROR
        ))[0]->detail;

        $this->assertStringContainsString('`active.days` does not understand `funday`', (string) $detail);
        $this->assertStringContainsString('The rule will not start.', (string) $detail);
    }

    /**
     * A schedule that constrains nothing is a warning, not an error.
     *
     * `active:` with a timezone and no window runs at all times, which is never what
     * somebody who wrote a schedule meant -- and is silent everywhere else, because
     * nothing about it is malformed.
     */
    public function testAScheduleThatConstrainsNothingWarns(): void
    {
        $this->assertSame(
            ['Rule "after-hours" has an empty `active:` block'],
            $this->titles($this->lintSchedule(['timezone' => 'UTC']), Diagnosis::WARNING)
        );

        $this->assertSame(
            ['Rule "after-hours" has an empty `active:` block'],
            $this->titles($this->lintSchedule([]), Diagnosis::WARNING)
        );
    }

    /**
     * A schedule that does not name a zone says which one it got.
     *
     * The zone defaults to UTC rather than to the host's, so the rule means the same
     * thing everywhere it is deployed -- but "business hours" in UTC is hours off for
     * most of the world, and neither the configuration nor the logs would look wrong.
     * This is the cheapest place to catch that (#205).
     */
    public function testAScheduleWithoutATimezoneSaysWhichOneItGot(): void
    {
        $this->assertSame(
            ['Rule "after-hours" is scheduled without naming a timezone'],
            $this->titles($this->lintSchedule(['hours' => '18:00-06:00']), Diagnosis::WARNING)
        );
    }

    /**
     * Naming the zone -- including naming UTC on purpose -- silences it.
     */
    public function testNamingTheTimezoneSilencesTheWarning(): void
    {
        $this->assertSame(
            [],
            $this->titles($this->lintSchedule(['timezone' => 'UTC', 'hours' => '18:00-06:00']), Diagnosis::WARNING)
        );
    }

    /**
     * A schedule that says something is left alone.
     */
    public function testAUsableScheduleIsNotReported(): void
    {
        $findings = $this->lintSchedule([
            'timezone' => 'America/Los_Angeles',
            'days' => ['mon', 'tue', 'wed', 'thu', 'fri'],
            'hours' => '18:00-06:00',
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
        $this->assertSame([], $this->titles($findings, Diagnosis::ERROR));
    }

    /**
     * A rule with no schedule is not asked about one.
     */
    public function testARuleWithoutAScheduleIsNotChecked(): void
    {
        $findings = $this->lint($this->goodConfig());

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
        $this->assertSame([], $this->titles($findings, Diagnosis::ERROR));
    }

    /**
     * Blocking on a HIGH bot score blocks people.
     *
     * A CDN bot score runs from 1 (certainly a bot) to 99 (certainly a human),
     * which is the opposite direction to every other score in this library.
     * `bot_score > 30` reads like "block the bots" and refuses everybody who is
     * not one -- and the mistake is invisible afterwards: the rule matches, the
     * block page is served, the log says a rule fired, and the only symptom is
     * that real visitors stopped arriving (#206).
     */
    public function testBlockingOnAHighBotScoreWarns(): void
    {
        $findings = $this->lintEdgeRule('block', ['bot_score > 30']);

        $this->assertSame(
            ['Rule "cloudflare-bots" blocks traffic with a HIGH bot score'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * The same comparison on an allow rule is correct, and is left alone.
     *
     * `response: allow` with `bot_score > 30` is "let the humans past", which
     * is the right way round. A check that warned about both would be teaching
     * people to ignore it.
     */
    public function testAllowingOnAHighBotScoreIsFine(): void
    {
        $this->assertSame([], $this->titles($this->lintEdgeRule('allow', ['bot_score > 30']), Diagnosis::WARNING));
    }

    /**
     * And the rule that actually blocks bots is silent.
     */
    public function testBlockingOnALowBotScoreIsFine(): void
    {
        $this->assertSame([], $this->titles($this->lintEdgeRule('block', ['bot_score <= 5']), Diagnosis::WARNING));
    }

    /**
     * Challenging on a high score is the same mistake, more politely.
     */
    public function testChallengingOnAHighBotScoreWarns(): void
    {
        $this->assertSame(
            ['Rule "cloudflare-bots" blocks traffic with a HIGH bot score'],
            $this->titles($this->lintEdgeRule('challenge', ['bot_score >= 30']), Diagnosis::WARNING)
        );
    }

    /**
     * The structured rule form is read too.
     *
     * A check that only understood the simple string would be silent on
     * exactly the configuration somebody wrote carefully -- and the mistake is
     * the same mistake.
     */
    public function testAStructuredBotScoreComparisonIsReadToo(): void
    {
        $findings = $this->lintEdgeRule('block', [
            ['variable' => 'bot_score', 'operator' => 'greater_than', 'value' => 30],
        ]);

        $this->assertSame(
            ['Rule "cloudflare-bots" blocks traffic with a HIGH bot score'],
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    /**
     * Rules that are about something else, or are not rules, are left alone.
     */
    public function testRulesThatAreNotBotScoreComparisonsAreIgnored(): void
    {
        $findings = $this->lintEdgeRule('block', [
            'ja3:e7d705a3286e19ea42f587b344ee6865',
            ['variable' => 'bot_score', 'operator' => 'less_than', 'value' => 5],
            ['variable' => 'ja4', 'operator' => 'greater_than', 'value' => 5],
            ['variable' => 'bot_score', 'operator' => 7],
        ]);

        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
    }

    /**
     * An edge rule, as the linter reads it.
     *
     * @param string $response
     *   The bucket the rule is configured in.
     * @param array<int, mixed> $rules
     *   Its rule list.
     *
     * @return array<int, Diagnosis>
     */
    private function lintEdgeRule(string $response, array $rules): array
    {
        return $this->lint([
            'global' => ['mode' => 'block'],
            // Not math: that has a finding of its own (#487), and this helper is about the rule.
            'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\EdgeSignal::class,
                'response' => $response,
                'enable' => true,
                'metadata' => ['name' => 'cloudflare-bots', 'provider' => 'cloudflare'],
                'config' => $rules,
            ]],
        ]);
    }

    /**
     * The linter leaves the application's logger as it found it.
     *
     * It no longer swaps one in -- rule inspection is read without building a
     * plugin at all -- but the guarantee is worth keeping asserted, because the
     * cheap way back to constructing them brings the logger swap with it.
     */
    public function testTheLoggerIsRestored(): void
    {
        $before = \Kanopi\Firewall\Logging\LoggingFactory::logger();

        $this->lint($this->goodConfig());

        $this->assertSame($before, \Kanopi\Firewall\Logging\LoggingFactory::logger());
    }

    /**
     * The arithmetic that matters, done before the deploy rather than during
     * an incident: this many workers can be held, for this long (#329).
     */
    public function testATarpitConfigurationReportsWhatItCanHold(): void
    {
        $findings = $this->lint($this->tarpitConfig(['max_concurrent' => 40, 'max_seconds' => 20], 20));

        $this->assertContains('Tarpit rules can hold 40 workers at once', $this->titles($findings, Diagnosis::WARNING));
        $this->assertStringContainsString(
            'pm.max_children',
            (string) $this->findingFor($findings, 'can hold 40 workers')
        );
    }

    /**
     * A tarpit rule that does not tarpit takes a worker out of the pool to
     * achieve nothing, which is unambiguous enough to be an error.
     */
    public function testATarpitRuleWithNoDurationIsAnError(): void
    {
        $findings = $this->lint($this->tarpitConfig([], null));

        $this->assertContains(
            'Rule "slow-them-down" is a tarpit that names no duration',
            $this->titles($findings, Diagnosis::ERROR)
        );
    }

    public function testATarpitRuleAboveTheCeilingIsReported(): void
    {
        $findings = $this->lint($this->tarpitConfig(['max_seconds' => 10], 60));

        $this->assertContains(
            'Rule "slow-them-down" asks for a longer hold than tarpit.max_seconds allows',
            $this->titles($findings, Diagnosis::WARNING)
        );
    }

    public function testATarpitRuleWithinTheCeilingIsNotReported(): void
    {
        $findings = $this->lint($this->tarpitConfig(['max_seconds' => 30], 5));

        $this->assertSame([], array_filter(
            $this->titles($findings, Diagnosis::WARNING),
            static fn(string $title): bool => str_contains($title, 'longer hold')
        ));
    }

    /**
     * None of it applies to a configuration with no tarpit rule, which is
     * almost all of them.
     */
    public function testAConfigurationWithNoTarpitRuleIsSilentAboutTarpits(): void
    {
        $this->assertSame([], array_filter(
            $this->titles($this->lint($this->goodConfig())),
            static fn(string $title): bool => str_contains(strtolower($title), 'tarpit')
        ));
    }

    /**
     * Which rules the math provider answers, from every way a provider is chosen (#487).
     *
     * @return array<string, array{0: array<string, mixed>, 1: array<int, array<string, mixed>>, 2: ?string}>
     *   The `challenge:` section, the rules, and the rule names the finding must list,
     *   or NULL when there must be no finding.
     */
    public static function mathProviderProvider(): array
    {
        $rule = static fn(string $name, string $response = 'challenge', ?string $provider = null): array => [
            'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
            'response' => $response,
            'enable' => true,
            'metadata' => ['name' => $name] + ($provider === null ? [] : ['challenge_provider' => $provider]),
            'config' => ['path:/search'],
        ];

        return [
            'provider unset' => [[], [$rule('search')], '"search"'],
            'provider empty' => [['provider' => ''], [$rule('search')], '"search"'],
            'provider math' => [['provider' => 'math'], [$rule('search')], '"search"'],
            'provider as a class name' => [['provider' => '\\' . MathChallengeProvider::class], [$rule('search')], '"search"'],
            'provider altcha' => [['provider' => 'altcha'], [$rule('search')], null],
            'a rule asks for math under altcha' => [
                ['provider' => 'altcha'],
                [$rule('search'), $rule('login', 'challenge', 'math')],
                '"login"',
            ],
            'a rule asks for altcha under math' => [
                ['provider' => 'math'],
                [$rule('search', 'challenge', 'altcha'), $rule('login')],
                '"login"',
            ],
            'every rule named' => [[], [$rule('search'), $rule('login')], '"search", "login"'],
            'nothing challenges' => [['provider' => 'math'], [$rule('admin', 'block')], null],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     * @param array<int, array<string, mixed>> $plugins
     */
    #[DataProvider('mathProviderProvider')]
    public function testTheMathProviderIsReportedWhereverItAnswers(array $challenge, array $plugins, ?string $rules): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['secret' => str_repeat('k', 40)],
            'plugins' => $plugins,
        ]);

        $title = 'The math challenge only stops clients that do not read the page';
        $matching = array_values(array_filter(
            $this->titles($findings, Diagnosis::WARNING),
            static fn(string $t): bool => str_starts_with($t, $title)
        ));

        $this->assertSame($rules === null ? [] : [$title . ': ' . $rules], $matching);
    }

    /**
     * The default is named as the reason only when it is the reason.
     */
    public function testTheMathFindingSaysWhenMathIsOnlyTheDefault(): void
    {
        $lint = fn(array $challenge): ?string => $this->findingFor($this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['secret' => str_repeat('k', 40)],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search'],
                'config' => ['path:/search'],
            ]],
        ]), 'The math challenge');

        $this->assertStringContainsString('not set', (string) $lint([]));
        $this->assertStringContainsString('altcha', (string) $lint([]));
        $this->assertStringNotContainsString('not set', (string) $lint(['provider' => 'math']));
    }

    /**
     * `challenge.cookie_path` is checked as the firewall checks it (#514).
     *
     * @return array<string, array{0: array<string, mixed>, 1: bool}>
     */
    public static function cookiePathLintProvider(): array
    {
        return [
            'unset' => [[], false],
            'the root' => [['cookie_path' => '/'], false],
            'a section' => [['cookie_path' => '/search'], false],
            'not rooted' => [['cookie_path' => 'search'], true],
            'a semicolon' => [['cookie_path' => '/search;Domain=x'], true],
            'not a string' => [['cookie_path' => ['/search']], true],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     */
    #[DataProvider('cookiePathLintProvider')]
    public function testAnUnusableCookiePathIsAnError(array $challenge, bool $reported): void
    {
        $errors = $this->titles($this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search'],
                'config' => ['path@starts_with:/search'],
            ]],
        ]), Diagnosis::ERROR);

        $this->assertSame($reported ? ['`challenge.cookie_path` cannot be used'] : [], $errors);
    }

    /**
     * `challenge.status_code` is checked as the firewall checks it (#531).
     *
     * @return array<string, array{0: array<string, mixed>, 1: bool}>
     */
    public static function statusCodeLintProvider(): array
    {
        return [
            'unset' => [[], false],
            '200' => [['status_code' => 200], false],
            '429' => [['status_code' => 429], false],
            '503' => [['status_code' => 503], false],
            'any other status' => [['status_code' => 418], false],
            'the lowest' => [['status_code' => 100], false],
            'the highest' => [['status_code' => 599], false],
            'below the range' => [['status_code' => 99], true],
            'above the range' => [['status_code' => 600], true],
            'a string' => [['status_code' => '429'], true],
            'a list' => [['status_code' => [429]], true],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     */
    #[DataProvider('statusCodeLintProvider')]
    public function testAnUnusableStatusCodeIsAnError(array $challenge, bool $reported): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search'],
                'config' => ['path@starts_with:/search'],
            ]],
        ]);

        $this->assertSame($reported ? ['`challenge.status_code` cannot be used'] : [], $this->titles($findings, Diagnosis::ERROR));
        if ($reported) {
            $this->assertStringContainsString('an integer from 100 to 599', (string) $this->findingFor($findings, '`challenge.status_code`'));
        }
    }

    /**
     * `challenge.retry_after` is checked as the firewall checks it (#530).
     *
     * @return array<string, array{0: array<string, mixed>, 1: bool}>
     */
    public static function retryAfterLintProvider(): array
    {
        return [
            'unset' => [[], false],
            'zero' => [['retry_after' => 0], false],
            'five minutes' => [['retry_after' => 300], false],
            'negative' => [['retry_after' => -1], true],
            'a string' => [['retry_after' => '60'], true],
            'a float' => [['retry_after' => 1.5], true],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     */
    #[DataProvider('retryAfterLintProvider')]
    public function testAnUnusableRetryAfterIsAnError(array $challenge, bool $reported): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['provider' => 'altcha', 'secret' => str_repeat('k', 40), 'status_code' => 429],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search'],
                'config' => ['path@starts_with:/search'],
            ]],
        ]);

        $this->assertSame($reported ? ['`challenge.retry_after` cannot be used'] : [], $this->titles($findings, Diagnosis::ERROR));
        if ($reported) {
            $this->assertStringContainsString('0 or more', (string) $this->findingFor($findings, '`challenge.retry_after`'));
        }
    }

    /**
     * Where `max_attempts` is read from, and what is wrong with it (#511).
     *
     * @return array<string, array{0: array<string, mixed>, 1: ?string, 2: int}>
     *   The `challenge:` section, the error title's ending or NULL for none,
     *   and the cap the warning must name.
     */
    public static function mathMaxAttemptsProvider(): array
    {
        return [
            'unset' => [[], null, 3],
            'flat, math the default' => [['provider_options' => ['max_attempts' => 5]], null, 5],
            'nested' => [['provider_options' => ['math' => ['max_attempts' => 2]]], null, 2],
            'flat, math a class name' => [
                ['provider' => MathChallengeProvider::class, 'provider_options' => ['max_attempts' => 4]],
                null,
                4,
            ],
            'flat, belongs to another default' => [
                ['provider' => 'altcha', 'provider_options' => ['max_attempts' => 0]],
                null,
                3,
            ],
            'zero' => [['provider_options' => ['max_attempts' => 0]], 'got 0', 3],
            'above the ceiling' => [['provider_options' => ['math' => ['max_attempts' => 50]]], 'got 50', 3],
            'a string' => [['provider_options' => ['max_attempts' => '3']], "got '3'", 3],
            'a list' => [['provider_options' => ['max_attempts' => [3]]], 'got array', 3],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     */
    #[DataProvider('mathMaxAttemptsProvider')]
    public function testTheMathMaxAttemptsIsCheckedAndNamed(array $challenge, ?string $error, int $cap): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => $challenge + ['secret' => str_repeat('k', 40)],
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                'response' => 'challenge',
                'enable' => true,
                'metadata' => ['name' => 'search', 'challenge_provider' => 'math'],
                'config' => ['path:/search'],
            ]],
        ]);

        $errors = array_values(array_filter(
            $this->titles($findings, Diagnosis::ERROR),
            static fn(string $t): bool => str_contains($t, 'max_attempts')
        ));

        $this->assertSame(
            $error === null ? [] : ["The math challenge's `max_attempts` must be a whole number from 1 to 20, " . $error],
            $errors
        );
        $this->assertStringContainsString(
            sprintf('capped at %d answers per question', $cap),
            (string) $this->findingFor($findings, 'The math challenge only')
        );
    }

    /**
     * A rule in the challenge or block bucket, for the overlap tests (#489).
     *
     * @param array<int, mixed> $config
     * @param array<string, mixed> $extra
     *
     * @return array<string, mixed>
     */
    private function bucketRule(string $name, string $response, array $config, array $extra = []): array
    {
        return array_replace_recursive([
            'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
            'response' => $response,
            'enable' => true,
            'metadata' => ['name' => $name],
            'config' => $config,
        ], $extra);
    }

    /**
     * Overlap findings' titles.
     *
     * @param array<int, array<string, mixed>> $plugins
     *
     * @return array<int, string>
     */
    private function overlaps(array $plugins): array
    {
        return array_values(array_filter(
            $this->titles($this->lint([
                'global' => ['mode' => 'block'],
                'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
                'plugins' => $plugins,
            ]), Diagnosis::WARNING),
            static fn(string $title): bool => str_contains($title, 'is served instead of block')
        ));
    }

    /**
     * A challenge that hides block rules names every one of them, once (#489).
     */
    public function testAChallengeServedInsteadOfABlockIsReported(): void
    {
        $this->assertSame(
            ['Challenge rule "search" is served instead of block rules "headless", "forged-referer" for requests matching both'],
            $this->overlaps([
                $this->bucketRule('search', 'challenge', ['path@starts_with:/search']),
                $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
                $this->bucketRule('forged-referer', 'block', ['header.referer@contains:example.invalid']),
                $this->bucketRule('admin', 'block', ['path@starts_with:/admin']),
            ])
        );
        $this->assertSame(
            ['Challenge rule "search" is served instead of block rule "headless" for requests matching both'],
            $this->overlaps([
                $this->bucketRule('search', 'challenge', ['path@starts_with:/search']),
                $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
            ])
        );
    }

    /**
     * The fix the finding suggests silences it.
     */
    public function testTheSuggestedFixIsQuiet(): void
    {
        $this->assertSame([], $this->overlaps([
            $this->bucketRule('search', 'challenge', [['type' => 'AND', 'rules' => [
                'path@starts_with:/search',
                '!header.user-agent@contains:Lightpanda',
                'query_count.f <= 10',
            ]]]),
            $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
            $this->bucketRule('facets', 'block', ['query_count.f > 10']),
        ]));
    }

    /**
     * Only enforcing rule lists on both sides, and only the block bucket.
     *
     * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}>
     */
    public static function overlapExemptProvider(): array
    {
        $search = ['path@starts_with:/search'];
        $headless = ['header.user-agent@contains:Lightpanda'];

        return [
            'a disabled challenge' => [['config' => $search, 'enable' => false], ['config' => $headless]],
            'a disabled block' => [['config' => $search], ['config' => $headless, 'enable' => false]],
            'a challenge in log mode' => [['config' => $search, 'metadata' => ['mode' => 'log']], ['config' => $headless]],
            'a block in log mode' => [['config' => $search], ['config' => $headless, 'metadata' => ['mode' => 'LOG ']]],
            'a redirect rather than a block, behind a challenge' => [['config' => $search], ['config' => $headless, 'response' => 'redirect']],
            'a mark rather than a challenge' => [['config' => $search, 'response' => 'mark'], ['config' => $headless]],
            'a record rather than a challenge' => [['config' => $search, 'response' => 'record'], ['config' => $headless]],
            'a block whose config is not a rule list' => [
                ['config' => $search],
                ['config' => ['942100'], 'plugin' => \Kanopi\Firewall\Plugins\Crs::class],
            ],
            'an address block in log mode' => [
                ['config' => $search],
                ['config' => ['203.0.113.0/24'], 'plugin' => \Kanopi\Firewall\Plugins\IpAddress::class, 'metadata' => ['mode' => 'log']],
            ],
            'an address block whose config is a map' => [
                ['config' => $search],
                ['config' => ['bad' => '203.0.113.9'], 'plugin' => \Kanopi\Firewall\Plugins\IpAddress::class],
            ],
            'an address block that matches nothing' => [
                ['config' => $search],
                ['config' => ['not-an-address', '10.0.0.0/33'], 'plugin' => \Kanopi\Firewall\Plugins\IpAddress::class],
            ],
            'a block with no rules' => [['config' => $search], ['config' => []]],
            'a block whose rules are a map' => [['config' => $search], ['config' => ['a' => 'path:/x']]],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     * @param array<string, mixed> $block
     */
    #[DataProvider('overlapExemptProvider')]
    public function testOverlapIgnoresRulesThatCannotCollide(array $challenge, array $block): void
    {
        $this->assertSame([], $this->overlaps([
            array_replace($this->bucketRule('search', 'challenge', []), $challenge),
            array_replace($this->bucketRule('headless', 'block', []), $block),
        ]));
    }

    /**
     * A redirect hides a block the same way, with its own advice (#501).
     */
    public function testARedirectServedInsteadOfABlockIsReported(): void
    {
        $findings = array_values(array_filter(
            $this->lint([
                'global' => ['mode' => 'block'],
                'plugins' => [
                    $this->bucketRule('old-blog', 'redirect', ['path@starts_with:/blog'], ['metadata' => ['redirect_to' => '/news']]),
                    $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
                    $this->bucketRule('admin', 'block', ['path@starts_with:/admin']),
                ],
            ]),
            static fn(Diagnosis $d): bool => str_contains($d->title, 'is served instead of block')
        ));

        $this->assertCount(1, $findings);
        $this->assertSame('Redirect rule "old-blog" is served instead of block rule "headless" for requests matching both', $findings[0]->title);
        $this->assertStringContainsString('`metadata.redirect_to` rather than refused', (string) $findings[0]->detail);
        $this->assertStringContainsString('#a-redirect-rule-beats-a-block-rule-on-the-same-request', (string) $findings[0]->reference);
    }

    /**
     * A challenge and a redirect each report their own hidden blocks.
     */
    public function testChallengeAndRedirectAreReportedSeparately(): void
    {
        $this->assertSame(
            [
                'Challenge rule "search" is served instead of block rule "headless" for requests matching both',
                'Redirect rule "old-blog" is served instead of block rule "headless" for requests matching both',
            ],
            $this->overlaps([
                $this->bucketRule('old-blog', 'redirect', ['path@starts_with:/blog'], ['metadata' => ['redirect_to' => '/news']]),
                $this->bucketRule('search', 'challenge', ['path@starts_with:/search']),
                $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
            ])
        );
    }

    /**
     * The suggested fix silences a redirect too.
     */
    public function testTheSuggestedFixIsQuietForARedirect(): void
    {
        $this->assertSame([], $this->overlaps([
            $this->bucketRule('old-blog', 'redirect', [['type' => 'AND', 'rules' => [
                'path@starts_with:/blog',
                '!header.user-agent@contains:Lightpanda',
            ]]], ['metadata' => ['redirect_to' => '/news']]),
            $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
        ]));
    }

    /**
     * The challenge-before-redirect notices for a set of rules (#513).
     *
     * @param array<int, array<string, mixed>> $plugins
     *
     * @return array<int, Diagnosis>
     */
    private function redirectNotices(array $plugins): array
    {
        return array_values(array_filter(
            $this->lint([
                'global' => ['mode' => 'block'],
                'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
                'plugins' => $plugins,
            ]),
            static fn(Diagnosis $d): bool => $d->status === Diagnosis::NOTICE
        ));
    }

    /**
     * A challenge in front of a redirect is a notice, not a warning (#513).
     */
    public function testAChallengeInFrontOfARedirectIsANotice(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => [
                $this->bucketRule('scrapers', 'challenge', ['header.user-agent@contains:bot']),
                $this->bucketRule('old-blog', 'redirect', ['path@starts_with:/blog'], ['metadata' => ['redirect_to' => '/news']]),
                $this->bucketRule('old-shop', 'redirect', ['path@starts_with:/shop'], ['metadata' => ['redirect_to' => '/store']]),
            ],
        ]);

        $notices = array_values(array_filter($findings, static fn(Diagnosis $d): bool => $d->status === Diagnosis::NOTICE));

        $this->assertCount(1, $notices);
        $this->assertSame(
            'Challenge rule "scrapers" runs before redirect rules "old-blog", "old-shop" for requests matching both; '
            . 'a later release reverses that',
            $notices[0]->title
        );
        $this->assertStringContainsString('redirected without a challenge', (string) $notices[0]->detail);
        $this->assertStringContainsString('challenge the destination instead', (string) $notices[0]->detail);
        $this->assertSame('reference/evaluation-order.md#a-challenge-rule-runs-before-a-redirect-rule-for-now', $notices[0]->reference);

        // Not a warning, and not a problem: the "rules inspected" line still prints.
        $this->assertSame([], $this->titles($findings, Diagnosis::WARNING));
        $this->assertSame(['3 rules inspected'], $this->titles($findings, Diagnosis::OK));
    }

    public function testOneRedirectIsNamedInTheSingular(): void
    {
        $notices = $this->redirectNotices([
            $this->bucketRule('scrapers', 'challenge', ['header.user-agent@contains:bot']),
            $this->bucketRule('old-blog', 'redirect', ['path@starts_with:/blog'], ['metadata' => ['redirect_to' => '/news']]),
        ]);

        $this->assertCount(1, $notices);
        $this->assertStringStartsWith('Challenge rule "scrapers" runs before redirect rule "old-blog" for', $notices[0]->title);
    }

    /**
     * Rules that cannot both match, or do not both run, draw no notice.
     *
     * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>}>
     */
    public static function redirectNoticeExemptProvider(): array
    {
        return [
            'separate paths' => [['config' => ['path@starts_with:/search']], ['config' => ['path@starts_with:/blog']]],
            'the redirect is already excluded from the challenge' => [
                ['config' => [['type' => 'AND', 'rules' => ['header.user-agent@contains:bot', '!path@starts_with:/blog']]]],
                ['config' => ['path@starts_with:/blog']],
            ],
            'a challenge in log mode' => [['config' => ['header.user-agent@contains:bot'], 'metadata' => ['mode' => 'log']], ['config' => ['path@starts_with:/blog']]],
            'a disabled redirect' => [['config' => ['header.user-agent@contains:bot']], ['config' => ['path@starts_with:/blog'], 'enable' => false]],
            'a block rather than a redirect' => [['config' => ['header.user-agent@contains:bot']], ['config' => ['path@starts_with:/blog'], 'response' => 'block']],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     * @param array<string, mixed> $redirect
     */
    #[DataProvider('redirectNoticeExemptProvider')]
    public function testNoNoticeWhereTheOrderCannotMatter(array $challenge, array $redirect): void
    {
        $this->assertSame([], $this->redirectNotices([
            array_replace($this->bucketRule('scrapers', 'challenge', []), $challenge),
            array_replace($this->bucketRule('old-blog', 'redirect', [], ['metadata' => ['redirect_to' => '/news']]), $redirect),
        ]));
    }

    /**
     * Address rules and the advice's own fix, through the same comparison.
     */
    public function testAnAddressChallengeInFrontOfARedirectIsANotice(): void
    {
        $notices = $this->redirectNotices([
            array_replace($this->bucketRule('office-check', 'challenge', []), [
                'plugin' => \Kanopi\Firewall\Plugins\IpAddress::class,
                'config' => ['203.0.113.0/24'],
            ]),
            $this->bucketRule('old-blog', 'redirect', ['path@starts_with:/blog'], ['metadata' => ['redirect_to' => '/news']]),
        ]);

        $this->assertCount(1, $notices);
    }

    /**
     * A notice is not a warning: its own block overlaps are still warned about beside it.
     */
    public function testANoticeAndAWarningForOneChallengeAreSeparate(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)],
            'plugins' => [
                $this->bucketRule('search', 'challenge', ['path@starts_with:/search']),
                $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']),
                $this->bucketRule('bots-away', 'redirect', ['header.user-agent@contains:bot'], ['metadata' => ['redirect_to' => '/']]),
            ],
        ]);

        $this->assertCount(1, $this->titles($findings, Diagnosis::NOTICE));
        $this->assertContains(
            'Challenge rule "search" is served instead of block rule "headless" for requests matching both',
            $this->titles($findings, Diagnosis::WARNING)
        );
        $this->assertSame([], $this->titles($findings, Diagnosis::OK));
    }

    /**
     * Address rules take part too (#503).
     *
     * @return array<string, array{0: array<string, mixed>, 1: array<string, mixed>, 2: bool}>
     */
    public static function addressOverlapProvider(): array
    {
        $ip = static fn(array $config): array => ['plugin' => \Kanopi\Firewall\Plugins\IpAddress::class, 'config' => $config];
        $url = static fn(array $config): array => ['config' => $config];

        return [
            'a subnet blocked inside a challenged range' => [$ip(['198.51.100.0/22']), $ip(['198.51.101.0/24']), true],
            'separate ranges' => [$ip(['198.51.100.0/24']), $ip(['203.0.113.0/24']), false],
            'a path challenge beside an address block' => [$url(['path@starts_with:/search']), $ip(['203.0.113.9']), true],
            'an address challenge beside a user-agent block' => [$ip(['203.0.113.0/24']), $url(['header.user-agent@contains:Lightpanda']), true],
            'an ASN challenge beside an address block: the ASN comes from the address' => [
                ['plugin' => \Kanopi\Firewall\Plugins\Asn::class, 'config' => ['asn:16509']],
                $ip(['203.0.113.0/24']),
                false,
            ],
            'an ASN or a path: the path alone is enough' => [
                ['plugin' => \Kanopi\Firewall\Plugins\Asn::class, 'config' => ['asn:16509', 'path@starts_with:/search']],
                $ip(['203.0.113.0/24']),
                true,
            ],
            'a forwarding header decides the address too' => [$url(['header.X-Forwarded-For@contains:10.']), $ip(['203.0.113.0/24']), false],
        ];
    }

    /**
     * @param array<string, mixed> $challenge
     * @param array<string, mixed> $block
     */
    #[DataProvider('addressOverlapProvider')]
    public function testAddressRulesAreCompared(array $challenge, array $block, bool $reported): void
    {
        $this->assertCount($reported ? 1 : 0, $this->overlaps([
            array_replace($this->bucketRule('challenged', 'challenge', []), $challenge),
            array_replace($this->bucketRule('blocked', 'block', []), $block),
        ]));
    }

    /**
     * A block rule with no `response` is a block rule.
     */
    public function testABlockRuleIsTheDefaultResponse(): void
    {
        $block = $this->bucketRule('headless', 'block', ['header.user-agent@contains:Lightpanda']);
        unset($block['response']);

        $this->assertCount(1, $this->overlaps([$this->bucketRule('search', 'challenge', ['path@starts_with:/search']), $block]));
    }

    /**
     * Rule lists, and whether a negation among alternatives is reported (#488).
     *
     * @return array<string, array{0: array<int, mixed>, 1: array<int, string>}>
     *   The rule list, and the negated conditions each finding must name, one
     *   string per finding; empty when there must be no finding.
     */
    public static function negationInOrProvider(): array
    {
        $ua = '"!header.user-agent@contains:Lightpanda"';

        return [
            'the production case: a path, or not Lightpanda' => [
                ['path@starts_with:/search', '!header.user-agent@contains:Lightpanda'],
                [$ua],
            ],
            'inside a type: OR group' => [
                [['type' => 'OR', 'rules' => ['path@starts_with:/search', '!header.user-agent@contains:Lightpanda']]],
                [$ua],
            ],
            'a lowercase or' => [
                [['type' => 'or', 'rules' => ['path@starts_with:/search', '!header.user-agent@contains:Lightpanda']]],
                [$ua],
            ],
            'an OR inside an AND inside an AND' => [
                [['type' => 'AND', 'rules' => [
                    'method:POST',
                    ['type' => 'AND', 'rules' => [
                        ['type' => 'OR', 'rules' => ['path:/login', '!header.user-agent@contains:Lightpanda']],
                    ]],
                ]]],
                [$ua],
            ],
            'a group is a narrowing sibling' => [
                [['type' => 'AND', 'rules' => ['method:POST', 'path:/login']], '!header.user-agent@contains:Lightpanda'],
                [$ua],
            ],
            'not_equals is a negation' => [
                ['path:/search', 'method@not_equals:GET'],
                ['"method@not_equals:GET"'],
            ],
            '#none is a negation' => [
                ['path:/search', 'header.user-agent@contains:Lightpanda,HeadlessChrome#none'],
                ['"header.user-agent@contains:Lightpanda,HeadlessChrome#none"'],
            ],
            'a structured negation' => [
                ['path:/search', ['variable' => 'header.user-agent', 'operator' => 'contains', 'value' => 'Lightpanda', 'negate' => true]],
                ['{"variable":"header.user-agent","operator":"contains","value":"Lightpanda","negate":true}'],
            ],
            'a structured matches: none' => [
                ['path:/search', ['variable' => 'method', 'operator' => 'in', 'value' => ['GET'], 'matches' => 'none']],
                ['{"variable":"method","operator":"in","value":["GET"],"matches":"none"}'],
            ],
            'beside a numeric comparison' => [
                ['query_count.f > 10', '!path@starts_with:/search'],
                ['"!path@starts_with:/search"'],
            ],
            'every negation is named in one finding' => [
                ['path:/search', '!header.user-agent@contains:Lightpanda', '!method:GET'],
                [$ua . ', "!method:GET"'],
            ],
            'an AND group is not alternatives' => [
                [['type' => 'AND', 'rules' => ['path@starts_with:/search', '!header.user-agent@contains:Lightpanda']]],
                [],
            ],
            'only negations' => [
                ['!method:GET', '!method:HEAD'],
                [],
            ],
            'the missing-header idiom' => [
                ['!header.user-agent@exists', 'header.user-agent:', 'header.user-agent@contains:sqlmap'],
                [],
            ],
            'two negations cancel' => [
                ['path:/search', '!method@not_equals:POST'],
                [],
            ],
            'only plain conditions' => [
                ['path:/search', 'header.user-agent@contains:Lightpanda'],
                [],
            ],
            // `none` applies only to a list of values; on one value the rule ignores it.
            '#none on a single value is not a negation' => [
                ['path:/search', 'header.user-agent@contains:Lightpanda#none'],
                [],
            ],
            '#none on a comma under an operator that does not split is not a negation' => [
                ['path:/search', 'path@regex:^/a{1,2}$#none'],
                [],
            ],
            '#none on an equals shorthand with a list is a negation' => [
                ['path:/search', 'method:GET,HEAD#none'],
                ['"method:GET,HEAD#none"'],
            ],
            'a structured matches: none on a single value is not a negation' => [
                ['path:/search', ['variable' => 'header.user-agent', 'operator' => 'contains', 'value' => 'Lightpanda', 'matches' => 'none']],
                [],
            ],
        ];
    }

    /**
     * @param array<int, mixed> $rules
     * @param array<int, string> $named
     */
    #[DataProvider('negationInOrProvider')]
    public function testANegationAmongAlternativesIsReported(array $rules, array $named): void
    {
        $findings = array_values(array_filter(
            $this->lint([
                'global' => ['mode' => 'block'],
                'plugins' => [[
                    'plugin' => 'Kanopi\\Firewall\\Plugins\\Url',
                    'response' => 'block',
                    'enable' => true,
                    'metadata' => ['name' => 'search'],
                    'config' => $rules,
                ]],
            ]),
            static fn(Diagnosis $d): bool => str_contains($d->title, 'a negated condition is one of its alternatives')
        ));

        $this->assertCount(count($named), $findings);

        foreach ($findings as $index => $finding) {
            $this->assertSame(Diagnosis::WARNING, $finding->status);
            $this->assertStringStartsWith('Rule "search" matches nearly every request', $finding->title);
            $this->assertStringStartsWith($named[$index] . ' is true for every request', (string) $finding->detail);
            $this->assertStringContainsString('type: AND', (string) $finding->detail);
        }
    }

    /**
     * A plugin whose config is not a rule list is not read as one.
     */
    public function testAPluginWithoutRuleVariablesIsNotRead(): void
    {
        $findings = $this->lint([
            'global' => ['mode' => 'block'],
            'plugins' => [[
                'plugin' => \Kanopi\Firewall\Plugins\IpAddress::class,
                'response' => 'block',
                'enable' => true,
                'metadata' => ['name' => 'addresses'],
                'config' => ['203.0.113.0/24', '!198.51.100.1'],
            ]],
        ]);

        $this->assertNull($this->findingFor($findings, 'a negated condition is one of its alternatives'));
    }

    /**
     * @param array<int, Diagnosis> $findings
     */
    private function findingFor(array $findings, string $needle): ?string
    {
        foreach ($findings as $finding) {
            if (str_contains($finding->title, $needle)) {
                return (string) $finding->detail;
            }
        }

        return null;
    }

    /**
     * @param array<string, mixed> $tarpit
     *
     * @return array<string, mixed>
     */
    private function tarpitConfig(array $tarpit, ?int $seconds): array
    {
        $metadata = ['name' => 'slow-them-down'];

        if ($seconds !== null) {
            $metadata['tarpit_seconds'] = $seconds;
        }

        return [
            'global' => ['mode' => 'block'],
            'tarpit' => $tarpit,
            'plugins' => [[
                'plugin' => 'Kanopi\\Firewall\\Plugins\\IpAddress',
                'response' => 'tarpit',
                'enable' => true,
                'metadata' => $metadata,
                'config' => ['10.0.0.50'],
            ]],
        ];
    }

}
