<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall;

use Kanopi\Firewall\Challenge\ChallengePage;
use Kanopi\Firewall\Challenge\ChallengeProviderAwareInterface;
use Kanopi\Firewall\Challenge\ChallengeProviderInterface;
use Kanopi\Firewall\Challenge\AttemptLimitedSolutionInterface;
use Kanopi\Firewall\Challenge\ChallengeProviderRegistry;
use Kanopi\Firewall\Challenge\PassRevocationList;
use Kanopi\Firewall\Challenge\TokenManager;
use Kanopi\Firewall\Exception\ChallengeRequiredException;
use Kanopi\Firewall\Exception\ChallengeSolvedException;
use Kanopi\Firewall\Exception\ConfigurationException;
use Kanopi\Firewall\Exception\FirewallBlockedException;
use Kanopi\Firewall\Exception\FirewallLockdownException;
use Kanopi\Firewall\Exception\FirewallRedirectException;
use Kanopi\Firewall\Exception\StorageException;
use Kanopi\Firewall\Logging\LoggingFactory;
use Kanopi\Firewall\Logging\LoggingTrait;
use Kanopi\Firewall\Logging\Outcome;
use Kanopi\Firewall\Page\BlockPage;
use Kanopi\Firewall\Plugins\AbstractPluginBase;
use Kanopi\Firewall\Plugins\PluginInterface;
use Kanopi\Firewall\Plugins\PluginManager;
use Kanopi\Firewall\Plugins\ScheduledRuleInterface;
use Kanopi\Firewall\Storage\StorageFactory;
use Kanopi\Firewall\Storage\AtomicAddInterface;
use Kanopi\Firewall\Storage\ConcurrencyGaugeInterface;
use Kanopi\Firewall\Storage\StorageInterface;
use Kanopi\Firewall\Tarpit\TarpitGate;
use Kanopi\Firewall\Traits\RequestFieldTrait;
use Kanopi\Firewall\Event\ConfiguredListeners;
use Kanopi\Firewall\Event\ChallengeFailed;
use Kanopi\Firewall\Event\ChallengeSolved;
use Kanopi\Firewall\Event\DecisionEvent;
use Kanopi\Firewall\Event\RequestAllowed;
use Kanopi\Firewall\Event\RequestBlocked;
use Kanopi\Firewall\Event\RequestChallenged;
use Kanopi\Firewall\Event\RequestMarked;
use Kanopi\Firewall\Event\RequestRecorded;
use Kanopi\Firewall\Event\RequestRedirected;
use Kanopi\Firewall\Event\RequestTarpitted;
use Kanopi\Firewall\Utility\Config;
use Kanopi\Firewall\Utility\Connections;
use Kanopi\Firewall\Utility\DegradedBackends;
use Kanopi\Firewall\Utility\TrustedProxies;
use Kanopi\Firewall\Utility\NoStore;
use Kanopi\Firewall\Utility\PanicSwitch;
use Kanopi\Firewall\Utility\RequestPath;
use Kanopi\Firewall\Utility\ReverseDns\ReverseDnsSettings;
use Kanopi\Firewall\Utility\Schedule;
use Kanopi\Firewall\Utility\PluginConfigNormalizer;
use Psr\EventDispatcher\EventDispatcherInterface;
use Symfony\Component\HttpFoundation\Request;

/**
 * Firewall class that creates and evaluates requests.
 */
final class Firewall
{
    use \Kanopi\Firewall\Traits\AddressMatchTrait;
    use LoggingTrait;
    use RequestFieldTrait;

    /**
     * Firewall Mode.
     */
    private FirewallMode $firewallMode;

    /**
     * Whether the site is refusing everyone but `global.lockdown_allow`.
     *
     * Deliberately *not* a `FirewallMode`. Modes are the delivery axis -- exit, throw, log,
     * nothing -- and lockdown is a policy axis: who gets served. Conflating them would mean
     * a host running `mode: exception` had to give that up to enter lockdown, so the library
     * would start calling `exit()` on a framework mid-incident, which is the worst possible
     * moment to discover it (#304).
     *
     * `mode: lockdown` and a panic file saying `lockdown` still work; they are shorthand for
     * "lock down, and deliver refusals the way `block` does".
     */
    private bool $lockdown = false;

    /**
     * What the panic file asked for, and whether it got it.
     *
     * @var array{active: bool, mode: FirewallMode|null, path: string|null, problem: string|null}
     */
    private array $panicSwitch;

    /**
     * The mode the configuration asked for, before any panic file overrode it.
     */
    private FirewallMode $configuredMode;

    /**
     * Where `path` comes from: `pathinfo` or `script_name` (#414).
     */
    private string $pathSource = RequestPath::PATHINFO;

    /**
     * Where the application starts, for `script_name`, normalised; `''` for the root.
     */
    private string $basePath = '';

    /**
     * Whether a request with no client address has already been reported (#403).
     */
    private bool $reportedNoClientKey = false;

    /**
     * Create a new Firewall Object.
     *
     * @param StorageInterface $storage
     *   Storage to write data to.
     * @param PluginManager $blockingPluginManager
     *   Plugin manager for Blocking Plugins.
     * @param PluginManager $bypassPluginManager
     *   Plugin manager for Bypass Plugins.
     * @param PluginManager $challengePluginManager
     *   Plugin manager for Challenge Plugins.
     * @param array $config
     *   Global configuration that can be set as defaults.
     * @param ChallengeProviderInterface|null $challengeProvider
     *   Provider named by `challenge.provider`, used for every challenge
     *   plugin that does not name one of its own. Required iff at least
     *   one challenge plugin is configured.
     * @param TokenManager|null $tokenManager
     *   Mints / verifies the pass token issued after a challenge is
     *   solved. Required iff $challengeProvider is set.
     * @param array<string, mixed> $challengeConfig
     *   Subset of config relevant to the challenge flow: path,
     *   cookie_name, header_name.
     * @param ChallengeProviderRegistry|null $challengeProviderRegistry
     *   Resolves the providers named by individual plugins. Built
     *   alongside $challengeProvider, which is the registry's default —
     *   holding it separately keeps the single-provider paths reading
     *   exactly as they did.
     * @param EventDispatcherInterface|null $eventDispatcher
     *   Any PSR-14 dispatcher. The firewall announces its decisions to it and
     *   ignores whatever comes back; see `DecisionEvent` for why that is not
     *   an oversight (#218). NULL disables the whole mechanism at the cost of
     *   a null check.
     * @param PluginManager|null $recordPluginManager
     *   Rules with `response: record`, which write a client to the block list
     *   and let the request through (#203). NULL when none are configured.
     * @param PluginManager|null $redirectPluginManager
     *   Rules with `response: redirect`, which send the visitor somewhere
     *   instead of refusing them (#203).
     * @param PluginManager|null $tarpitPluginManager
     *   Rules that hold a request still before letting it continue.
     * @param PluginManager|null $markPluginManager
     *   Rules with `response: mark`, which annotate the request and leave the
     *   decision to the application (#203).
     */
    protected function __construct(
        private StorageInterface $storage,
        private PluginManager $blockingPluginManager,
        private PluginManager $bypassPluginManager,
        private PluginManager $challengePluginManager,
        private array $config,
        private ?ChallengeProviderInterface $challengeProvider = null,
        private ?TokenManager $tokenManager = null,
        private array $challengeConfig = [],
        private ?ChallengeProviderRegistry $challengeProviderRegistry = null,
        private ?EventDispatcherInterface $eventDispatcher = null,
        private ?PluginManager $recordPluginManager = null,
        private ?PluginManager $redirectPluginManager = null,
        private ?PluginManager $markPluginManager = null,
        private ?PluginManager $tarpitPluginManager = null,
        private ?TarpitGate $tarpitGate = null,
        private ?ConfiguredListeners $configuredListeners = null,
        private ?TrustedProxies $trustedProxies = null
    ) {
        $this->firewallMode = FirewallMode::tryFrom($config['mode'] ?? 'block') ?? FirewallMode::Block;
        $this->configuredMode = $this->firewallMode;

        // Read here, so it lands before the mode is used and before the debug
        // line below reports it. One stat per Firewall instance -- which is one
        // per request under PHP-FPM and mod_php, and that is the whole point:
        // the switch takes effect on the next request, with no deploy and no
        // pool reload (#207).
        // `lockdown` as a mode is shorthand: it means lockdown, delivered the
        // way `block` delivers. A host that needs `exception` delivery sets
        // `global.lockdown: true` and keeps its mode.
        if ($this->firewallMode === FirewallMode::Lockdown) {
            $this->lockdown = true;
            $this->firewallMode = FirewallMode::Block;
            $this->configuredMode = FirewallMode::Block;
        }

        if (($config['lockdown'] ?? false) === true) {
            $this->lockdown = true;
        }

        $this->configurePathSource($config);

        $this->panicSwitch = PanicSwitch::read($config['panic_file'] ?? null);

        if ($this->panicSwitch['active'] && $this->panicSwitch['mode'] instanceof FirewallMode) {
            $this->firewallMode = $this->panicSwitch['mode'];

            // Same shorthand, reached from a file instead of the config.
            if ($this->firewallMode === FirewallMode::Lockdown) {
                $this->lockdown = true;
                $this->firewallMode = FirewallMode::Block;
            }

            // Warning, on every request, and that is deliberate. The realistic
            // failure of a panic switch is not somebody flipping it -- it is
            // somebody flipping it during an incident and nobody noticing it is
            // still on three weeks later. There is no state anywhere else that
            // says so, so this line is the whole safety mechanism.
            $this->getLogger()->warning('Firewall panic switch is ACTIVE', [
                'panic_file' => $this->panicSwitch['path'],
                'configured_mode' => $this->configuredMode->value,
                'effective_mode' => $this->firewallMode->value,
                'remove_to_restore' => $this->panicSwitch['path'],
            ]);
        } elseif ($this->panicSwitch['problem'] !== null) {
            // Error, not warning. A panic file that exists and does nothing
            // means somebody reached for the switch and it did not take -- and
            // they are not watching the logs to find that out, they are
            // watching the site. Failing safe is right; failing quietly is not.
            $this->getLogger()->error('Firewall panic file is present but was not applied', [
                'panic_file' => $this->panicSwitch['path'],
                'problem' => $this->panicSwitch['problem'],
                'effective_mode' => $this->firewallMode->value,
            ]);
        }

        // count(), not count(getPlugins()). The latter is
        // iterator_to_array(getIterator()), which constructs every plugin -- and
        // PHP evaluates arguments before the call, so it ran at every log level,
        // including the production ones that discard this line. Plugin
        // constructors open storage connections, read config files and build
        // caches, so the whole registry was being built on every request to
        // produce three numbers that were then thrown away (#248).
        $this->getLogger()->debug('Firewall instance created', [
            'storage_type' => $storage::class,
            'blocking_plugins_count' => $blockingPluginManager->count(),
            'bypass_plugins_count' => $bypassPluginManager->count(),
            'challenge_plugins_count' => $challengePluginManager->count(),
            'config_keys' => array_keys($config), // Log keys instead of full config to avoid sensitive data
            'mode' => $this->firewallMode->value,
            'panic_switch' => $this->panicSwitch['active'],
            'challenge_enabled' => $challengeProvider instanceof \Kanopi\Firewall\Challenge\ChallengeProviderInterface,
        ]);
        $this->storage->expire();
    }

    /**
     * Creates a new instance of the class with a merged configuration.
     *
     * This method accepts zero or more configuration inputs. Each input can be:
     * - A string representing a path to a YAML configuration file, which will be parsed.
     * - An array containing configuration data.
     * - Null, which will be treated as an empty configuration.
     *
     * All configurations are merged in the order they are passed, layered on top of
     * the default configuration loaded from `config.yml`.
     *
     * Configuration inputs are loaded leniently by default: a string that
     * does not reference a readable file, and an argument that is neither
     * string, array, nor null, are both skipped rather than raising. Unlike
     * before, a skipped or malformed input is no longer silent — each one is
     * logged at `error` level, and setting `global.require_config: true` (or
     * defining `KANOPI_FIREWALL_REQUIRE_CONFIG`) turns it into a startup
     * failure instead.
     *
     * @param array<int, string|array<string, mixed>|null> $configs
     *   Zero or more configurations to merge.
     *   Each can be a YAML file path (string), a config array, or null.
     * @param array<string, mixed> $overrides
     *   Override values of the configs.
     * @param EventDispatcherInterface|null $eventDispatcher
     *   Any PSR-14 dispatcher, to be told what the firewall decided about each
     *   request (#218). A parameter rather than a config key because a
     *   dispatcher is an object the host already has and YAML cannot name one.
     *   Optional and trailing, so every existing call keeps working.
     *
     * @return self
     *   A new instance of the class initialized with the merged config.
     *
     * @throws ConfigurationException
     *   When challenge plugins are configured without a `challenge.secret`,
     *   when `challenge.provider` — or a provider named by a plugin's
     *   `metadata.challenge_provider` — cannot be resolved to a
     *   ChallengeProviderInterface, when `global.require_trusted_proxies`
     *   is enabled and no trusted proxies have been set, or when
     *   `global.require_config` is enabled and any config input failed to
     *   load.
     * @throws StorageException
     *   When the configured storage backend cannot create, read, or write
     *   its backing file, or — as `StorageConnectionException` — when a
     *   database-backed storage cannot reach its database.
     */
    public static function create(
        array $configs = [],
        array $overrides = [],
        ?EventDispatcherInterface $eventDispatcher = null
    ): self {
        // Load default config first. Clear first, read after: `Config::load()`
        // never throws, so the only evidence that a config file was missing,
        // unreadable, or malformed is the list it leaves behind.
        Config::clearLoadErrors();
        $config = Config::load(array_merge([__DIR__ . '/../config/config.yml'], $configs), $overrides);
        $configLoadErrors = Config::getLoadErrors();

        // Named connections, resolved here rather than in Config::load(): loading
        // a configuration to lint it should not open connections, and the compiled
        // config cache cannot hold an object (#395). A reference to a name that is
        // not declared is a ConfigurationException, as any wiring the firewall
        // refuses to start with is.
        $config = Connections::resolveIn($config);
        $configLoadWarnings = Config::getLoadWarnings();

        // Read the flag before the array_filter() below strips an explicit
        // `require_config: false` and makes it indistinguishable from unset.
        $requireConfig = self::requireConfig(
            isset($config['global']) && is_array($config['global']) ? $config['global'] : []
        );

        // Same reason, and the same trap: `behind_proxy: false` is the whole
        // point of the setting (#99), and array_filter() would strip it as a
        // falsy value before checkTrustedProxiesPosture() ever saw it —
        // leaving "asserted: no proxy" indistinguishable from "never said".
        $behindProxy = self::behindProxy(
            isset($config['global']) && is_array($config['global']) ? $config['global'] : []
        );

        // Set the default values.
        $config['logger'] = isset($config['logger']) && is_array($config['logger']) ? array_filter($config['logger']) : [];
        $config['storage'] = isset($config['storage']) && is_array($config['storage']) ? array_filter($config['storage']) : [];
        $config['global'] = isset($config['global']) && is_array($config['global']) ? array_filter($config['global']) : [];
        $config['challenge'] = isset($config['challenge']) && is_array($config['challenge']) ? $config['challenge'] : [];

        LoggingFactory::setLogger(LoggingFactory::create($config['logger']));

        // The logger only exists now, so this is the first moment a load
        // failure recorded above can actually reach an operator.
        self::reportConfigLoadFailures($configLoadErrors, $requireConfig);
        self::reportConfigLoadWarnings($configLoadWarnings);

        // Every plugin reads `$request->getClientIp()`. Symfony only honors
        // proxy headers (X-Forwarded-For, Forwarded, X-Real-IP, …) when the
        // integrator has called `Request::setTrustedProxies(...)`. If trusted
        // proxies aren't configured but the application sits behind a proxy
        // anyway, attackers can spoof their source IP via X-Forwarded-For
        // and trivially bypass IP/CIDR allowlists and per-IP rate limits.
        //
        // We can't detect "is there actually a proxy in front of me?" — that's
        // deployment-specific. What we can do is surface that the firewall is
        // currently trusting whatever Symfony does by default, and let the
        // operator assert the fact we cannot observe:
        //
        //   * `global.behind_proxy: false` — asserted: nothing in front of this
        //     deployment. The check is skipped silently.
        //   * `global.behind_proxy: true` — asserted: there IS a proxy, so a
        //     missing `Request::setTrustedProxies(...)` is a definite
        //     misconfiguration and is logged at `error`.
        //   * unset — the posture is genuinely unknown, so warn and continue.
        //     This one still fires per request, deliberately: it is an
        //     unresolved security question, and it is now resolvable from
        //     config rather than something an operator has to live with.
        //
        // `global.require_trusted_proxies: true` escalates whichever of those
        // applies into a startup `ConfigurationException`.
        self::checkTrustedProxiesPosture($config['global'], $behindProxy);

        // Normalize configuration to the new plugins: array format.
        $config = PluginConfigNormalizer::normalize($config);

        // Coerced before anything reads it. `plugins:` is a YAML list an
        // operator hand-edits, so `plugins: nope` is an ordinary mistake -- and
        // it used to reach a method typed `array` and leave as a TypeError,
        // which a host catching `\Exception` does not catch (#281).
        $declaredPlugins = is_array($config['plugins'] ?? null) ? $config['plugins'] : [];

        self::warnOnDuplicatePluginNames($declaredPlugins);

        // Before the first request, so a typo in a page or CSS that would
        // break out of its style block is found at deploy (#452).
        self::checkRefusalPages($config['global'], $declaredPlugins);

        // Here, so a provider name that does not exist or a resolver that cannot be
        // built stops the firewall starting rather than quietly leaving crawler rules
        // unverified. Rules are built lazily and read these settings when they verify
        // (#473).
        ReverseDnsSettings::configure($config['global'], $declaredPlugins);

        // Partition plugins by response type and sort by weight.
        $partitioned = PluginConfigNormalizer::partitionAndSort($declaredPlugins);

        LoggingFactory::logger()->debug('Starting Firewall', [
            'logger_config_keys' => array_keys($config['logger']),
            'storage_config_keys' => array_keys($config['storage']),
            'allow_plugins_count' => count($partitioned['allow']),
            'block_plugins_count' => count($partitioned['block']),
            'challenge_plugins_count' => count($partitioned['challenge']),
            'global_config_keys' => array_keys($config['global']),
        ]);

        // Built before the challenge pieces rather than inline below, because
        // per-token revocation reads from the same store the block list uses
        // and there is no reason for a second one (#368).
        $storage = StorageFactory::create($config['storage']);

        [$challengeProvider, $tokenManager, $challengeConfig, $providerRegistry] = self::createChallengePieces(
            $config['challenge'],
            $partitioned['challenge'],
            $storage
        );

        $firewall = new self(
            $storage,
            PluginManager::createFromPluginsArray($partitioned['block']),
            PluginManager::createFromPluginsArray($partitioned['allow']),
            PluginManager::createFromPluginsArray($partitioned['challenge']),
            $config['global'],
            $challengeProvider,
            $tokenManager,
            $challengeConfig,
            $providerRegistry,
            $eventDispatcher,
            PluginManager::createFromPluginsArray($partitioned['record']),
            PluginManager::createFromPluginsArray($partitioned['redirect']),
            PluginManager::createFromPluginsArray($partitioned['mark']),
            PluginManager::createFromPluginsArray($partitioned['tarpit']),
            self::createTarpitGate($config['tarpit'] ?? [], $partitioned['tarpit'], $storage),
            // `events.listeners` and `metrics.statsd` (#396). Built here, so a
            // listener that cannot be built is a ConfigurationException from
            // create() rather than an error on the first blocked visitor.
            self::configuredListeners($config),
            // Validated here, so a range that trusts every client or a header
            // that is not one stops the firewall starting (#397).
            TrustedProxies::fromGlobal($config['global'])
        );

        LoggingFactory::logger()->debug('Firewall initialized', [
            'logger_config_keys' => array_keys($config['logger']),
            'storage_config_keys' => array_keys($config['storage']),
            'allow_plugins_count' => count($partitioned['allow']),
            'block_plugins_count' => count($partitioned['block']),
            'challenge_plugins_count' => count($partitioned['challenge']),
            'global_config_keys' => array_keys($config['global']),
        ]);

        return $firewall;
    }

    /**
     * Build the challenge collaborators (or skip if not needed).
     *
     * Returns `[provider|null, tokenManager|null, normalizedChallengeConfig,
     * registry|null]`. When no challenge plugins are present and no
     * challenge block was declared, the slots are empty/null and the
     * firewall acts as if the feature did not exist.
     *
     * Failing here (rather than at first request) keeps a missing secret
     * from looking like a 500 deep in the request lifecycle. The same goes
     * for a provider a plugin names: `warmUp()` constructs every one of
     * them now, so a typo or a missing `site_key` is a startup failure
     * rather than a surprise for the first visitor to trip that rule.
     *
     * @param array<string, mixed> $challengeConfig
     *   The `challenge:` section from the loaded YAML.
     * @param array<int, array<string, mixed>> $challengePlugins
     *   Plugin entries partitioned into the challenge bucket. Read for the
     *   providers they name; empty means the feature is not in use.
     * @param StorageInterface|null $storage
     *   The configured store, for the per-token revocation list. Only touched
     *   when `challenge.revocable` is on.
     *
     * @return array{0: ?ChallengeProviderInterface, 1: ?TokenManager, 2: array<string, mixed>, 3: ?ChallengeProviderRegistry}
     *
     * @throws ConfigurationException
     *   When challenge plugins exist but no secret is configured, when
     *   `challenge.page` cannot be used, or when a provider named by the
     *   config or by a plugin cannot be resolved.
     */
    private static function createChallengePieces(
        array $challengeConfig,
        array $challengePlugins,
        ?StorageInterface $storage = null
    ): array {
        $hasChallengePlugins = $challengePlugins !== [];

        $defaults = [
            'provider' => 'math',
            'secret' => '',
            'cookie_name' => 'fw_challenge_pass',
            'cookie_path' => '/',
            'status_code' => 200,
            'retry_after' => self::CHALLENGE_RETRY_AFTER,
            'header_name' => 'X-Firewall-Challenge',
            'path' => '/_firewall/challenge',
            'provider_options' => [],
            'audience' => '',
            'ttl' => self::CHALLENGE_TTL_FALLBACK,
            'passes_valid_from' => 0,
            'revocable' => false,
        ];

        $challengeConfig = array_replace($defaults, $challengeConfig);

        if (!$hasChallengePlugins) {
            return [null, null, $challengeConfig, null];
        }

        $secret = (string) ($challengeConfig['secret'] ?? '');
        if ($secret === '') {
            throw new ConfigurationException(
                'response: challenge plugins are configured but `challenge.secret` is '
                . 'empty. Set a long, random secret (typically from an env var) so '
                . 'pass tokens can be HMAC-signed.'
            );
        }

        $challengeConfig['cookie_path'] = self::challengeCookiePath($challengeConfig['cookie_path'] ?? '/');
        $challengeConfig['status_code'] = self::challengeStatusCode($challengeConfig['status_code'] ?? 200);
        $challengeConfig['retry_after'] = self::challengeRetryAfterSeconds($challengeConfig['retry_after'] ?? self::CHALLENGE_RETRY_AFTER);

        // Refused here rather than left for the page to drop, so a typo in a
        // key, or CSS that would break out of the style block, is found at
        // deploy and not by a visitor seeing the old page (#451).
        $challengeConfig['page'] = ChallengePage::fromConfig($challengeConfig['page'] ?? null);

        $providerOptions = $challengeConfig['provider_options'] ?? [];
        $defaultProvider = (string) $challengeConfig['provider'];

        // Scope pass tokens so two instances sharing a secret but running
        // different challenges cannot accept each other's tokens. Defaults
        // to the provider name, which is what distinguishes them; operators
        // running the same provider in several places can override it.
        $audience = trim((string) ($challengeConfig['audience'] ?? ''));
        if ($audience === '') {
            $audience = $defaultProvider;
        }

        $tokenManager = new TokenManager(
            $secret,
            $audience,
            $defaultProvider,
            self::challengePassCutoff($challengeConfig['passes_valid_from'] ?? null),
            // NULL unless asked for. A deployment that never revokes anything
            // should not pay a storage read per verified pass, which is the
            // whole reason this is opt-in rather than always on.
            ($challengeConfig['revocable'] ?? false) === true && $storage instanceof StorageInterface
                ? new PassRevocationList($storage)
                : null
        );

        $challengeProviderRegistry = new ChallengeProviderRegistry(
            $tokenManager,
            $defaultProvider,
            is_array($providerOptions) ? $providerOptions : []
        );
        $challengeProviderRegistry->warmUp(self::declaredChallengeProviders($challengePlugins));

        return [
            $challengeProviderRegistry->get($defaultProvider),
            $tokenManager,
            $challengeConfig,
            $challengeProviderRegistry,
        ];
    }

    /**
     * Read `challenge.cookie_path`, refusing one a browser could not use (#514).
     *
     * A path the browser would ignore, or that `setcookie()` would throw on, is
     * found at deploy rather than by the first visitor who solves a challenge.
     *
     * @param mixed $path
     *   The configured value.
     *
     * @return string
     *   The path, without a trailing slash unless it is `/`.
     *
     * @throws ConfigurationException
     *   When it is not a string starting with `/`, or holds a character a
     *   cookie path cannot.
     */
    public static function challengeCookiePath(mixed $path): string
    {
        if (!is_string($path) || !str_starts_with($path, '/') || strpbrk($path, ",; \t\r\n\v\f") !== false) {
            throw new ConfigurationException(
                '`challenge.cookie_path` must be a path starting with `/`, with no spaces, commas or '
                . 'semicolons, such as `/search`. Leave it out for `/`, the whole site.'
            );
        }

        return $path === '/' ? '/' : rtrim($path, '/');
    }

    /**
     * Read `challenge.status_code`, refusing anything that is not an HTTP status (#531).
     *
     * 200 is the default and what every release before this one sent. The others
     * exist because a 200 from PHP is what some hosts bill as a visit: Pantheon
     * counts 200-level responses from PHP and not 400-level ones, so a challenge
     * served as 200 stops a bot without stopping the bill. 403 says forbidden,
     * 429 and 503 say come back later, and those two carry `Retry-After`.
     *
     * Any status from 100 to 599 is accepted, the range RFC 9110 gives status
     * codes; the choice is the site's. Some are poor ones: a 3xx with no
     * `Location`, a 204 or 304 has no page a browser will show, and a 401 asks
     * for credentials. The documentation says so; the firewall doesn't refuse
     * them.
     *
     * @param mixed $status
     *   The configured value.
     *
     * @return int
     *   The status.
     *
     * @throws ConfigurationException
     *   When it is not an integer from 100 to 599.
     */
    public static function challengeStatusCode(mixed $status): int
    {
        if (!is_int($status) || $status < self::CHALLENGE_STATUS_MIN || $status > self::CHALLENGE_STATUS_MAX) {
            throw new ConfigurationException(sprintf(
                '`challenge.status_code` must be an HTTP status code, an integer from %d to %d, got %s. Leave it out for 200.',
                self::CHALLENGE_STATUS_MIN,
                self::CHALLENGE_STATUS_MAX,
                is_scalar($status) ? var_export($status, true) : get_debug_type($status)
            ));
        }

        return $status;
    }

    /**
     * Read `challenge.retry_after`, refusing anything but a whole number of seconds (#530).
     *
     * 0 sends no `Retry-After` at all. Any positive value is the site's choice:
     * a larger one asks a crawler that honours it to stay away longer, and a
     * person who reloads is never made to wait, because a browser ignores it.
     *
     * @param mixed $seconds
     *   The configured value.
     *
     * @return int
     *   Seconds, 0 for no header.
     *
     * @throws ConfigurationException
     *   When it is not an integer of 0 or more.
     */
    public static function challengeRetryAfterSeconds(mixed $seconds): int
    {
        if (!is_int($seconds) || $seconds < 0) {
            throw new ConfigurationException(sprintf(
                '`challenge.retry_after` must be a whole number of seconds, 0 or more, got %s. Use 0 to send no Retry-After, or leave it out for %d.',
                is_scalar($seconds) ? var_export($seconds, true) : get_debug_type($seconds),
                self::CHALLENGE_RETRY_AFTER
            ));
        }

        return $seconds;
    }

    /**
     * `Retry-After`, in seconds, for a challenge served with `$status`.
     *
     * Sent with 429 and 503, which mean "come back later", and not with any
     * other status, which doesn't. `$seconds` is `challenge.retry_after`
     * (#530): 60 unless configured, the value the WordPress plugin already sends
     * with its 503, and 0 to send none.
     *
     * @param int $status
     *   The status the interstitial is sent with.
     * @param int $seconds
     *   `challenge.retry_after`.
     *
     * @return int
     *   Seconds, or 0 for no header.
     */
    public static function challengeRetryAfter(int $status, int $seconds = self::CHALLENGE_RETRY_AFTER): int
    {
        return in_array($status, [429, 503], true) ? $seconds : 0;
    }

    /**
     * Whether a browser sends a cookie scoped to `$cookiePath` with a request for `$path`.
     *
     * RFC 6265 section 5.1.4: the same path, or one under it on a `/` boundary,
     * so `/search` covers `/search` and `/search/x` and not `/searching`.
     */
    private function cookiePathMatches(string $path, string $cookiePath): bool
    {
        if ($cookiePath === '/' || $path === $cookiePath) {
            return true;
        }

        return str_starts_with($path, $cookiePath . '/');
    }

    /**
     * Refuse to start with a block or lockdown page that cannot be used (#452).
     *
     * `global.block_page`, `global.lockdown_page`, and each rule's `metadata.block_page`
     * and `metadata.banning_message`. Read off the config entries, as
     * declaredChallengeProviders() does, so no plugin is built to ask.
     *
     * @param array<string, mixed> $global
     *   The `global:` section.
     * @param array<int, mixed> $declaredPlugins
     *   The `plugins:` entries.
     *
     * @throws ConfigurationException
     *   Naming the setting and every problem with it.
     */
    private static function checkRefusalPages(array $global, array $declaredPlugins): void
    {
        BlockPage::fromConfig('global.block_page', $global['block_page'] ?? null);
        BlockPage::fromConfig('global.lockdown_page', $global['lockdown_page'] ?? null);

        foreach ($declaredPlugins as $index => $declaredPlugin) {
            $metadata = is_array($declaredPlugin) && is_array($declaredPlugin['metadata'] ?? null)
                ? $declaredPlugin['metadata']
                : [];

            $name = is_string($metadata['name'] ?? null) ? $metadata['name'] : '#' . $index;

            $label = sprintf('rule "%s" metadata.block_page', $name);
            BlockPage::fromConfig($label, $metadata['block_page'] ?? null);

            $merged = BlockPage::mergedProblems($global['block_page'] ?? null, $metadata['block_page'] ?? null);
            if ($merged !== []) {
                throw new ConfigurationException($label . ': ' . implode('; ', $merged));
            }

            $message = $metadata['banning_message'] ?? null;
            if ($message !== null && !is_string($message)) {
                throw new ConfigurationException(sprintf(
                    'rule "%s" metadata.banning_message must be text, not %s',
                    $name,
                    get_debug_type($message)
                ));
            }
        }
    }

    /**
     * Collect the provider names the challenge plugins ask for.
     *
     * Read straight off the config entries rather than from constructed
     * plugins: plugins are lazily built (see `LazyObjectRegistry`), and
     * instantiating every challenge plugin at startup just to ask it which
     * provider it wants would undo that. The key read here is the same one
     * `AbstractPluginBase::getChallengeProviderName()` reads at request
     * time, so the two cannot disagree for plugins built on the base class.
     *
     * @param array<int, array<string, mixed>> $challengePlugins
     *   Plugin entries from the challenge bucket.
     *
     * @return array<int, string>
     *   Provider names, with duplicates and blanks left for the registry
     *   to normalize.
     */
    private static function declaredChallengeProviders(array $challengePlugins): array
    {
        $names = [];

        foreach ($challengePlugins as $challengePlugin) {
            $metadata = $challengePlugin['metadata'] ?? [];
            $provider = is_array($metadata) ? ($metadata['challenge_provider'] ?? null) : null;

            if (is_string($provider)) {
                $names[] = $provider;
            }
        }

        return $names;
    }

    /**
     * Is a complete config load mandatory for this firewall?
     *
     * Sources, in precedence order:
     *   1. `global.require_config` in the merged config — the normal place
     *      to set it, and reachable from an override
     *      (`['[global][require_config]' => true]`) as well as YAML.
     *   2. The `KANOPI_FIREWALL_REQUIRE_CONFIG` constant, following the same
     *      pattern as the `KANOPI_FIREWALL_CACHE_*` constants. This is the
     *      one that survives the case the flag exists for: when the *only*
     *      config file is the one that failed to load, its YAML cannot
     *      possibly carry the flag, so bootstrap PHP has to.
     *   3. Off — the 2.x default, so existing setups that pass optional
     *      config paths keep working.
     *
     * @param array<string, mixed> $globalConfig
     *   The `global` config section, before `array_filter()` strips falsey
     *   values.
     */
    private static function requireConfig(array $globalConfig): bool
    {
        if (array_key_exists('require_config', $globalConfig)) {
            return (bool) $globalConfig['require_config'];
        }

        return defined('KANOPI_FIREWALL_REQUIRE_CONFIG') && (bool) KANOPI_FIREWALL_REQUIRE_CONFIG;
    }

    /**
     * Warn when two plugin entries declare the same `metadata.name`.
     *
     * The point of naming a rule is telling it apart from the others in the
     * log, so two rules answering to `office` puts an operator back where they
     * started -- and silently, because nothing about the config looks wrong.
     *
     * A warning rather than an exception: a duplicate name is untidy rather
     * than dangerous. Nothing the firewall does depends on the name, only what
     * it says afterwards, and refusing to start over a label would be a worse
     * outcome than the ambiguity it prevents.
     *
     * Only declared names are checked. Two entries of the same class with no
     * name still share one, which is the status quo this feature exists to let
     * an operator opt out of -- warning about it would fire on almost every
     * configuration in existence and say nothing actionable.
     *
     * @param array<int|string, mixed> $plugins
     *   Plugin entries, after normalisation to the `plugins:` array format.
     */
    private static function warnOnDuplicatePluginNames(array $plugins): void
    {
        $seen = [];

        foreach ($plugins as $plugin) {
            // No `is_array()` guard, and a non-map entry does reach here --
            // this runs before `partitionAndSort()`, which is where such an
            // entry is dropped. It is safe for a different reason: `??` is
            // null-safe over a missing offset on any type, including a string
            // or an int, and the `is_string()` test below then rejects the
            // NULL. Named explicitly because the previous note here claimed
            // the ordering was the other way round, which it never was (#281).
            $name = $plugin['metadata']['name'] ?? null;

            if (!is_string($name)) {
                continue;
            }

            $name = trim($name);

            if ($name === '') {
                continue;
            }

            $seen[$name][] = is_string($plugin['plugin'] ?? null) ? $plugin['plugin'] : 'unknown';
        }

        foreach ($seen as $name => $classes) {
            if (count($classes) < 2) {
                continue;
            }

            LoggingFactory::logger()->warning('Two or more plugins declare the same name, so their log lines cannot be told apart', [
                'name' => $name,
                'declared_by' => $classes,
                'count' => count($classes),
            ]);
        }
    }

    /**
     * Surface config inputs that did not load (#78).
     *
     * `Config::loadFile()` returns `[]` for a missing, unreadable, or
     * malformed file. An empty plugin registry makes `PluginManager::
     * evaluate()` return false for every request, so a mistyped path used to
     * produce a firewall that allowed everything, with no exception and
     * nothing in the log to say why — a silent fail-open on a security
     * component.
     *
     * Behaviour mirrors `checkTrustedProxiesPosture()`:
     *   * default — log every failure at `error` and start anyway, because
     *     optional config paths are an established 2.x usage.
     *   * `global.require_config: true` — refuse to start, so a deploy that
     *     renames or fails to ship a config file fails the deploy instead of
     *     quietly disabling the firewall.
     *
     * @param array<int, array{file: string, message: string}> $errors
     *   Failures recorded by `Config::load()`.
     * @param bool $requireConfig
     *   Whether a complete load is mandatory.
     *
     * @throws ConfigurationException
     *   When `$requireConfig` is true and at least one input failed.
     */
    protected static function reportConfigLoadFailures(array $errors, bool $requireConfig): void
    {
        if ($errors === []) {
            return;
        }

        foreach ($errors as $error) {
            LoggingFactory::logger()->error(
                'Firewall config file failed to load — its rules are NOT active',
                [
                    'file' => $error['file'],
                    'reason' => $error['message'],
                    'require_config' => $requireConfig,
                ]
            );
        }

        if (!$requireConfig) {
            return;
        }

        throw new ConfigurationException(sprintf(
            'global.require_config is enabled and %d config input(s) failed to load: %s',
            count($errors),
            implode('; ', array_map(
                static fn (array $error): string => $error['file'] . ' — ' . $error['message'],
                $errors
            ))
        ));
    }

    /**
     * Report config inputs that loaded, but not from where they should have.
     *
     * Warnings and failures are reported separately on purpose. A failure means
     * rules are missing, which `global.require_config` may reasonably refuse to
     * start over. A warning means the rules are present but stale — a remote
     * include served from cache after the fetch failed. Escalating that to a
     * failure would take a site down over a momentary DNS blip while a
     * known-good copy sat on disk, which is the opposite of what the fallback
     * exists to do.
     *
     * @param array<int, array{file: string, message: string}> $warnings
     *   Degraded loads recorded by `Config::load()`.
     */
    protected static function reportConfigLoadWarnings(array $warnings): void
    {
        foreach ($warnings as $warning) {
            LoggingFactory::logger()->warning(
                'Firewall config loaded in a degraded state',
                [
                    'file' => $warning['file'],
                    'reason' => $warning['message'],
                ]
            );
        }
    }

    /**
     * Resolve `global.behind_proxy` into the operator's asserted posture.
     *
     * Must be called on the raw global config, before `create()` runs
     * `array_filter()` over it — see the call site.
     *
     * Accepts the boolean-ish strings `filter_var()` understands ("false",
     * "0", "no", "off" and their true counterparts) so a value arriving from
     * an `%env()%` token or a quoted YAML scalar behaves like a real boolean.
     *
     * @param array<string, mixed> $globalConfig
     *   The `global` config section, unfiltered.
     *
     * @return bool|null
     *   TRUE or FALSE when the operator asserted a posture, NULL when the key
     *   is absent or its value is not interpretable as a boolean. NULL means
     *   "unknown", which warns — failing safe, because silencing a security
     *   warning is the dangerous direction to guess in.
     */
    private static function behindProxy(array $globalConfig): ?bool
    {
        if (!array_key_exists('behind_proxy', $globalConfig)) {
            return null;
        }

        $value = $globalConfig['behind_proxy'];

        // `behind_proxy:` with nothing after it parses to NULL, and an
        // `%env()%` token resolving to an unset variable gives ''. filter_var()
        // reads both as FALSE, which would silence a security warning because
        // someone left a key half-written. Neither is an assertion, so treat
        // them as "unknown" and let the warning stand.
        if ($value === null || $value === '') {
            return null;
        }

        return filter_var($value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }

    /**
     * Detect and warn (or fail) on a missing trusted-proxies posture.
     *
     * If `Request::getTrustedProxies()` returns an empty list, the firewall
     * is trusting whatever Symfony's defaults dictate for the proxy
     * headers — which on every Symfony version since 4.4 means
     * `X-Forwarded-For` does NOT influence `getClientIp()` unless trusted
     * proxies are set, but a custom `Request` subclass or future Symfony
     * default could change that. Log a warning so operators behind a proxy
     * see the misconfiguration in their normal log channel.
     *
     * Two settings interact, because they answer two different questions.
     *
     * `global.behind_proxy` states a fact about the deployment that the
     * library cannot observe for itself (#99):
     *   * `false` — asserted: no proxy in front of this deployment. Nothing
     *     can spoof a forwarding header past a proxy that does not exist, so
     *     the check returns silently. This is the only way to stop the
     *     warning without lying to `Request::setTrustedProxies()`.
     *   * `true` — asserted: there IS a proxy. Missing trusted proxies is
     *     then a definite misconfiguration rather than an open question, so
     *     it is logged at `error` instead of `warning`.
     *   * unset — unknown. Warn, as 2.x always has.
     *
     * `global.require_trusted_proxies` decides how loud the unresolved cases
     * are, and is unchanged from 2.x:
     *   * `false` / unset (default) — log only.
     *   * `true` — throw `ConfigurationException` at startup so a missing
     *     trusted-proxies setup is a hard failure in production.
     *
     * `behind_proxy: false` wins over `require_trusted_proxies: true`: an
     * explicit assertion that there is no proxy makes the requirement moot,
     * and throwing anyway would leave the operator with no way to run.
     *
     * @param array<string, mixed> $globalConfig
     *   The `global` config section.
     * @param bool|null $behindProxy
     *   The operator's asserted posture, resolved by `behindProxy()` from the
     *   unfiltered config. NULL when they did not say.
     *
     * @throws ConfigurationException
     *   When `require_trusted_proxies` is true, no trusted proxies have been
     *   configured before `Firewall::create()` runs, and `behind_proxy` has
     *   not asserted that there is no proxy.
     */
    protected static function checkTrustedProxiesPosture(array $globalConfig, ?bool $behindProxy = null): void
    {
        // Either source answers it: the host's own call, or global.trusted_proxies,
        // which is applied for each evaluation (#397).
        if (Request::getTrustedProxies() !== [] || !empty($globalConfig['trusted_proxies'])) {
            return;
        }

        // Asserted "there is no proxy": nothing to spoof through, so there is
        // nothing to report. Checked before `require_trusted_proxies` on
        // purpose — see the docblock.
        if ($behindProxy === false) {
            return;
        }

        $require = !empty($globalConfig['require_trusted_proxies']);

        $message = 'Symfony Request::getTrustedProxies() is empty. If this '
            . 'application sits behind a proxy / load balancer, the firewall '
            . 'cannot trust the client IP and IP-based block / allow / rate-'
            . 'limit rules can be bypassed via X-Forwarded-For. List the proxy '
            . 'CIDRs in global.trusted_proxies, or call '
            . 'Request::setTrustedProxies(...) before Firewall::create() with '
            . 'the proxy CIDRs and the header bitmask you trust. If nothing '
            . 'is in front of this deployment, set global.behind_proxy=false '
            . 'to assert that and silence this message. Set '
            . 'global.require_trusted_proxies=true to make this a fatal '
            . 'startup error.';

        if ($behindProxy === true) {
            $message = 'global.behind_proxy is true but Symfony '
                . 'Request::getTrustedProxies() is empty, so the firewall '
                . 'cannot trust the client IP behind the proxy you have '
                . 'declared: IP-based block / allow / rate-limit rules can be '
                . 'bypassed via X-Forwarded-For. List the proxy CIDRs in '
                . 'global.trusted_proxies, or call '
                . 'Request::setTrustedProxies(...) before Firewall::create() '
                . 'with the proxy CIDRs and the header bitmask you trust.';
        }

        if ($require) {
            LoggingFactory::logger()->error($message);
            throw new ConfigurationException($message);
        }

        // An asserted-but-unwired proxy is a known defect, not an open
        // question, so it earns `error` rather than `warning`.
        if ($behindProxy === true) {
            LoggingFactory::logger()->error($message);
            return;
        }

        LoggingFactory::logger()->warning($message);
    }

    /**
     * The rules that could not be constructed, and why.
     *
     * A rule whose constructor throws is logged and skipped rather than
     * allowed to fatal the request (#247). For a block rule that is a
     * fail-open, and until now the only thing recording it was a log line --
     * so an integration with a status report could not tell a healthy firewall
     * from one quietly running three rules short. `drupal/basic_firewall`
     * reads the compiled configuration precisely so that "healthy" means
     * something, and a rate limit rule pointed at an unreachable Redis host
     * compiled, validated and reported healthy without ever running (#260).
     *
     * **This builds every rule that has not been built yet**, which is the
     * only way to answer the question on a request that has evaluated nothing.
     * Building a rule is what opens its storage connection, so reachability is
     * tested rather than assumed -- and that is the cost. Call it from a status
     * report or a health check, not from a request path. Anything built here
     * is reused by a later `evaluate()` in the same process, so it is paid
     * once.
     *
     * A rule that already failed is not retried, here or anywhere: a
     * constructor that throws on every request is not worth re-running, least
     * of all a connection that is not coming back.
     *
     * @return array<int, array{bucket: string, plugin: string, error: string}>
     *   One entry per rule that failed, naming the bucket it was configured in
     *   (`allow`, `challenge` or `block`), the rule as `Class:index` -- the
     *   index distinguishing two rules of the same class -- and the message
     *   its constructor threw. Empty when every configured rule is running.
     */
    public function getFailedRules(): array
    {
        $failed = [];

        foreach ($this->buckets() as $bucket => $pluginManager) {
            // Forces construction. The return is deliberately discarded: it is
            // the successes, and this method reports the failures, which the
            // manager collected on the way past.
            $pluginManager->getPlugins();

            foreach ($pluginManager->getFailedPlugins() as $entry) {
                $failed[] = [
                    'bucket' => $bucket,
                    'plugin' => $entry['plugin'],
                    'error' => $entry['error'],
                ];
            }
        }

        return $failed;
    }

    /**
     * The rules that are configured, running, and asleep right now.
     *
     * A scheduled rule matching nothing all afternoon looks exactly like a
     * broken one, and the afternoon is spent finding out which (#205). This is
     * the answer, next to the one for rules that are not running at all.
     *
     * Environment-dependent by nature: the same configuration answers
     * differently an hour later, which is why `--lint` checks the shape of a
     * schedule and this reports whether it is currently keeping the rule out.
     *
     * **This builds every rule that has not been built yet**, exactly as
     * `getFailedRules()` does and for the same reason. Call it from a status
     * report, not from a request path.
     *
     * @return array<int, array{bucket: string, plugin: string, window: string}>
     *   One entry per sleeping rule, naming the bucket it was configured in,
     *   the name it answers to, and the window it is waiting for. Empty when
     *   every rule is awake, which includes every rule with no schedule.
     */
    public function getSleepingRules(): array
    {
        $sleeping = [];

        foreach ($this->buckets() as $bucket => $pluginManager) {
            foreach ($pluginManager->getPlugins() as $plugin) {
                if (!$plugin instanceof ScheduledRuleInterface) {
                    continue;
                }

                $schedule = $plugin->getSchedule();

                if (!$schedule instanceof Schedule) {
                    continue;
                }

                if ($plugin->isActiveNow()) {
                    continue;
                }

                $sleeping[] = [
                    'bucket' => $bucket,
                    'plugin' => $plugin->getName(),
                    'window' => $schedule->describe(),
                ];
            }
        }

        return $sleeping;
    }

    /**
     * Tell the host what was decided, and never let that be why a request fails.
     *
     * Three things are going on in six lines, and each one is deliberate:
     *
     * 1. **No dispatcher, no cost.** The null check is the entire overhead for
     *    the hosts that register nothing, which is most of them. The event
     *    object is built by the caller, so this is not the place that decides
     *    whether it was worth building -- see the call sites, which construct
     *    inside the branch that already knows a decision was made.
     * 2. **The exception is swallowed.** A listener is host code doing host
     *    things: a StatsD socket, a queue, an HTTP call to a notifier. All of
     *    those fail, and none of them are a reason to stop blocking an
     *    attacker or to 500 a legitimate visitor. The verdict is already
     *    decided by the time this runs; a listener cannot change it, so a
     *    listener must not be able to break it either. This is the same
     *    fail-open reasoning as a rule whose constructor throws (#247).
     * 3. **It is logged at `error`.** Swallowing quietly would make a listener
     *    that has never once run look identical to one that works.
     *
     * @param DecisionEvent $decisionEvent
     *   The decision to announce.
     */
    private function announce(DecisionEvent $decisionEvent): void
    {
        if ($this->eventDispatcher instanceof EventDispatcherInterface) {
            try {
                $this->eventDispatcher->dispatch($decisionEvent);
            } catch (\Throwable $throwable) {
                $this->getLogger()->error('A decision listener threw, and was ignored', [
                    'event' => $decisionEvent::class,
                    'listener_error' => $throwable->getMessage(),
                    'listener_error_type' => $throwable::class,
                ]);
            }
        }

        // Then the listeners the configuration declares (#396). After the
        // host's, in a fixed order, so a host passing a dispatcher and
        // configuring listeners gets both -- PSR-14 has no addListener(), so
        // these cannot be attached to the host's own. Each is isolated inside
        // dispatch(), so a failing host dispatcher does not silence them.
        $this->configuredListeners?->dispatch($decisionEvent);
    }

    /**
     * The configuration's listeners, or null when it declares none -- so a firewall with
     * none does no work per decision to find that out.
     *
     * @param array<string, mixed> $config
     *   The loaded configuration.
     */
    private static function configuredListeners(array $config): ?ConfiguredListeners
    {
        $configuredListeners = ConfiguredListeners::fromConfig($config);

        return $configuredListeners->isEmpty() ? null : $configuredListeners;
    }

    /**
     * The decision listeners declared in the configuration.
     *
     * A dispatcher passed to `create()` is not listed: it is the host's, and what is
     * attached to it is the host's to report.
     *
     * @return array<int, string>
     *   One line per listener, naming it and the events it asked for.
     */
    public function getConfiguredListeners(): array
    {
        return $this->configuredListeners?->describe() ?? [];
    }

    /**
     * The mode the firewall is actually running in.
     *
     * Not necessarily the one in the configuration: a panic file can override
     * it (#207). `getConfiguredMode()` is the other half of that comparison.
     *
     * @return FirewallMode
     *   The mode every decision below is made in.
     */
    public function getMode(): FirewallMode
    {
        return $this->firewallMode;
    }

    /**
     * The mode the configuration asked for.
     *
     * Equal to `getMode()` unless a panic file is active.
     *
     * @return FirewallMode
     *   The configured mode.
     */
    public function getConfiguredMode(): FirewallMode
    {
        return $this->configuredMode;
    }

    /**
     * Whether the site is in lockdown.
     *
     * @return bool
     *   TRUE when everyone but `global.lockdown_allow` is being refused.
     */
    public function isLockedDown(): bool
    {
        return $this->lockdown;
    }

    /**
     * Whether a panic file is changing the mode, and what it said.
     *
     * A status page has no other way to tell: the effective mode alone cannot
     * distinguish "somebody set log in YAML" from "somebody is holding the
     * switch down". The difference matters, because only one of them is
     * supposed to be temporary.
     *
     * `problem` is set when a panic file exists and was not applied -- empty,
     * unreadable, or naming something that is not a mode. That is the fail-safe
     * working, and it is still worth reporting: somebody reached for the switch
     * and it did not take.
     *
     * @return array{active: bool, mode: FirewallMode|null, path: string|null, problem: string|null}
     *   As `PanicSwitch::read()` returned it at construction.
     */
    public function getPanicSwitch(): array
    {
        return $this->panicSwitch;
    }

    /**
     * Read `global.path_source` and `global.base_path` (#414).
     *
     * A value this does not understand falls back to `pathinfo`, the behaviour of every
     * release before the key existed, and says so -- the same way an unknown `mode` falls
     * back to `block` -- rather than refusing to start. `firewall-doctor` reports it as an
     * error, which is where a deploy gate finds it.
     *
     * @param array<string, mixed> $config
     *   The `global:` block.
     */
    private function configurePathSource(array $config): void
    {
        $source = $config['path_source'] ?? RequestPath::PATHINFO;

        if (!RequestPath::isValidSource($source)) {
            $this->getLogger()->warning('Unknown global.path_source, matching against pathinfo', [
                'path_source' => is_scalar($source) ? (string) $source : gettype($source),
            ]);
            $source = RequestPath::PATHINFO;
        }

        $basePath = RequestPath::normaliseBasePath($config['base_path'] ?? null);

        if ($basePath === null) {
            $this->getLogger()->warning('Unusable global.base_path, stripping nothing', [
                'base_path' => is_scalar($config['base_path']) ? (string) $config['base_path'] : gettype($config['base_path']),
            ]);
            $basePath = '';
        }

        $this->pathSource = (string) $source;
        $this->basePath = $basePath;
    }

    /**
     * Whether this client is on the lockdown allowlist.
     *
     * `global.lockdown_allow` only. Deliberately not the allow bucket -- see the call site.
     *
     * Entries are addresses, CIDR blocks or `start-end` ranges -- the notations `IpAddress`
     * accepts. An entry that is none of those matches nobody; `firewall-doctor` names it.
     *
     * An unset or empty list serves nobody, which is what "deny by default" means and is the
     * honest reading of a mode called lockdown. `firewall-doctor` reports the empty case
     * before you are relying on it, because the alternative is finding out by locking
     * yourself out.
     *
     * @param Request $request
     *   The request.
     *
     * @return bool
     *   TRUE when the client may carry on.
     */
    protected function passesLockdown(Request $request): bool
    {
        $allowed = $this->config['lockdown_allow'] ?? [];

        if (!is_array($allowed) || $allowed === []) {
            return false;
        }

        $address = (string) $request->getClientIp();

        if ($address === '') {
            return false;
        }

        foreach ($allowed as $pattern) {
            if (!is_string($pattern)) {
                continue;
            }

            if ($pattern === '') {
                continue;
            }

            // A `start-end` range as well as an address or CIDR, because the
            // IpAddress plugin takes all three. An allowlist that silently
            // ignored the notation an IP rule accepts would lock out the office
            // it names (#407).
            if ($this->addressMatches($address, $pattern) || $this->addressInRange($address, $pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Refuse a visitor because the site is in lockdown.
     *
     * **Records nothing, ever.** That is the whole reason this is a mode rather than two
     * ordinary rules: a catch-all block rule achieves the same refusal and writes every
     * legitimate visitor to the durable block list with escalation applied, so lifting the
     * lockdown leaves a block list full of customers (#304).
     *
     * 503 with `Retry-After`, not the banning status. A lockdown is temporary and
     * deliberate, which is what a 503 means -- and a CDN in front of the site will honour it
     * rather than caching a refusal it takes to be permanent.
     *
     * @param Request $request
     *   The request being refused.
     *
     * @throws FirewallLockdownException
     *   In `mode: exception`. Extends `FirewallBlockedException`, so a host
     *   that already catches that keeps working.
     */
    protected function sendLockdownResponse(Request $request): void
    {
        $status = is_int($this->config['lockdown_status'] ?? null) ? $this->config['lockdown_status'] : 503;
        $retryAfter = is_int($this->config['lockdown_retry_after'] ?? null)
            ? max(0, $this->config['lockdown_retry_after'])
            : 300;

        // Warning, on every refused request. A lockdown is the loudest thing a
        // firewall can do and the easiest to forget, exactly like the panic
        // switch it is usually reached through (#207).
        $this->getLogger()->warning('Request refused: site is in lockdown', $this->getContext($request, [
            Outcome::KEY => ($this->firewallMode === FirewallMode::Log ? Outcome::WouldLockdown : Outcome::Lockdown)->value,
            'status_code' => $status,
            'retry_after' => $retryAfter,
            'recorded' => false,
        ]));

        if ($this->firewallMode === FirewallMode::Log) {
            $this->announce(new RequestBlocked($request, null, $status, false));

            return;
        }

        $this->announce(new RequestBlocked($request, null, $status));

        $configuredMessage = is_string($this->config['lockdown_message'] ?? null) ? $this->config['lockdown_message'] : null;

        // The same three forms as a block: JSON, `global.lockdown_page`, or the
        // plain-text message (#452).
        [$message, $contentType] = $this->refusal(
            $request,
            'lockdown',
            $status,
            $configuredMessage,
            $configuredMessage ?? BlockPage::DEFAULTS['lockdown']['message'],
            $this->config['lockdown_page'] ?? null,
            null,
            ['block.status' => $status],
            $retryAfter
        );

        if ($this->firewallMode === FirewallMode::Exception) {
            throw new FirewallLockdownException($message, $status, $retryAfter, null, $contentType);
        }

        // @codeCoverageIgnoreStart
        http_response_code($status);

        if (!headers_sent()) {
            $this->sendRefusalHeaders($contentType);
            NoStore::send();

            if ($retryAfter > 0) {
                header('Retry-After: ' . $retryAfter);
            }
        }

        exit($message);
        // @codeCoverageIgnoreEnd
    }

    /**
     * Annotate the request and let the application decide.
     *
     * The firewall stops being only a gate here. A comment form can show a CAPTCHA to
     * requests that were marked rather than to everybody, and the call stays with the code
     * that knows what the request was trying to do.
     *
     * Sets `firewall.mark.<name>` on the request, and `firewall.marks` accumulating every
     * mark raised, so an application can ask either question without knowing which rules
     * exist.
     *
     * **The attribute only reaches code holding this same `Request`.** A Symfony or Laravel
     * integration passes its own and sees it; a `settings.php` bootstrap that later builds
     * a fresh request object does not. `RequestMarked` is the channel that always arrives,
     * which is why it carries the mark's name rather than only where it was written.
     *
     * @param Request $request
     *   The request to annotate.
     * @param PluginInterface $plugin
     *   The rule that matched.
     */
    protected function mark(Request $request, PluginInterface $plugin): void
    {
        $name = $plugin instanceof AbstractPluginBase ? $plugin->getMarkName() : $plugin->getName();
        $attribute = 'firewall.mark.' . $name;

        $request->attributes->set($attribute, true);

        // A list as well as a flag. Asking "was this marked at all" should not
        // require knowing every rule name in the configuration.
        $marks = $request->attributes->get('firewall.marks', []);
        $marks = is_array($marks) ? $marks : [];

        if (!in_array($name, $marks, true)) {
            $marks[] = $name;
        }

        $request->attributes->set('firewall.marks', $marks);

        $header = $plugin instanceof AbstractPluginBase ? $plugin->getMarkHeader() : '';

        if ($header !== '') {
            $request->headers->set($header, $name);
        }

        // Info, not warning. A mark is not a complaint -- it is a note for the
        // application, and a rule marking most of a site's traffic is a
        // reasonable configuration rather than something to shout about.
        $this->getLogger()->info('Request marked', $this->getContext($request, [
            Outcome::KEY => Outcome::Marked->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'mark' => $name,
            'attribute' => $attribute,
            'enforced' => false,
        ]));

        $this->announce(new RequestMarked($request, $plugin, $name, $attribute));
    }

    /**
     * Hold a request still, if there is room to.
     *
     * The delay is the easy part; the counting is the point. See `TarpitGate`
     * for why a tarpit without a working cap is a self-DoS with a rule that
     * looks like it is working (#329).
     *
     * In `mode: log` nothing is held at all. A dry run that still takes a
     * worker out of the pool for ten seconds is not a dry run.
     *
     * @param Request $request
     *   The request to delay.
     * @param PluginInterface $plugin
     *   The rule that matched.
     */
    protected function tarpit(Request $request, PluginInterface $plugin): void
    {
        if (!$this->tarpitGate instanceof TarpitGate) {
            // Unreachable through `create()`, which refuses to start a tarpit
            // rule with no gauge behind it. Reachable by a caller assembling a
            // Firewall by hand, and silently sleeping without a cap is the one
            // behaviour this feature exists to prevent.
            return;
        }

        $seconds = $plugin instanceof AbstractPluginBase ? $plugin->getTarpitSeconds() : 0;

        if ($this->firewallMode === FirewallMode::Log) {
            $this->getLogger()->warning('Request would be held (log mode)', $this->getContext($request, [
                Outcome::KEY => Outcome::WouldHold->value,
                'mode' => 'log',
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'seconds' => $seconds,
            ]));

            $this->announce(new RequestTarpitted($request, $plugin, 0, false, $this->tarpitGate->inFlight()));

            return;
        }

        $result = $this->tarpitGate->hold($seconds);

        // Info rather than warning: a tarpit doing its job is a configuration
        // working, not a complaint. `TarpitGate` warns about the cases that are
        // worth reading -- the cap being full, and a rule asking for longer
        // than it may have.
        $this->getLogger()->info('Request held', $this->getContext($request, [
            Outcome::KEY => Outcome::Held->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'seconds' => $result['seconds'],
            'held' => $result['held'],
            'in_flight' => $result['in_flight'],
        ]));

        $this->announce(new RequestTarpitted(
            $request,
            $plugin,
            $result['seconds'],
            $result['held'],
            $result['in_flight']
        ));
    }

    /**
     * Build the tarpit's cap, or refuse to start.
     *
     * A tarpit rule against a backend that cannot count concurrency atomically
     * is a self-DoS: the cap admits more holds than it allows, and the rule
     * looks like it is working right up until the worker pool is gone. So this
     * is a startup failure rather than a degraded mode, which is the whole
     * reason the feature was split out of #203 rather than shipped with it.
     *
     * @param mixed $tarpitConfig
     *   The `tarpit:` section.
     * @param array<int, array<string, mixed>> $tarpitPlugins
     *   Rules partitioned into the tarpit bucket. Empty means the feature is
     *   not in use and nothing below applies.
     * @param StorageInterface $storage
     *   The configured store, which must be able to count.
     *
     * @return TarpitGate|null
     *   The gate, or NULL when no rule asks for one.
     *
     * @throws ConfigurationException
     *   When a tarpit rule is configured against a backend with no atomic
     *   concurrency gauge.
     */
    private static function createTarpitGate(mixed $tarpitConfig, array $tarpitPlugins, StorageInterface $storage): ?TarpitGate
    {
        if ($tarpitPlugins === []) {
            return null;
        }

        if (!$storage instanceof ConcurrencyGaugeInterface) {
            throw new ConfigurationException(sprintf(
                'response: tarpit rules are configured, but %s cannot count how many holds are in '
                . 'flight. A tarpit holds a php-fpm worker for its duration, so without an atomic '
                . 'cap a handful of requests can take the site down -- and the rule looks like it '
                . 'is working while they do. Use a storage backend implementing '
                . 'ConcurrencyGaugeInterface (FileStorage counts this host, RedisStorage counts '
                . 'the fleet), or remove the tarpit rules.',
                $storage::class
            ));
        }

        $tarpitConfig = is_array($tarpitConfig) ? $tarpitConfig : [];
        $maxConcurrent = $tarpitConfig['max_concurrent'] ?? null;
        $maxSeconds = $tarpitConfig['max_seconds'] ?? null;

        return new TarpitGate(
            $storage,
            is_numeric($maxConcurrent) && (int) $maxConcurrent > 0
                ? (int) $maxConcurrent
                : TarpitGate::DEFAULT_MAX_CONCURRENT,
            is_numeric($maxSeconds) && (int) $maxSeconds > 0
                ? (int) $maxSeconds
                : TarpitGate::DEFAULT_MAX_SECONDS
        );
    }

    /**
     * Send the visitor somewhere instead of refusing them.
     *
     * Terminal, like a block: nothing after this runs. Unlike a block it records nothing by
     * default -- a redirect is not a ban, and a client sent to a notice page who came back
     * to find themselves blocked instead would have no way to understand why. A rule can
     * opt in with `metadata.record: true`.
     *
     * @param Request $request
     *   The request being redirected.
     * @param PluginInterface $plugin
     *   The rule that matched.
     *
     * @throws FirewallRedirectException
     *   In `mode: exception`, so the host can write its own response.
     * @throws ConfigurationException
     *   When the rule names no destination, which it cannot act on.
     */
    protected function sendRedirectResponse(Request $request, PluginInterface $plugin): void
    {
        $location = $plugin instanceof AbstractPluginBase ? $plugin->getRedirectLocation() : '';
        $status = $plugin instanceof AbstractPluginBase ? $plugin->getRedirectStatus() : 302;

        if ($location === '') {
            // Loud rather than approximate. Falling through to the block bucket
            // would refuse a visitor the operator meant to send somewhere, and
            // serving a redirect to nowhere is worse than either.
            throw new ConfigurationException(sprintf(
                'Rule "%s" uses response: redirect but names no metadata.redirect_to, so there is '
                . 'nowhere to send the visitor.',
                $plugin->getName()
            ));
        }

        if ($this->firewallMode === FirewallMode::Log) {
            $this->getLogger()->warning('Request would be redirected (log mode)', $this->getContext($request, [
                Outcome::KEY => Outcome::WouldRedirect->value,
                'mode' => 'log',
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'location' => $location,
            ]));

            $this->announce(new RequestRedirected($request, $plugin, $location, $status, false));

            return;
        }

        // Opt-in, not opt-out: see AbstractPluginBase::recordsExplicitly().
        if ($plugin instanceof AbstractPluginBase && $plugin->recordsExplicitly()) {
            $this->record($request, $plugin);
        }

        $this->getLogger()->notice('Sending redirect response', $this->getContext($request, [
            Outcome::KEY => Outcome::Redirected->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'location' => $location,
            'status_code' => $status,
        ]));

        // Before the throw and before the header is written; neither returns.
        $this->announce(new RequestRedirected($request, $plugin, $location, $status));

        if ($this->firewallMode === FirewallMode::Exception) {
            throw new FirewallRedirectException($location, $status);
        }

        // @codeCoverageIgnoreStart
        http_response_code($status);

        if (!headers_sent()) {
            header('Location: ' . $location, true, $status);
            NoStore::send();
        }

        exit;
        // @codeCoverageIgnoreEnd
    }

    /**
     * Write a client to the block list without refusing this request.
     *
     * The other half of separating refusing from recording. `block()` does both; this does
     * only the second, so the request carries on and the client is refused the *next* time
     * the durable block list is consulted (#203).
     *
     * Shares `block()`'s expiration and escalation handling deliberately: a honeypot hit
     * that expired on a different schedule from an ordinary block would be a second set of
     * rules to reason about for no gain.
     *
     * @param Request $request
     *   The request that matched.
     * @param PluginInterface $plugin
     *   The rule that matched it.
     *
     * @return bool
     *   TRUE when the client was written to the block list.
     */
    protected function record(Request $request, PluginInterface $plugin): bool
    {
        $key = $this->clientKey($request);

        if ($key === null) {
            // Nothing to attribute it to (#403). Recording under an empty key
            // would put every address-less visitor on one entry.
            $this->announce(new RequestRecorded($request, $plugin, false));

            return false;
        }

        $success = $this->storage->set(
            $key,
            $this->storage->getStorageData($request, $plugin),
            $this->determineExpirationTime($request, $plugin->getExpirationTime($request))
        );

        // Warning, not info. Nothing about this request looks different to the
        // visitor or to the access log, so this line is the only evidence the
        // rule fired -- and the next request from that client being refused
        // makes no sense without it.
        $this->getLogger()->warning('Client recorded without being refused', $this->getContext($request, [
            Outcome::KEY => Outcome::Recorded->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'key' => $key,
            'recorded' => $success,
            'enforced' => false,
        ]));

        $this->announce(new RequestRecorded($request, $plugin, $success));

        return $success;
    }

    /**
     * The block-list key for this request's client, or null when it has none.
     *
     * `StorageInterface::getKey()` is the client address for every shipped backend, and
     * a request without one -- built by a long-running runtime's bridge, a queue worker,
     * a test -- produces `''`. Treated as "cannot identify the client" rather than as a
     * key, because every such request produces the same one: a block written under it
     * refuses every address-less visitor on every path (#403). Checked on the key rather
     * than on the address, so a custom backend keying on something else is judged by its
     * own answer.
     *
     * Said once per firewall, since a runtime that lacks the address lacks it on every
     * request.
     *
     * @param Request $request
     *   The request.
     *
     * @return string|null
     *   The key, or null when there is nothing to attribute a block to.
     */
    private function clientKey(Request $request): ?string
    {
        $key = $this->storage->getKey($request);

        if ($key !== '') {
            return $key;
        }

        if (!$this->reportedNoClientKey) {
            $this->reportedNoClientKey = true;

            $this->getLogger()->warning('A request has no client address - address rules cannot match it, and it is not written to the block list', [
                'detail' => 'REMOTE_ADDR is not set on the request. Under PHP-FPM that does not happen; '
                    . 'where the host builds the request itself, set REMOTE_ADDR from the connection.',
            ]);
        }

        return null;
    }

    /**
     * Whether a rule writes what it refuses to the durable block list.
     *
     * `metadata.record: false` refuses without recording. Defaults to TRUE, so every rule
     * written before 2.26.0 behaves exactly as it did.
     *
     * Read from metadata rather than being a new `response:` value on purpose. An
     * unrecognised `response` falls into the **block** bucket by design -- so that a typo
     * cannot promote a rule to `allow` -- which means a hypothetical `response: refuse`
     * read by an older release would block *and* record, the behaviour being opted out of.
     * An unknown metadata key is simply ignored, so the same config on an older release
     * blocks and records: still not what was asked for, but the direction that was already
     * the default rather than a surprise.
     *
     * @param PluginInterface $plugin
     *   The rule.
     *
     * @return bool
     *   TRUE when a block by this rule is written to storage.
     */
    protected function recordsOffenses(PluginInterface $plugin): bool
    {
        if (!$plugin instanceof AbstractPluginBase) {
            return true;
        }

        return $plugin->recordsOffenses();
    }

    /**
     * Every rule bucket, ordered the way `evaluate()` consults them.
     *
     * So a report reads in the order the firewall would have applied the rules.
     *
     * All six, not the three this returned until 2.29.0. `mark`, `record` and
     * `redirect` arrived in 2.26.0 and the health reporting never learned about
     * them, so a `response: record` honeypot whose backend was unreachable was
     * **not running** while `firewall-doctor` said every configured rule was
     * (#353). That is #260's failure reopened for the buckets added since.
     *
     * The last three are typed nullable, so they are narrowed here rather than
     * returned as they are. In practice they are always present -- `create()`
     * is the only caller of a protected constructor on a final class, and it
     * passes all six -- and making them required is not available, because the
     * constructor declares optional parameters ahead of them. The narrowing is
     * the type system's price for that ordering, not a case to go looking for.
     *
     * @return array<string, PluginManager>
     *   Keyed by the bucket name an operator configured.
     */
    private function buckets(): array
    {
        return [
            'allow' => $this->bypassPluginManager,
            'mark' => $this->markPluginManager,
            'record' => $this->recordPluginManager,
            'tarpit' => $this->tarpitPluginManager,
            'challenge' => $this->challengePluginManager,
            'redirect' => $this->redirectPluginManager,
            'block' => $this->blockingPluginManager,
        ];
    }

    /**
     * The backends that started but cannot reach what they store things in.
     *
     * The other half of `getFailedRules()`, and a different condition. A rule
     * in that list is **not running**. A backend in this one is running and
     * has nothing to consult: `RedisStorage` and `RedisRateLimitStorage`
     * deliberately catch a connection failure, log it, and answer as though
     * nothing were stored, so the firewall keeps enforcing every rule that does
     * not depend on them.
     *
     * That degrade is right -- taking a site down because the block list is
     * unreachable helps nobody -- but it is invisible to a host application,
     * because a plugin whose storage failed still constructs. So a status
     * report could show a rate limit rule as healthy while it counted nothing
     * (#273).
     *
     * **Builds every rule that has not been built yet**, for the same reason
     * `getFailedRules()` does: a rate limit backend is constructed by its
     * plugin, and on a request that has evaluated nothing there is no backend
     * to have failed. Call it from a status report, not from a request path.
     *
     * Records what was found at construction, which is when a connection is
     * opened. A backend that connects and later loses its server logs, as it
     * always did, and is not listed here.
     *
     * @return array<int, array<string, string>>
     *   One entry per degraded backend, naming the component it serves
     *   (`block list`, `rate limit`), the backend class, and what it reported.
     *   Empty when every backend reached its server.
     */
    public function getDegradedBackends(): array
    {
        foreach ($this->buckets() as $pluginManager) {
            // A rate limit rule builds its backend when the rule is built, so
            // there is nothing to report until the rules exist.
            $pluginManager->getPlugins();
        }

        return DegradedBackends::all();
    }

    /**
     * Evaluate the current request to see if valid and can pass the firewall.
     *
     * @param \Symfony\Component\HttpFoundation\Request|null $request
     *   Request to evaluate.
     *
     * @return bool
     *   Always TRUE when the request is allowed through. A blocked or
     *   challenged request never returns — in production the response is
     *   written and the process exits, and in `mode: exception` one of the
     *   exceptions below is thrown instead.
     *
     * @throws FirewallBlockedException
     *   In `mode: exception`, when a blocking plugin matches or the request
     *   key is already on the block list.
     * @throws ChallengeRequiredException
     *   In `mode: exception`, when a challenge plugin matches and no valid
     *   pass token is held, or when a posted solution is invalid.
     * @throws ChallengeSolvedException
     *   In `mode: exception`, when a posted challenge solution is valid.
     * @throws FirewallRedirectException
     *   In `mode: exception`, when a `response: redirect` rule matches. Carries
     *   the location and status, so the host can return its framework's own
     *   redirect response (#290).
     * @throws FirewallLockdownException
     *   In `mode: exception`, when lockdown is active and the address is not in
     *   `lockdown_allow`. Extends `FirewallBlockedException`, so a host
     *   catching that still works; caught on its own it carries
     *   `getRetryAfter()` (#304).
     * @throws ConfigurationException
     *   In every mode, when a challenge plugin matches but no challenge
     *   provider is configured. `create()` normally rejects that wiring
     *   first, so this is a defensive last resort.
     */
    public function evaluate(?Request $request = null): bool
    {
        // @codeCoverageIgnoreStart
        if ($this->shouldBypassForCli()) {
            $this->getLogger()->debug('CLI mode detected, bypassing firewall');
            return true;
        }

        // @codeCoverageIgnoreEnd

        if ($this->firewallMode === FirewallMode::Disabled) {
            $this->getLogger()->debug('Firewall disabled, skipping evaluation');
            return true;
        }

        if (is_null($request)) {
            $request = Request::createFromGlobals();
        }

        // `global.trusted_proxies` (#397), applied for this evaluation only and
        // put back afterwards -- including when a decision leaves as an
        // exception. Setting it for good would change what the host application
        // sees as well as what the firewall sees, since Symfony keeps it in a
        // static. Null when there are none, or when the host has set its own.
        $restoreTrustedProxies = $this->trustedProxies?->apply($request);

        try {
            return $this->evaluateRequest($request);
        } finally {
            if ($restoreTrustedProxies !== null) {
                $restoreTrustedProxies();
            }
        }
    }

    /**
     * Evaluate a request, with trusted proxies already in place.
     *
     * The body of `evaluate()`, which wraps it so the proxies are applied and restored
     * around every path out of it.
     *
     * @param Request $request
     *   The request to evaluate.
     *
     * @return bool
     *   As `evaluate()`.
     */
    private function evaluateRequest(Request $request): bool
    {
        // First, so the first log line already carries the path every rule
        // below will match against (#414).
        RequestPath::attach($request, $this->pathSource, $this->basePath);

        if (!$request->attributes->has('x-request-id')) {
            $requestId = $this->generateId($request);
            $request->attributes->set('x-request-id', $requestId);
            $this->getLogger()->debug('Request evaluation started', $this->getContext($request));
        }

        // Intercept challenge solutions before plugin evaluation so a POST
        // to the magic path can never be blocked by an unrelated rule (e.g.
        // a URL plugin matching the magic path itself) — which would trap a
        // legitimate visitor in a challenge loop with no way out. The
        // durable storage blocklist is the one exception: an IP that already
        // earned a block does not get to solve its way back out.
        if ($this->isChallengeSubmission($request)) {
            $this->enforceStorageBlocklist($request);
            $this->handleChallengeSubmission($request);
            return true;
        }

        // Lockdown sits here, and every part of that placement was a decision
        // the issue asked for (#304).
        //
        // *After* the challenge submission above, so a visitor already holding
        // an unsolved challenge can still solve it rather than being bricked
        // along with everybody else.
        //
        // *Before* the allow bucket, so entry is granted only by
        // `global.lockdown_allow` and not by any allow rule that happens to
        // exist. An allow rule written months ago to whitelist a payment
        // webhook is not a considered answer to "who should reach this site
        // while it is under attack".
        //
        // A client that *is* on the lockdown allowlist carries on through
        // everything below, block list included -- so lockdown adds a refusal,
        // it never removes one.
        if ($this->lockdown && !$this->passesLockdown($request)) {
            $this->sendLockdownResponse($request);
        }

        if (($plugin = $this->bypassPluginManager->evaluate($request)) !== false) {
            $this->getLogger()->info('Request bypassed', $this->getContext($request, [
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
            ]));
            $this->announce(new RequestAllowed($request, $plugin));
            return true;
        }

        $this->enforceStorageBlocklist($request);

        // Marking happens before recording, and both before anything terminal.
        // A rule that only raises a signal has to run even on a request that is
        // about to be refused: the application may still want to know why, and
        // a mark that only appeared on requests nobody refused would be a
        // signal you could not correlate with anything.
        if (($plugin = $this->markPluginManager?->evaluate($request) ?? false) !== false) {
            $this->mark($request, $plugin);
        }

        // Record rules run here, and this request keeps going.
        //
        // After the block list, so a client already blocked is refused rather
        // than re-recorded; before the terminal buckets, so the write happens
        // even when something below ends the request. This is what a honeypot
        // needs (#202): the rule that catches a scanner on /wp-admin.bak wants
        // it on the block list for *next* time, not to refuse the fetch it is
        // already serving -- refusing tells the scanner exactly which URL is
        // wired, which is the one thing a honeypot must not do.
        if (($plugin = $this->recordPluginManager?->evaluate($request) ?? false) !== false) {
            $this->record($request, $plugin);
        }

        // The delay is paid here, and this request keeps going. A tarpit is
        // non-terminal on purpose: it costs an attacker throughput and then
        // hands the request to whatever decides its fate, so a tarpit rule and
        // a block rule matching the same client compose into a slow block
        // rather than needing a feature of their own (#329).
        //
        // After the block list, so a client already blocked is refused rather
        // than held -- holding a worker on behalf of somebody being refused
        // anyway is the self-DoS with extra steps.
        if (($plugin = $this->tarpitPluginManager?->evaluate($request) ?? false) !== false) {
            $this->tarpit($request, $plugin);
        }

        // A held pass token short-circuits the challenge bucket. Block
        // plugins still run — the token only attests "I am human", not
        // "I am allowed everywhere".
        //
        // That short-circuit only holds while one provider serves every
        // challenge rule, because then any pass token covers all of them.
        // Once a plugin names its own provider, a token is worth only what
        // its holder actually solved, so which rule matched has to be known
        // before its token can be judged — the bucket is evaluated first
        // and the token is checked against the matched plugin below.
        $hasValidToken = !$this->hasPerPluginChallengeProviders()
            && $this->hasValidChallengeToken($request, $this->defaultChallengeProviderName());

        if (!$hasValidToken && ($plugin = $this->challengePluginManager->evaluate($request)) !== false) {
            $providerName = $this->challengeProviderNameFor($plugin);

            if ($this->hasValidChallengeToken($request, $providerName)) {
                $this->getLogger()->debug('Challenge satisfied by held pass token', $this->getContext($request, [
                    'plugin_name' => $plugin->getName(),
                    'plugin_type' => $plugin::class,
                    'provider' => $providerName,
                ]));
            } elseif ($this->firewallMode === FirewallMode::Log) {
                $this->getLogger()->warning('Request would be challenged (log mode)', $this->getContext($request, [
                    Outcome::KEY => Outcome::WouldChallenge->value,
                    'mode' => 'log',
                    'plugin_name' => $plugin->getName(),
                    'plugin_type' => $plugin::class,
                ]));
                $this->announce(new RequestChallenged($request, $plugin, $providerName, false));
                return true;
            } else {
                $this->sendChallengeResponse($request, $plugin);
            }
        }

        // Between challenge and block, and the ordering is the point: the
        // terminal buckets run gentlest first. A redirect leaves the visitor
        // somewhere to go, so a rule offering that beats one that would simply
        // refuse them.
        if (($plugin = $this->redirectPluginManager?->evaluate($request) ?? false) !== false) {
            $this->sendRedirectResponse($request, $plugin);
        }

        if (($plugin = $this->blockingPluginManager->evaluate($request)) !== false) {
            if ($this->firewallMode === FirewallMode::Log) {
                $this->getLogger()->warning('Request would be blocked (log mode)', $this->getContext($request, [
                    Outcome::KEY => Outcome::WouldBlock->value,
                    'mode' => 'log',
                    'plugin_name' => $plugin->getName(),
                    'plugin_type' => $plugin::class,
                ]));
                $this->announce(new RequestBlocked($request, $plugin, $plugin->getStatusCode($request), false));
                return true;
            }

            $this->block($request, $plugin);

            // Before sendBlockingResponse(), which throws in `exception` mode
            // and calls exit() in every other one. Announcing afterwards would
            // announce nothing at all.
            $this->announce(new RequestBlocked($request, $plugin, $plugin->getStatusCode($request)));
            $this->sendBlockingResponse($request, $plugin->getStatusCode($request), $plugin);
        }

        $this->getLogger()->debug('Request allowed', $this->getContext($request));

        $this->announce(new RequestAllowed($request));

        return true;
    }

    /**
     * Should this invocation skip evaluation because it is a CLI process?
     *
     * Drush, cron and WP-CLI have no visitor to protect and no response to
     * write, so evaluating them is at best wasted work and at worst a
     * blocked deploy script. `mode: exception` opts out because that is the
     * mode frameworks and test suites use, where the caller handles the
     * outcome itself rather than relying on the process exiting.
     *
     * Extracted into a method purely so it can be overridden. Every mode but
     * `exception` returns early here under PHP_SAPI === 'cli', which meant the
     * `log` and `disabled` branches in `evaluate()` could not be reached from
     * a test at all — the mode tests that appeared to cover them were passing
     * on this return instead, asserting nothing about the behaviour they named.
     *
     * @return bool
     *   TRUE when evaluation should be skipped entirely.
     */
    protected function shouldBypassForCli(): bool
    {
        return PHP_SAPI === 'cli' && $this->firewallMode !== FirewallMode::Exception;
    }

    /**
     * Is this request a POST to the configured challenge submission path?
     *
     * Only matches when challenge support is actually wired up — a host
     * app without challenge plugins won't accidentally intercept POSTs to
     * the default magic path.
     */
    protected function isChallengeSubmission(Request $request): bool
    {
        if (!$this->challengeProvider instanceof \Kanopi\Firewall\Challenge\ChallengeProviderInterface || !$this->tokenManager instanceof \Kanopi\Firewall\Challenge\TokenManager) {
            return false;
        }

        if ($request->getMethod() !== 'POST') {
            return false;
        }

        $path = (string) ($this->challengeConfig['path'] ?? '');
        return $path !== '' && $request->getPathInfo() === $path;
    }

    /**
     * Verify a posted challenge solution and mint a pass token on success.
     *
     * Always terminates the request — either with `exit()` in production
     * (cookie + JSON/303 body) or by throwing in Exception mode.
     *
     * @throws ChallengeSolvedException
     *   In Exception mode when the solution is valid. Carries the minted
     *   token and the redirect target so tests can assert both.
     * @throws ChallengeRequiredException
     *   In Exception mode when the solution does not verify, or when it
     *   verifies but has already been spent (see
     *   `consumeSingleUseSolution()`).
     */
    protected function handleChallengeSubmission(Request $request): void
    {
        if (!$this->challengeProvider instanceof \Kanopi\Firewall\Challenge\ChallengeProviderInterface || !$this->tokenManager instanceof \Kanopi\Firewall\Challenge\TokenManager) {
            // Defensive — isChallengeSubmission() already gated this.
            return;
        }

        [$providerName, $challengeProvider, $signedTtl] = $this->resolveSubmissionProvider($request);

        // An unresolvable provider claim is refused outright rather than
        // quietly verified by the default provider: the field is signed, so
        // a bad one is either tampering or a firewall whose config changed
        // under a rendered page, and neither should mint a token.
        $valid = false;
        $reason = 'unknown_provider';

        if ($challengeProvider instanceof ChallengeProviderInterface) {
            // Counted before the answer is checked, so a guess that is refused
            // here is never checked at all, and a right answer after the cap is
            // refused like a wrong one (#511).
            $reason = $this->claimSolutionAttempt($request, $challengeProvider)
                ? 'invalid_solution'
                : 'too_many_attempts';
            $valid = $reason === 'invalid_solution' && $challengeProvider->verifySolution($request);
        }

        // A stateless verify accepts the same payload every time it is
        // posted. For providers that opt in, burn the solution here so the
        // work behind it cannot be redistributed and reused.
        if ($valid && !$this->consumeSingleUseSolution($request, $challengeProvider)) {
            $valid = false;
            $reason = 'solution_already_used';
        }

        if (!$valid) {
            $this->getLogger()->info('Challenge solution rejected', $this->getContext($request, [
                'provider' => $challengeProvider?->getName() ?? $providerName,
                'reason' => $reason,
            ]));

            $this->announce(new ChallengeFailed($request, $providerName, $reason));

            if ($this->firewallMode === FirewallMode::Exception) {
                // Carries a usable context too. A refused submission needs a
                // *fresh* challenge rather than a retry -- the payload in the
                // page is spent -- so a host that wants to re-serve one can,
                // and every value here is read the same way the accepting path
                // reads it rather than invented for the occasion (#311).
                $rejectedTtl = $this->postedString($request, ChallengeProviderInterface::TTL_FIELD);
                $rejectedTtlSeconds = $this->clampChallengeTtl(
                    $signedTtl ?? ($rejectedTtl === '' ? 0 : (int) $rejectedTtl)
                );
                $rejectedRedirect = $this->postedString($request, ChallengeProviderInterface::REDIRECT_FIELD, false);

                throw new ChallengeRequiredException(
                    'Invalid challenge solution',
                    null,
                    $challengeProvider,
                    $providerName,
                    [
                        'submit_url' => $this->challengeSubmitUrl($request),
                        'redirect_to' => $this->sanitizeRedirect($rejectedRedirect === '' ? '/' : $rejectedRedirect),
                        // Clamped, not echoed. Re-rendering what was posted
                        // hands an over-long request straight back to be
                        // posted again, so the retry asks for the same thing
                        // the accepting path would have refused (#367).
                        //
                        // A refused submission carries whatever lifetime it
                        // arrived with, signed or posted, because the rule that
                        // originally matched is no more knowable here than it
                        // was the first time. The retry is signed either way,
                        // so a visitor who fails once does not drop back to
                        // proposing their own (#369).
                        'ttl' => (string) $rejectedTtlSeconds,
                        'cookie_name' => (string) ($this->challengeConfig['cookie_name'] ?? ''),
                        'header_name' => (string) ($this->challengeConfig['header_name'] ?? ''),
                        'provider_token' => $this->signProviderName($providerName, $rejectedTtlSeconds),
                        // The configured ones only: no RequestChallenged was
                        // dispatched for a refused submission, so no listener
                        // had the chance to add its own (#421).
                        'notices' => $this->configuredNotices(),
                        'page' => $this->challengeConfig['page'] ?? [],
                    ]
                );
            }

            // @codeCoverageIgnoreStart
            http_response_code(400);
            if (!headers_sent()) {
                header('Content-Type: application/json; charset=utf-8');
                NoStore::send();
            }

            exit((string) json_encode(['error' => 'invalid_solution']));
            // @codeCoverageIgnoreEnd
        }

        $this->mintPassToken(
            $request,
            $this->tokenManager,
            $challengeProvider,
            $providerName,
            $this->solvedTtl($request, $providerName, $signedTtl)
        );
    }

    /**
     * How long the pass this submission earned should last.
     *
     * @param Request $request
     *   The submission.
     * @param string $providerName
     *   The provider that was solved, for the log line.
     * @param int|null $signedTtl
     *   The lifetime the firewall signed into `provider_token`, or NULL when
     *   the field carries none.
     *
     * @return int
     *   Seconds, clamped by `challenge.ttl`.
     */
    private function solvedTtl(Request $request, string $providerName, ?int $signedTtl): int
    {
        // The lifetime the firewall itself resolved, carried back signed, so
        // there is nothing here for the client to propose (#369).
        //
        // Still clamped rather than trusted outright: `challenge.ttl` may have
        // been lowered while this page was open, and a ceiling that applied
        // only to values the client sent would be a ceiling with a gap in it.
        if ($signedTtl !== null) {
            return $this->clampChallengeTtl($signedTtl);
        }

        // No signed lifetime, so this interstitial was rendered before 2.32.0,
        // or by a custom provider that builds `provider_token` itself. The
        // client's proposal is all there is, and #367's ceiling is what stands
        // between it and a pass valid for thirty-one years — which is exactly
        // the defence in depth that issue was written to be, and the reason it
        // shipped a release earlier rather than being folded into this one.
        //
        // Read off the raw bag: InputBag::get() throws on an array value, and
        // nothing above this frame catches it (#130).
        $rawTtl = $this->postedString($request, ChallengeProviderInterface::TTL_FIELD);
        $requestedTtl = $rawTtl === '' ? 0 : (int) $rawTtl;
        $ttl = $this->clampChallengeTtl($requestedTtl);

        if ($requestedTtl > $ttl) {
            // Warning, not debug. The interstitial was rendered with a value
            // this firewall chose, so a larger one arriving back means the
            // form was edited or the page predates a lowered ceiling. Neither
            // is visible anywhere else, and the first is worth reading.
            $this->getLogger()->warning('Challenge pass lifetime clamped to the configured ceiling', $this->getContext($request, [
                'provider' => $providerName,
                'requested_ttl' => $requestedTtl,
                'ttl' => $ttl,
            ]));
        }

        return $ttl;
    }

    /**
     * Mint the pass, tell everybody, and end the request.
     *
     * @param Request $request
     *   The submission.
     * @param TokenManager $tokenManager
     *   The signer. Taken as an argument rather than read off the property,
     *   because `handleChallengeSubmission()` has already established it is
     *   there -- re-checking here would be a branch no test could reach.
     * @param ChallengeProviderInterface $challengeProvider
     *   The provider that was solved.
     * @param string $providerName
     *   Its configured name.
     * @param int $ttl
     *   How long the pass lasts.
     *
     * @throws ChallengeSolvedException
     *   In Exception mode. Carries the token and the redirect target.
     */
    private function mintPassToken(
        Request $request,
        TokenManager $tokenManager,
        ChallengeProviderInterface $challengeProvider,
        string $providerName,
        int $ttl
    ): void {
        // Scope the token to what was actually solved. Without this a math
        // pass would satisfy a reCAPTCHA rule, and the cheapest challenge
        // in the config would set the price of every other one.
        $token = $tokenManager->mint($request, $ttl, $providerName);

        // An absent or non-string redirect falls back to the site root, which
        // is what sanitizeRedirect() would have reduced a hostile one to anyway.
        $rawRedirect = $this->postedString($request, ChallengeProviderInterface::REDIRECT_FIELD, false);
        $redirect = $this->sanitizeRedirect($rawRedirect === '' ? '/' : $rawRedirect);

        // The nonce and the expiry are here so a pass can be revoked later
        // without the operator having to get the token itself out of somebody's
        // browser: this is the line you grep by address when one pass turns out
        // to need withdrawing (#368).
        $claims = $tokenManager->inspect($token) ?? [];

        $this->getLogger()->info('Challenge solution accepted', $this->getContext($request, [
            'provider' => $challengeProvider->getName(),
            'provider_name' => $providerName,
            'ttl' => $ttl,
            'pass_nonce' => $claims['nonce'] ?? null,
            'pass_expires' => $claims['exp'] ?? null,
        ]));

        $this->announce(new ChallengeSolved($request, $providerName, $ttl));

        $cookiePath = $this->passCookiePath($request, $redirect);

        if ($this->firewallMode === FirewallMode::Exception) {
            throw new ChallengeSolvedException($token, $redirect, null, $cookiePath);
        }

        // @codeCoverageIgnoreStart
        $this->setPassTokenCookie($token, $ttl, $cookiePath);

        // Carries a pass token and its cookie, which a cache must never hand
        // to anybody else.
        if (!headers_sent()) {
            header('Content-Type: application/json; charset=utf-8');
            NoStore::send();
        }

        exit((string) json_encode(['token' => $token, 'redirect' => $redirect]));
        // @codeCoverageIgnoreEnd
    }

    /**
     * Prefix for the signed provider name carried by the interstitial.
     *
     * Domain-separates that signature from every other use of
     * `TokenManager::sign()` — notably the math provider's `answer|exp`
     * state — so a value signed for one purpose can never be presented as
     * a value signed for the other.
     */
    private const PROVIDER_SIGNATURE_PREFIX = 'challenge-provider:';

    /**
     * Separates the provider name from the pass lifetime inside the signature.
     *
     * A pipe because a provider name may be a FQCN, which carries backslashes,
     * and may be a custom short name, which may carry a dot -- the reason the
     * signature is split on the *last* dot below. Neither form carries a pipe.
     */
    private const PROVIDER_SIGNATURE_SEPARATOR = '|';

    /**
     * Sign the provider name and pass lifetime for the interstitial to carry back.
     *
     * Produces `name|ttl.signature`. Neither value is a secret; the signature is
     * what stops the field being rewritten -- to name a provider the firewall
     * never chose for this visitor, or to ask for a longer pass than the rule
     * that matched was granted.
     *
     * ## Why the lifetime rides here rather than in a form field
     *
     * The submission arrives at `challenge.path`, not at the protected URL, so
     * by then the rule that matched -- and its `default_expiration_time` -- is
     * not known: nothing in the request says which rule sent the visitor. That
     * is why the value had to travel with the visitor, and why the fix is not
     * "stop reading it" (#369).
     *
     * #367 clamped what the client proposed. This removes the proposal: the
     * server's own decision survives the round trip **signed**, so the
     * submission handler reads a number the client cannot alter.
     *
     * The **resolved TTL** rather than the rule's identity, deliberately.
     * `metadata.name` is optional and the `RateLimit:2` fallback moves when
     * somebody reorders `plugins:`, so carrying identity would make a stable
     * signature depend on an unstable value -- and the submission handler does
     * not need to know which rule matched, only how long the pass should last.
     *
     * @param string $provider
     *   The provider serving this challenge.
     * @param int $ttl
     *   The lifetime the firewall resolved for it, already clamped by
     *   `challenge.ttl`.
     *
     * @return string
     *   The signed field, or an empty string when there is no token manager to
     *   sign with.
     */
    protected function signProviderName(string $provider, int $ttl = 0): string
    {
        if (!$this->tokenManager instanceof TokenManager || $provider === '') {
            return '';
        }

        $payload = $ttl > 0
            ? $provider . self::PROVIDER_SIGNATURE_SEPARATOR . $ttl
            : $provider;

        return $payload . '.' . $this->tokenManager->sign(self::PROVIDER_SIGNATURE_PREFIX . $payload);
    }

    /**
     * Work out which provider a posted solution is answering.
     *
     * The matched plugin is long gone by the time a solution arrives — this
     * is a fresh POST to `challenge.path` — so the interstitial carries the
     * provider's name back in a signed hidden field.
     *
     * Three outcomes:
     *   - **No field.** Verified by `challenge.provider`, exactly as before
     *     this existed. Keeps custom providers that render their own
     *     document working, and costs nothing: the pass token is then
     *     scoped to that provider, so it opens only the rules that provider
     *     serves.
     *   - **A field that verifies.** Its provider is resolved and used.
     *   - **Anything else** — malformed, wrong signature, or a name that no
     *     longer resolves. Returns no provider, and the caller refuses the
     *     submission.
     *
     * @return array{0: string,1: ?ChallengeProviderInterface,2: ?int}
     *   The provider name, its instance, and the pass lifetime the firewall
     *   signed into the field. The instance is NULL when the claim could not be
     *   honoured; the lifetime is NULL when the field carries none, which is an
     *   interstitial rendered before 2.32.0 (#369).
     */
    protected function resolveSubmissionProvider(Request $request): array
    {
        $default = $this->defaultChallengeProviderName();

        $posted = $this->postedString($request, ChallengeProviderInterface::PROVIDER_FIELD, false);
        if ($posted === '') {
            return [$default, $this->challengeProvider, null];
        }

        // Split on the LAST dot: the signature is base64url and carries
        // none, but a provider named by FQCN or by a custom short name may.
        $separator = strrpos($posted, '.');
        if ($separator === false || $separator === 0) {
            return ['', null, null];
        }

        $payload = substr($posted, 0, $separator);
        $signature = substr($posted, $separator + 1);

        if ($signature === '' || !$this->tokenManager instanceof TokenManager) {
            return ['', null, null];
        }

        if (!$this->tokenManager->verifySignature(self::PROVIDER_SIGNATURE_PREFIX . $payload, $signature)) {
            return ['', null, null];
        }

        // Signed, so what comes out of here is the firewall's own value coming
        // back. The lifetime is optional because an interstitial rendered
        // before 2.32.0 carries the name alone, and rejecting those would
        // re-challenge every visitor who happened to be mid-solve when the
        // deploy landed (#369). Those fall back to #367's ceiling, which is
        // exactly the defence in depth it was written to be.
        [$name, $ttl] = $this->splitSignedProvider($payload);

        if (!$this->challengeProviderRegistry instanceof ChallengeProviderRegistry) {
            return [$name, $this->challengeProvider, $ttl];
        }

        try {
            return [$name, $this->challengeProviderRegistry->get($name), $ttl];
        } catch (ConfigurationException $configurationException) {
            // Signed, so this is the firewall's own name coming back — the
            // config must have changed while the page was open. Log it:
            // unlike a tampered field, it points at a real misconfiguration.
            $this->getLogger()->error('Challenge submission named an unresolvable provider', $this->getContext($request, [
                'provider' => $name,
                'error' => $configurationException->getMessage(),
            ]));

            return [$name, null, $ttl];
        }
    }

    /**
     * Read a verified `provider_token` payload.
     *
     * Two shapes, and both verify: `name|ttl` from 2.32.0 onward, and `name`
     * alone from before it. The separator is only meaningful in the signed
     * payload, so a provider name that somehow contained one could not have
     * been signed with a lifetime in the first place -- the split takes the
     * *last* pipe and requires what follows to be a positive integer, so a name
     * carrying a pipe reads as a name rather than as a malformed lifetime.
     *
     * @param string $payload
     *   The verified payload.
     *
     * @return array{0: string, 1: int|null}
     *   The provider name, and the signed lifetime when it carries one.
     */
    private function splitSignedProvider(string $payload): array
    {
        $separator = strrpos($payload, self::PROVIDER_SIGNATURE_SEPARATOR);

        if ($separator === false || $separator === 0) {
            return [$payload, null];
        }

        $ttl = substr($payload, $separator + 1);

        if (!ctype_digit($ttl) || (int) $ttl <= 0) {
            return [$payload, null];
        }

        return [substr($payload, 0, $separator), (int) $ttl];
    }

    /**
     * Record a single-use solution, refusing one that was already spent.
     *
     * Only applies to providers implementing SingleUseSolutionInterface;
     * everything else is waved through, so custom providers are unaffected.
     *
     * Spending is one atomic step on any storage implementing
     * `AtomicAddInterface`, which every built-in backend does: of two
     * submissions of one solution arriving together, exactly one passes. It
     * used to be a read and then a write, so both read "not spent" and both
     * passed, and one solve could be turned into several passes by posting it
     * in parallel (#486).
     *
     * A storage without it, or one that cannot be asked right now, gets the
     * read-then-write it always had. That still closes the window that
     * matters most -- redistributing one solve to many clients over seconds
     * or minutes -- and an outage does not refuse every solver, which treating
     * "could not tell" as "spent" would.
     *
     * @param Request $request
     *   The POST carrying the solution.
     * @param ChallengeProviderInterface|null $challengeProvider
     *   The provider that just verified it. NULL means the globally
     *   configured one, which is what it always was before providers
     *   could vary per plugin.
     *
     * @return bool
     *   TRUE when the solution had not been used before (or the provider
     *   does not track reuse), FALSE when this is a replay.
     */
    protected function consumeSingleUseSolution(Request $request, ?ChallengeProviderInterface $challengeProvider = null): bool
    {
        $challengeProvider ??= $this->challengeProvider;

        if (!$challengeProvider instanceof \Kanopi\Firewall\Challenge\SingleUseSolutionInterface) {
            return true;
        }

        $receipt = $challengeProvider->getSolutionReceipt($request);
        if ($receipt === null) {
            return true;
        }

        // Hashed so the raw challenge value never lands in the store.
        $key = 'fw_challenge_solution:' . hash('sha256', $receipt['id']);
        // Who spent it, hashed for the same reason, so a replay can be told
        // apart from a cached page (#417).
        $client = hash('sha256', (string) $request->getClientIp());

        // Storage treats the third argument as a lifetime in seconds. Keep
        // the record only until the solution would expire on its own.
        $ttl = max(1, $receipt['expires'] - time());
        $record = ['consumed_at' => time(), 'client' => $client];

        $added = $this->storage instanceof AtomicAddInterface
            ? $this->storage->add($key, $record, $ttl)
            : null;

        if ($added === true) {
            return true;
        }

        $spent = $this->storage->get($key);

        if ($added === false || $spent !== null) {
            $this->reportSharedSolution($request, $spent, $client);

            return false;
        }

        $this->storage->set($key, $record, $ttl);

        return true;
    }

    /**
     * Count one answer to a guessable challenge, refusing it past the cap (#511).
     *
     * Only applies to providers implementing `AttemptLimitedSolutionInterface`;
     * everything else is waved through, as in `consumeSingleUseSolution()`.
     *
     * Each answer claims the first free numbered slot for its challenge, one
     * `add()` per slot, so of any number of answers posted at once exactly
     * `getMaxAttempts()` get a slot and are checked. A single counter read and
     * then written would let a burst of guesses all read "under the cap" and
     * all be checked, which is the brute force this exists to stop.
     *
     * A storage without `add()`, or one that cannot be asked right now, gets an
     * existence check then a write per slot. That can let a burst through, but
     * still caps guesses sent one after another, and an outage does not refuse
     * every visitor.
     *
     * @param Request $request
     *   The POST carrying the answer.
     * @param ChallengeProviderInterface $challengeProvider
     *   The provider about to check it.
     *
     * @return bool
     *   TRUE when the answer may be checked, FALSE when the challenge has had
     *   all the answers it accepts.
     */
    protected function claimSolutionAttempt(Request $request, ChallengeProviderInterface $challengeProvider): bool
    {
        if (!$challengeProvider instanceof AttemptLimitedSolutionInterface) {
            return true;
        }

        $receipt = $challengeProvider->getAttemptReceipt($request);
        if ($receipt === null) {
            return true;
        }

        // Hashed so the raw challenge value never lands in the store.
        $prefix = 'fw_challenge_attempt:' . hash('sha256', $receipt['id']) . ':';
        $ttl = max(1, $receipt['expires'] - time());
        $record = ['attempted_at' => time()];

        for ($slot = 1; $slot <= $challengeProvider->getMaxAttempts(); ++$slot) {
            $added = $this->storage instanceof AtomicAddInterface
                ? $this->storage->add($prefix . $slot, $record, $ttl)
                : null;

            if ($added === true) {
                return true;
            }

            if ($added === null && !$this->storage->exists($prefix . $slot)) {
                $this->storage->set($prefix . $slot, $record, $ttl);

                return true;
            }
        }

        return false;
    }

    /**
     * Say so when a spent solution comes back from somebody else (#417).
     *
     * The same client posting a solution twice is a double click, or a replay, and the
     * rejection's `info` line covers it. A *different* client posting it is the signature
     * of an interstitial served from a cache: everybody who loaded that cached page got the
     * same single-use challenge, and every one of them after the first is refused. That is
     * a misconfiguration somebody has to fix at the CDN, and it would otherwise look like
     * nothing more than visitors failing a challenge.
     *
     * A record written before the spending client was kept has no `client`, and says
     * nothing either way.
     *
     * @param Request $request
     *   The refused submission.
     * @param mixed $spent
     *   The stored record of the first submission.
     * @param string $client
     *   The hashed address of this one.
     */
    private function reportSharedSolution(Request $request, mixed $spent, string $client): void
    {
        $first = is_array($spent) && is_string($spent['client'] ?? null) ? $spent['client'] : null;

        if ($first === null || hash_equals($first, $client)) {
            return;
        }

        $this->getLogger()->warning(
            'A spent challenge solution came back from a different client; the challenge page is '
            . 'probably being cached by a CDN or proxy, so visitors share one single-use challenge',
            $this->getContext($request, [
                'spent_at' => is_int($spent['consumed_at'] ?? null) ? $spent['consumed_at'] : null,
            ])
        );
    }

    /**
     * Render the challenge interstitial for the matched plugin.
     *
     * @throws ChallengeRequiredException
     *   In Exception mode.
     * @throws ConfigurationException
     *   When a challenge plugin matched but no provider is wired up — or
     *   when the plugin names a provider that cannot be resolved, which
     *   only a plugin naming one from PHP can reach, since names coming
     *   from config were all resolved at startup. Raised in every mode
     *   rather than serving an empty page.
     */
    protected function sendChallengeResponse(Request $request, PluginInterface $plugin): void
    {
        if (!$this->challengeProvider instanceof \Kanopi\Firewall\Challenge\ChallengeProviderInterface) {
            // Should be impossible — partitioning would have routed this
            // request to the block path instead — but guard anyway so a
            // misconfigured firewall fails loud rather than serving an
            // empty page.
            throw new ConfigurationException(
                'A challenge plugin matched but no ChallengeProviderInterface is configured.'
            );
        }

        $providerName = $this->challengeProviderNameFor($plugin);
        $challengeProvider = $this->challengeProviderRegistry instanceof ChallengeProviderRegistry
            ? $this->challengeProviderRegistry->get($providerName)
            : $this->challengeProvider;

        // `metadata.default_expiration_time` → `challenge.ttl` → the built-in
        // hour. A rule that names nothing inherits the global instead of a
        // constant nothing points at, which is the ergonomics half of #367.
        $declaredTtl = $plugin->getExpirationTime($request);
        $ttl = $this->clampChallengeTtl($declaredTtl);

        if ($declaredTtl > $ttl) {
            // The ceiling applies to the configuration as well as to the POST.
            // Clamping here rather than only at submission keeps the number in
            // the form and the number in the token the same, and names the rule
            // that has to change — the alternative is a rule that silently
            // grants less than it says it does.
            $this->getLogger()->warning('Rule asks for a longer challenge pass than `challenge.ttl` allows', $this->getContext($request, [
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'requested_ttl' => $declaredTtl,
                'ttl' => $ttl,
            ]));
        }

        // Read once and handed to both paths, so a host in `mode: exception`
        // sends what this would have (#531).
        $statusCode = is_int($this->challengeConfig['status_code'] ?? null) ? $this->challengeConfig['status_code'] : 200;
        $retryAfter = self::challengeRetryAfter(
            $statusCode,
            is_int($this->challengeConfig['retry_after'] ?? null) ? $this->challengeConfig['retry_after'] : self::CHALLENGE_RETRY_AFTER
        );

        // Warning, matching a block (#490). It was `notice`, below the database
        // handler's default level, so on a site that relies on challenges the
        // commonest verdict was the one the log table never recorded: blocks,
        // observe-mode and log-mode matches could be counted per rule, and
        // enforced challenges could not.
        $this->getLogger()->warning('Sending challenge response', $this->getContext($request, [
            Outcome::KEY => Outcome::Challenged->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'provider' => $challengeProvider->getName(),
            'provider_name' => $providerName,
            'ttl' => $ttl,
            'status_code' => $statusCode,
        ]));

        // Before the throw and before the interstitial is written, for the same
        // reason as the block path: neither returns here.
        $requestChallenged = new RequestChallenged($request, $plugin, $providerName);
        $this->announce($requestChallenged);

        // Built once, above the mode branch, and handed to both paths.
        //
        // It used to be assembled inside the branch that writes the response,
        // which left `mode: exception` with no way to reach it -- and
        // `provider_token` is not reproducible from outside this class, because
        // the prefix it signs is a private constant and the signer is protected
        // on a final class. A host rendering without it locks the visitor out
        // permanently and silently (#311).
        $renderContext = [
            'submit_url' => $this->challengeSubmitUrl($request),
            'redirect_to' => $this->sanitizeRedirect($request->getRequestUri()),
            // Still rendered into the form, and still public API on
            // `getRenderContext()`, because custom providers are documented to
            // echo it and hosts in `mode: exception` render from it. What
            // changed in 2.32.0 is that the value coming *back* is no longer
            // what decides -- the signed one beside it is (#369).
            'ttl' => (string) $ttl,
            'cookie_name' => (string) ($this->challengeConfig['cookie_name'] ?? ''),
            'header_name' => (string) ($this->challengeConfig['header_name'] ?? ''),
            'provider_token' => $this->signProviderName($providerName, $ttl),
            // What the host wants the visitor told: `challenge.notice`, then
            // whatever a listener added for this request (#421). Plain text,
            // escaped by the renderer.
            'notices' => array_merge($this->configuredNotices(), $requestChallenged->getNotices()),
            // `challenge.page`, validated at startup: the wording, language and
            // styling the operator chose for this page (#451).
            'page' => $this->challengeConfig['page'] ?? [],
        ];

        if ($this->firewallMode === FirewallMode::Exception) {
            throw new ChallengeRequiredException(
                sprintf('Challenge required by plugin: %s', $plugin->getName()),
                null,
                $challengeProvider,
                $providerName,
                $renderContext,
                $statusCode,
                $retryAfter
            );
        }

        // @codeCoverageIgnoreStart
        $body = $challengeProvider->renderInterstitial($request, $renderContext);

        http_response_code($statusCode);
        if (!headers_sent()) {
            header('Content-Type: text/html; charset=utf-8');
            // A cached interstitial shares one single-use challenge between
            // every visitor to the URL, and all but the first are refused in
            // a loop (#417).
            NoStore::send();

            if ($retryAfter > 0) {
                header('Retry-After: ' . $retryAfter);
            }
        }

        exit($body);
        // @codeCoverageIgnoreEnd
    }

    /**
     * `challenge.notice`, as a list (#421).
     *
     * A string is one notice and a list is several. Anything else is ignored with a
     * warning rather than refusing to start: a notice is a courtesy to the visitor, and a
     * typo in one must not take the challenge flow down with it.
     *
     * @return array<int, string>
     *   The configured notices.
     */
    private function configuredNotices(): array
    {
        $declared = $this->challengeConfig['notice'] ?? null;

        if (in_array($declared, [null, '', []], true)) {
            return [];
        }

        $notices = is_array($declared) ? $declared : [$declared];

        if (array_filter($notices, static fn(mixed $n): bool => !is_string($n)) !== []) {
            $this->getLogger()->warning('challenge.notice must be text or a list of text; ignoring it', [
                'type' => get_debug_type($declared),
            ]);

            return [];
        }

        return array_values($notices);
    }

    /**
     * Is any plugin asking for a provider other than `challenge.provider`?
     *
     * Answered from the registry, which was told at startup what the
     * challenge plugins declared. FALSE keeps the pre-existing ordering:
     * one provider serves everything, so a pass token can still be judged
     * before knowing which rule it will be spent on.
     */
    protected function hasPerPluginChallengeProviders(): bool
    {
        return $this->challengeProviderRegistry instanceof ChallengeProviderRegistry
            && $this->challengeProviderRegistry->hasOverrides();
    }

    /**
     * Which provider serves this plugin's challenges?
     *
     * Falls back to `challenge.provider` for plugins that name none, which
     * is every plugin until someone sets `metadata.challenge_provider`.
     * Pure string work — resolving the name to an instance can fail, and
     * the token check has no business throwing.
     */
    protected function challengeProviderNameFor(PluginInterface $plugin): string
    {
        $name = $plugin instanceof ChallengeProviderAwareInterface
            ? $plugin->getChallengeProviderName()
            : null;

        if ($name !== null && $name !== '') {
            return $name;
        }

        return $this->defaultChallengeProviderName();
    }

    /**
     * The `challenge.provider` name.
     *
     * Read from the registry, which holds the resolved value. The config
     * fallback covers a firewall built without one — every challenge path
     * is gated on a provider existing, so it is a guard rather than a case
     * that happens.
     */
    protected function defaultChallengeProviderName(): string
    {
        return $this->challengeProviderRegistry instanceof ChallengeProviderRegistry
            ? $this->challengeProviderRegistry->getDefaultName()
            : (string) ($this->challengeConfig['provider'] ?? '');
    }

    /**
     * Does the request carry a pass token that verifies for this client?
     *
     * Looks first in the cookie, then in the configured custom header
     * (the localStorage delivery path used by SPA callers whose XHRs
     * cannot rely on cookies).
     *
     * @param Request $request
     *   The request being evaluated.
     * @param string|null $provider
     *   Provider the token must have been earned against. NULL accepts a
     *   token from any provider, which is only safe where a single one
     *   serves every challenge rule.
     */
    protected function hasValidChallengeToken(Request $request, ?string $provider = null): bool
    {
        if (!$this->tokenManager instanceof \Kanopi\Firewall\Challenge\TokenManager) {
            return false;
        }

        $cookieName = (string) ($this->challengeConfig['cookie_name'] ?? '');
        $headerName = (string) ($this->challengeConfig['header_name'] ?? '');

        $token = '';
        if ($cookieName !== '' && $request->cookies->has($cookieName)) {
            $token = (string) $request->cookies->get($cookieName);
        }

        if ($token === '' && $headerName !== '' && $request->headers->has($headerName)) {
            $token = (string) $request->headers->get($headerName);
        }

        if ($token === '') {
            return false;
        }

        return $this->tokenManager->verify($token, $request, $provider);
    }

    /**
     * Sanitize a redirect target so the interstitial can't be turned into
     * an open redirect by attacker-controlled hidden form values.
     *
     * Accepts only same-origin paths (must start with `/` and must NOT
     * start with `//` or `/\`). Falls back to "/" otherwise.
     */
    /**
     * Where the interstitial's form posts to.
     *
     * `challenge.path` was doing two incompatible jobs, and on a host served
     * from a subdirectory they need different values (#358):
     *
     * | Needs | On `example.com/app/` |
     * |---|---|
     * | Matching, against `getPathInfo()` | `/_firewall/challenge` |
     * | The form action | `/app/_firewall/challenge` |
     *
     * `getPathInfo()` has the base path stripped and a form action needs it, so
     * configuring either one broke the other and the deployment could not be
     * configured out of it. The form posted to the web server root, the answer
     * never reached the firewall, no pass token was minted, and the visitor was
     * challenged again on the next request -- which means a challenge rule
     * refused **every human who tried to satisfy it**, indefinitely, while a
     * bot that ignored the interstitial was unaffected.
     *
     * The base path comes from the request rather than from configuration,
     * because the request is the only thing that knows it. `challenge.path`
     * keeps its one job -- the value matched against `getPathInfo()` -- and
     * `challenge.submit_url` is the escape hatch for a deployment behind a
     * proxy that rewrites paths, where the browser's view and the
     * application's differ by something this cannot work out.
     *
     * @param Request $request
     *   The request being challenged, for its base path.
     *
     * @return string
     *   An absolute path the browser can post to.
     */
    protected function challengeSubmitUrl(Request $request): string
    {
        $configured = $this->challengeConfig['submit_url'] ?? null;

        if (is_string($configured) && trim($configured) !== '') {
            return trim($configured);
        }

        $configuredPath = $this->challengeConfig['path'] ?? null;

        // Read as a string or not at all, rather than cast inline: rector
        // removes a `(string)` in a concatenation as redundant, which turns a
        // `path` that is not a string into a PHPStan error at level max and,
        // before that, into whatever PHP makes of concatenating it.
        $path = is_string($configuredPath) && $configuredPath !== '' ? $configuredPath : '/_firewall/challenge';

        // Anything not rooted at `/` is the host's own choice -- an absolute
        // URL, or a relative action the browser resolves itself -- and a base
        // path concatenated onto it produces
        // `/apphttps://edge.example.com/challenge`, which is indefensible
        // output whatever the input was.
        if (!str_starts_with($path, '/')) {
            return $path;
        }

        $basePath = rtrim($request->getBasePath(), '/');

        // Already carrying the base path, so adding it again gives
        // `/app/app/_firewall/challenge`. No *working* configuration can be in
        // that state -- a prefixed `path` stops submissions being recognised,
        // which is the other half of this bug -- but somebody midway through
        // fixing one is exactly who is reading this, and doubling it silently
        // is a poor way to meet them.
        if ($basePath === '' || str_starts_with($path, $basePath . '/')) {
            return $path;
        }

        return $basePath . $path;
    }

    /**
     * The pass lifetime used when nothing configures one.
     *
     * The hour that was hard-coded in three places before `challenge.ttl`
     * existed, kept as the value an unconfigured firewall still lands on so
     * adding the key changes nothing for anybody who does not set it.
     */
    private const CHALLENGE_TTL_FALLBACK = 3600;

    /**
     * The lowest status `challenge.status_code` accepts (#531): RFC 9110's range.
     */
    public const CHALLENGE_STATUS_MIN = 100;

    /**
     * The highest status `challenge.status_code` accepts (#531).
     */
    public const CHALLENGE_STATUS_MAX = 599;

    /**
     * `Retry-After` sent with a challenge served as 429 or 503, in seconds,
     * unless `challenge.retry_after` says otherwise (#530).
     */
    public const CHALLENGE_RETRY_AFTER = 60;

    /**
     * The longest a challenge pass is allowed to last, in seconds.
     *
     * Read as a number or not at all. `ttl: "one hour"` casting to `0` and
     * silently becoming the fallback is the same class of quiet wrong this
     * ticket is about, so a value that is not numeric is treated as absent
     * rather than as zero.
     *
     * @return int
     *   A positive number of seconds.
     */
    private function challengeTtlCeiling(): int
    {
        $configured = $this->challengeConfig['ttl'] ?? null;
        $ceiling = is_numeric($configured) ? (int) $configured : 0;

        return $ceiling > 0 ? $ceiling : self::CHALLENGE_TTL_FALLBACK;
    }

    /**
     * Reduce a requested pass lifetime to what the configuration permits.
     *
     * One function for both directions, because the two callers have to agree:
     * the number rendered into the form and the number signed into the token
     * are the same number, and a visitor holding a cookie the firewall will not
     * honour has no way to find out why.
     *
     * Asking for *less* is honoured — that is asking for less exposure, and
     * there is nothing to protect against. Asking for nothing, or for a
     * non-positive value, takes the ceiling: it is the configured default as
     * well as the limit.
     *
     * @param int $requested
     *   The lifetime asked for, in seconds. Zero or negative means none given.
     *
     * @return int
     *   A positive number of seconds, never above `challenge.ttl`.
     */
    private function clampChallengeTtl(int $requested): int
    {
        $ceiling = $this->challengeTtlCeiling();

        return $requested > 0 ? min($requested, $ceiling) : $ceiling;
    }

    /**
     * Read `challenge.passes_valid_from` as a unix timestamp.
     *
     * Takes an epoch or anything `DateTimeImmutable` understands, because the
     * value an operator reaches for in a hurry is `2026-09-16 12:00:00`, not
     * a number they had to compute.
     *
     * A value that cannot be read is a `ConfigurationException` rather than a
     * fallback to "off". The operator set this believing outstanding passes
     * were withdrawn; silently not withdrawing them is the worst of both, and
     * is exactly the class of quiet-wrong the key exists to fix.
     *
     * @param mixed $declared
     *   The configured value.
     *
     * @return int
     *   A unix timestamp, or 0 when nothing is configured.
     *
     * @throws ConfigurationException
     *   When the value is set and cannot be read as a moment in time.
     */
    private static function challengePassCutoff(mixed $declared): int
    {
        if (in_array($declared, [null, '', 0], true)) {
            return 0;
        }

        if (is_int($declared) || (is_string($declared) && ctype_digit($declared))) {
            return max(0, (int) $declared);
        }

        if (is_string($declared)) {
            try {
                return (new \DateTimeImmutable($declared))->getTimestamp();
            } catch (\Exception $exception) {
                throw new ConfigurationException(sprintf(
                    'challenge.passes_valid_from is not a moment in time: %s. Give it a unix '
                    . 'timestamp, or a date this can read such as "2026-09-16 12:00:00 UTC".',
                    $exception->getMessage()
                ), 0, $exception);
            }
        }

        throw new ConfigurationException(sprintf(
            'challenge.passes_valid_from must be a unix timestamp or a date string, %s given.',
            gettype($declared)
        ));
    }

    /**
     * A same-origin path to send a solved visitor to, or `/`.
     *
     * The target comes off the interstitial's POST, so an attacker can choose it. It ends
     * up in `window.location` after a solve and, in `mode: exception`, in the `Location`
     * header the host writes. So it has to be something a browser reads as a path on this
     * site, which is stricter than "starts with one slash":
     *
     * - **No raw control character or whitespace, anywhere (#422).** A browser drops tab
     *   and newline from a URL, so `/<TAB>/evil.example` becomes `//evil.example`, which
     *   is off-site. PHP's header check refuses CR and LF but not tab. Percent-encoded forms
     *   are left alone: a browser never decodes `%09` while finding the host, and refusing
     *   them would also refuse `/search?q=a%20b`.
     * - **`\` counts as `/`**, because browsers treat it that way in an http(s) URL, so
     *   `/\evil.example` is `//evil.example` too.
     * - **Exactly one leading slash**, so no scheme, host or userinfo. The target returned
     *   is the one checked, with `\\` already turned into `/`, so the browser gets what
     *   was checked.
     *
     * @param string $target
     *   The requested redirect.
     *
     * @return string
     *   The target, or `/` when it is not a same-origin path.
     */
    protected function sanitizeRedirect(string $target): string
    {
        if ($target === '' || preg_match('/[\x00-\x20\x7f]/', $target) === 1) {
            return '/';
        }

        // Only in the path: a browser reads `\\` as `/` there, and leaves it
        // alone in the query and fragment, where it is somebody's data.
        $pathEnd = strcspn($target, '?#');
        $target = str_replace('\\', '/', substr($target, 0, $pathEnd)) . substr($target, $pathEnd);

        // Exactly one slash, then no control character anywhere: a browser can
        // only read that as a path on this site, so there is no scheme, host or
        // userinfo left to find. parse_url() is not used to confirm it, because
        // it reads `/wiki/Talk:1` as a port and fails.
        if ($target[0] !== '/' || str_starts_with($target, '//')) {
            return '/';
        }

        return $target;
    }

    /**
     * The path to scope a new pass cookie to (#514).
     *
     * `challenge.cookie_path`, so the browser sends the pass only where it is
     * needed. On a CDN that keys its cache on the cookie (Pantheon's
     * `STYXKEY_`), a pass sent with every page gives each passed visitor their
     * own copy of every page: cache misses, on the sites that turned challenges
     * on to cut origin load.
     *
     * The visitor is about to be sent back to `$redirect`, the page that was
     * challenged. If that page is outside the configured path, a pass scoped to
     * it would never come back there, and the visitor would be challenged
     * again on every request. So the pass is set for `/` instead, as it was
     * before this option existed, and a warning names the page, so the
     * operator can widen the path or narrow the rule.
     *
     * @param Request $request
     *   The submission, for the log context.
     * @param string $redirect
     *   Where the visitor goes next, already sanitized: a root-relative URL.
     *
     * @return string
     *   The cookie path.
     */
    private function passCookiePath(Request $request, string $redirect): string
    {
        $configured = (string) ($this->challengeConfig['cookie_path'] ?? '/');

        // The path part only, read without parse_url(), which reads
        // `/wiki/Talk:1` as a port (see sanitizeRedirect()).
        $path = substr($redirect, 0, strcspn($redirect, '?#'));

        if ($this->cookiePathMatches($path, $configured)) {
            return $configured;
        }

        $this->getLogger()->warning('Pass cookie set for the whole site: the challenged page is outside challenge.cookie_path', $this->getContext($request, [
            'cookie_path' => $configured,
            'redirect' => $redirect,
        ]));

        return '/';
    }

    /**
     * Set the pass-token cookie with conservative defaults.
     *
     * @codeCoverageIgnore
     */
    protected function setPassTokenCookie(string $token, int $ttl, string $path = '/'): void
    {
        $cookieName = (string) ($this->challengeConfig['cookie_name'] ?? '');
        if ($cookieName === '' || headers_sent()) {
            return;
        }

        setcookie($cookieName, $token, [
            'expires' => time() + $ttl,
            'path' => $path,
            'secure' => true,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
    }

    /**
     * Enforce the durable storage blocklist for this request key.
     *
     * Returns quietly when the key is not on the list. When it is, the
     * offense is recorded and the request is terminated — the blocklist is
     * durable repeat-offender state, so nothing downstream (including a
     * validly signed challenge solution) gets to undo it.
     *
     * `mode: log` is the exception: it is a dry-run mode, so a listed key is
     * reported at `warning` level and the request continues. Recording the
     * offense would extend a real ban from an audit-only deployment, and
     * terminating would make `log` indistinguishable from `block` for every
     * repeat offender.
     *
     * @param Request $request
     *   Request to evaluate.
     *
     * @throws FirewallBlockedException
     *   In `mode: exception`, when the request key is on the block list.
     *   `mode: log` logs and returns; every other mode writes the response
     *   and exits.
     */
    protected function enforceStorageBlocklist(Request $request): void
    {
        $key = $this->clientKey($request);

        // No client to look up (#403). Every address-less request shares the
        // empty key, so reading it would refuse all of them for one's offence.
        if ($key === null) {
            return;
        }

        $data = $this->storage->isBlocked($key);
        if ($data === false) {
            return;
        }

        // Read once. The `log` branch reports the status the client would have
        // received, and reading it separately there would let the two drift.
        $repeatOffenderStatus = intval($this->config['repeat_offender_status'] ?? 0);

        if (array_key_exists('event_id', $data)) {
            $request->attributes->set('x-request-id', $data['event_id']);
        }

        if ($this->firewallMode === FirewallMode::Log) {
            $this->getLogger()->warning('Request would be blocked by storage blocklist (log mode)', $this->getContext($request, [
                Outcome::KEY => Outcome::WouldBlocklist->value,
                'mode' => 'log',
            ]));
            $this->announce(new RequestBlocked($request, null, $repeatOffenderStatus, false));
            return;
        }

        $this->repeatOffender($request);
        $this->announce(new RequestBlocked($request, null, $repeatOffenderStatus));
        $this->sendBlockingResponse($request, $repeatOffenderStatus);
    }

    /**
     * Action to acknowledge someone who has already been blocked.
     *
     * @param Request $request
     *   Request to evaluate.
     */
    protected function repeatOffender(Request $request): void
    {
        $addToExpire = intval($this->config['add_to_expire'] ?? 3600);
        if ($addToExpire > 0) {
            $this->storage->addToExpire($this->storage->getKey($request), $addToExpire);
        }

        $this->storage->recordOffense($this->storage->getKey($request));

        $this->getLogger()->debug('Repeat Offender', $this->getContext($request, [
            Outcome::KEY => Outcome::Blocklist->value,
        ]));
    }

    /**
     * Generate an ID for the following Request.
     *
     * Pre-fix this returned `strtoupper(md5($clientIp . time()))`, which
     * is predictable per-IP at 1-second resolution. The ID is reflected
     * to clients via `{{request.id}}` in the default banning message and
     * shipped to downstream logs, so a predictable ID lets an attacker
     * brute-force IDs for nearby timestamps on a shared proxy IP and
     * stitch log lines together. 128 bits from a CSPRNG removes both.
     *
     * The `$request` parameter is retained (unused) so callers and
     * subclasses that depend on the signature don't break.
     *
     * @param Request $request
     *   Request to get information from (unused — kept for backwards
     *   compatibility with subclasses overriding this method).
     *
     * @return string
     *   Return the ID associated with the request: 32 uppercase hex
     *   characters from `bin2hex(random_bytes(16))`.
     */
    protected function generateId(Request $request): string
    {
        // The Request is no longer used — the previous predictable ID was
        // derived from $request->getClientIp() and time(). Kept on the
        // signature so subclasses overriding this method still satisfy the
        // contract.
        return strtoupper(bin2hex(random_bytes(16)));
    }

    /**
     * Block the request and status code.
     *
     * @param Request $request
     *   Request to evaluate.
     * @param int $statusCode
     *   Status code to return for the request.
     *
     * @throws FirewallBlockedException
     *   In `mode: exception`. Every other mode writes the status code and
     *   message to the response and exits.
     */
    protected function sendBlockingResponse(Request $request, int $statusCode = 0, ?PluginInterface $plugin = null): void
    {
        // Check to see if status code is 0 and a global config is set.
        if ($statusCode === 0 && array_key_exists('banning_status_code', $this->config) && is_int($this->config['banning_status_code'])) {
            $statusCode = intval($this->config['banning_status_code']);
        }

        // Fallback to setting status code to 400 if nothing is set.
        if ($statusCode === 0) {
            $statusCode = 400;
        }

        $this->getLogger()->notice('Sending blocking response', $this->getContext($request, [
            'status_code' => $statusCode,
        ]));

        // The rule's own message and page first, then the global ones (#452).
        // A rule not built on the base class has neither.
        $ruleMessage = $plugin instanceof AbstractPluginBase ? $plugin->getBanningMessage() : null;
        $globalMessage = is_string($this->config['banning_message'] ?? null) ? $this->config['banning_message'] : null;

        [$body, $contentType] = $this->refusal(
            $request,
            'block',
            $statusCode,
            $ruleMessage ?? $globalMessage,
            $ruleMessage ?? $globalMessage ?? '{{request.id}} Request Banned',
            $this->config['block_page'] ?? null,
            $plugin instanceof AbstractPluginBase ? $plugin->getBlockPage() : null,
            [
                'block.status' => $statusCode,
                // Only where the operator writes it: it tells the client which
                // rule refused it, which no default should.
                'block.rule' => $plugin instanceof PluginInterface ? $plugin->getName() : '',
            ]
        );

        if ($this->firewallMode === FirewallMode::Exception) {
            throw new FirewallBlockedException($body, $statusCode, null, $contentType);
        }

        // @codeCoverageIgnoreStart
        http_response_code($statusCode);
        // A non-HTML content type for the plain-text message, so any escaped
        // placeholders that still slip into the body (e.g. attacker-supplied
        // bytes inside a {{request.*}} substitution) cannot render as markup in
        // the victim's browser. Belt-and-braces alongside the htmlspecialchars
        // in interpolateTemplate(). The HTML page escapes its own text, and is
        // sent with a policy that refuses script outright.
        if (!headers_sent()) {
            $this->sendRefusalHeaders($contentType);
            // A block is a decision about one client. It sent nothing about
            // caching before (#417).
            NoStore::send();
        }

        exit($body);
        // @codeCoverageIgnoreEnd
    }

    /**
     * The body and content type of a refusal: a page, JSON, or the plain-text message (#452).
     *
     * - **JSON** when `global.banning_json` is on and the client's first preference is
     *   JSON, so an API client gets something it can parse.
     * - **A page** when the rule or `global.block_page` / `global.lockdown_page` configures
     *   one. Its text is the page's `title`, `heading` and `message`, falling back to the
     *   configured plain-text message and then to the built-in wording, with placeholders
     *   substituted and the whole escaped once.
     * - **The plain-text message** otherwise, exactly as before.
     *
     * @param Request $request
     *   The refused request.
     * @param string $kind
     *   `block` or `lockdown`.
     * @param int $status
     *   The status being sent.
     * @param string|null $configuredMessage
     *   The plain-text message the operator set, if any. A page uses it when it sets no
     *   `message` of its own.
     * @param string $textMessage
     *   The plain-text message to send when there is no page: the configured one or the
     *   built-in one.
     * @param mixed $globalPage
     *   `global.block_page` or `global.lockdown_page`.
     * @param mixed $rulePage
     *   The rule's `metadata.block_page`, merged over the global one.
     * @param array<string, string|int> $placeholders
     *   Extra `{{…}}` values: `block.status`, `block.rule`.
     * @param int $retryAfter
     *   Seconds until a lockdown may lift, for the JSON body; 0 for none.
     *
     * @return array{0: string, 1: string}
     *   The body and its `Content-Type`.
     */
    private function refusal(
        Request $request,
        string $kind,
        int $status,
        ?string $configuredMessage,
        string $textMessage,
        mixed $globalPage,
        mixed $rulePage,
        array $placeholders,
        int $retryAfter = 0
    ): array {
        $reference = (string) $request->attributes->get('x-request-id', '');

        if (($this->config['banning_json'] ?? false) === true && BlockPage::prefersJson($request)) {
            return [BlockPage::json($kind, $status, $reference, $retryAfter), 'application/json; charset=utf-8'];
        }

        $global = BlockPage::settings($globalPage);
        $rule = BlockPage::settings($rulePage);

        if ($global === null && $rule === null) {
            return [$this->interpolateTemplate($textMessage, $request, $placeholders), 'text/plain; charset=utf-8'];
        }

        $settings = array_merge($global ?? [], $rule ?? []);
        $defaults = BlockPage::DEFAULTS[$kind] ?? BlockPage::DEFAULTS['block'];

        // Substituted unescaped and escaped once, by the page: escaping each
        // substitution here as well would show a visitor `&amp;`.
        $text = [];
        foreach (BlockPage::TEXT_KEYS as $key) {
            $template = $settings[$key] ?? ($key === 'message' ? $configuredMessage : null) ?? $defaults[$key];
            $text[$key] = $this->interpolateTemplate($template, $request, $placeholders, false);
        }

        // The operator's own document (#456). Its placeholders are the page's
        // text and everything a message has; each is escaped, except the
        // message, which is the paragraphs the built-in page would have shown.
        if (isset($settings['template'])) {
            return [
                $this->interpolateTemplate(
                    $settings['template'],
                    $request,
                    $placeholders + [
                        'page.heading' => $text['heading'],
                        'page.title' => $text['title'],
                        'page.lang' => $settings['lang'] ?? 'en',
                    ],
                    true,
                    ['page.message' => BlockPage::paragraphs($text['message'], '')]
                ),
                'text/html; charset=utf-8',
            ];
        }

        return [BlockPage::html($kind, $text, $settings), 'text/html; charset=utf-8'];
    }

    /**
     * The headers a refusal is sent with, for its content type.
     *
     * @param string $contentType
     *   What refusal() returned.
     *
     * @codeCoverageIgnore
     *   Writes headers, which only a real response can observe.
     */
    private function sendRefusalHeaders(string $contentType): void
    {
        header('Content-Type: ' . $contentType);
        header('X-Content-Type-Options: nosniff');

        if (str_starts_with($contentType, 'text/html')) {
            header('Content-Security-Policy: ' . BlockPage::CONTENT_SECURITY_POLICY);
        }
    }

    /**
     * Replace placeholders in a template string with values taken from a Symfony Request
     * and/or an additional context array.
     *
     * Supported placeholders (case-insensitive):
     *   • {{ request.method }}          →  GET / POST / …
     *   • {{ request.scheme }}          →  http / https
     *   • {{ request.host }}            →  example.com
     *   • {{ request.path }}            →  /search
     *   • {{ request.ip }}              →  client IP (trusts your Symfony trusted proxies config)
     *   • {{ request.header.X-Foo }}    →  any HTTP header
     *   • {{ request.query.q }}         →  ?q=something
     *   • {{ request.post.name }}       →  body fields (application/x-www-form-urlencoded, multipart, JSON parsed by you, …)
     *   • {{ request.cookie.session }}  →  cookies
     *
     * Any other placeholder is looked up verbatim in $context (e.g. {{ user_id }}).
     * Unknown placeholders are left untouched so you can chain calls safely.
     *
     * @param  string  $template
     *   The string containing {{ … }} placeholders
     * @param  Request $request
     *   The current Symfony Request
     * @param  array   $context
     *   Optional extra key/value pairs to interpolate
     * @param  bool    $escape
     *   Whether to HTML-escape each substitution. FALSE only for text that is
     *   escaped as a whole afterwards, as a block page's is (#452). CR and LF
     *   are stripped either way.
     * @param  array<string, string> $markup
     *   Placeholders replaced verbatim: markup the firewall built and escaped
     *   itself, such as a template's `{{page.message}}` (#456). Substituted in
     *   the same pass as everything else, so nothing a client sent can expand
     *   into one of them.
     *
     * @return string
     *   The interpolated result
     */
    protected function interpolateTemplate(string $template, Request $request, array $context = [], bool $escape = true, array $markup = []): string
    {
        // Values from the request (headers, query, post, cookies) are attacker-
        // controlled. The interpolated output is written verbatim to the HTTP
        // response by sendBlockingResponse(), so every substitution is HTML-
        // escaped and stripped of CR/LF to prevent reflected XSS and response-
        // splitting (CWE-79, CWE-113).
        $sanitize = static function (mixed $value) use ($escape): string {
            $string = is_scalar($value) || $value === null ? (string) $value : '';
            $string = str_replace(["\r", "\n"], '', $string);
            return $escape ? htmlspecialchars($string, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') : $string;
        };

        return strval(preg_replace_callback(
            '/\{\{\s*([a-zA-Z0-9_\.\-]+)\s*\}\}/',
            function (array $m) use ($request, $context, $sanitize, $markup): string {
                $key = strtolower($m[1]);

                if (array_key_exists($key, $markup)) {
                    return $markup[$key];
                }

                // 1. Built-in request values ------------------------------------
                switch ($key) {
                    case 'request.method':
                        return $sanitize($request->getMethod());
                    case 'request.scheme':
                        return $sanitize($request->getScheme());
                    case 'request.host':
                        return $sanitize($request->getHost());
                    case 'request.path':
                        return $sanitize(RequestPath::of($request));
                    case 'request.ip':
                        return $sanitize($request->getClientIp());
                    case 'request.id':
                        return $sanitize($request->attributes->get('x-request-id'));
                }

                // 2. request.header.<name>
                if (str_starts_with($key, 'request.header.')) {
                    $header = substr($key, 15);          // after 'request.header.'
                    return $sanitize($request->headers->get($header, ''));
                }

                // 3. request.query.<param>
                //
                // Read off the raw bag rather than through InputBag::get(),
                // which throws on an array value — `?q[]=1` against a template
                // using this token would otherwise turn a block page into an
                // uncaught exception (#130). $sanitize() already renders a
                // non-scalar as '', so an array simply interpolates empty.
                if (str_starts_with($key, 'request.query.')) {
                    $param = substr($key, 14);
                    return $sanitize($request->query->all()[$param] ?? '');
                }

                // 4. request.post.<param>  (body fields), same treatment
                if (str_starts_with($key, 'request.post.')) {
                    $param = substr($key, 13);
                    return $sanitize($request->request->all()[$param] ?? '');
                }

                // 5. request.cookie.<name>
                if (str_starts_with($key, 'request.cookie.')) {
                    $param = substr($key, 15);
                    $cookies = array_change_key_case($request->cookies->all());
                    return $sanitize($cookies[$param] ?? '');
                }

                // 6. Arbitrary context values ----------------------------------
                if (array_key_exists($m[1], $context)) {
                    return $sanitize($context[$m[1]]);
                }

                // The firewall's own placeholders -- `block.*`, `page.*` -- are
                // lower-case keys, matched as case-insensitively as the
                // request's are.
                if (array_key_exists($key, $context)) {
                    return $sanitize($context[$key]);
                }

                // 7. Unknown placeholder – leave as-is so caller sees what was missing
                return $m[0];
            },
            $template
        ));
    }

    /**
     * Block the specific key.
     *
     * @param Request $request
     *   Request information.
     * @param PluginInterface $plugin
     *   Plugin that is blocking.
     *
     * @return bool
     *   Return TRUE if successful, FALSE if there is an issue.
     */
    protected function block(Request $request, PluginInterface $plugin): bool
    {
        $this->getLogger()->warning('Request blocked by plugin', $this->getContext($request, [
            Outcome::KEY => Outcome::Blocked->value,
            'plugin_name' => $plugin->getName(),
            'plugin_type' => $plugin::class,
            'status_code' => $plugin->getStatusCode($request),
        ]));

        // Refusing and recording are separate decisions (#203). A rule can
        // refuse without writing anything, which is what a deliberate,
        // temporary refusal of everybody needs: a lockdown that records every
        // visitor leaves a block list full of customers once it is lifted, each
        // on an escalating ban nobody asked for (#304).
        if (!$this->recordsOffenses($plugin)) {
            $this->getLogger()->info('Request blocked without recording', $this->getContext($request, [
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'recorded' => false,
            ]));

            return true;
        }

        $key = $this->clientKey($request);

        // Refused, and not banned: a durable ban needs a client to attach to,
        // and without an address every such request would share one (#403).
        // Checked before the expiry, which reads offense history by the same key.
        if ($key === null) {
            $this->getLogger()->info('Request blocked without recording - it has no client address', $this->getContext($request, [
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'recorded' => false,
            ]));

            return true;
        }

        $expirationTime = $this->determineExpirationTime(
            $request,
            $plugin->getExpirationTime($request)
        );

        $value = $this->storage->getStorageData($request, $plugin);
        $success = $this->storage->set(
            $key,
            $value,
            $expirationTime
        );

        if ($success) {
            $this->getLogger()->info('IP blocked successfully', $this->getContext($request, [
                'key' => $key,
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
                'expiration_time' => $expirationTime,
            ]));
        } else {
            $this->getLogger()->error('Failed to block IP', $this->getContext($request, [
                'plugin_name' => $plugin->getName(),
                'plugin_type' => $plugin::class,
            ]));
        }

        return $success;
    }

    /**
     * Determine the expiration time based on the request and offenses.
     *
     * Escalation periods are written in an array/yaml format that look like:
     *
     * blocking_escalation:
     *   - window: 300
     *     offense: 1
     *   - window: 3600
     *     offense: 3
     *     duration: 3600
     *   - window: 86400
     *     offense: 5
     *     duration: 0
     *
     * Setting the window is how far back to look and count the number of offenses recorded. This is required.
     * Setting the offense is how many offenses we need to count to be able to bypass. If omitted, this defaults to 0.
     * Setting the duration is how many seconds the request should be banned for. Setting it to 0 means that it
     * should be permanently banned. Not setting this will use the default amount sent in from the plugin.
     *
     * @param Request $request
     *   Request to evaluate.
     * @param int $initialTime
     *   Initial time.
     *
     * @return int
     *   Return the expiration time.
     */
    protected function determineExpirationTime(Request $request, int $initialTime = 0): int
    {
        if ($initialTime === 0) {
            return 0;
        }

        $now = time();

        $key = $this->storage->getKey($request);

        // Reverse the blocking_escalation elements to start from bottom and go up.
        $stages = array_reverse($this->config['blocking_escalation'] ?? [], true);
        foreach ($stages as $stage) {
            // Require the window amount to exist to acknowledge.
            if (!array_key_exists('window', $stage)) {
                continue;
            }

            $windowStart = $now - intval($stage['window']);
            $count = $this->storage->countOffenses($key, $windowStart, $now);

            if ($count >= intval($stage['offense'])) {
                return intval($stage['duration'] ?? $initialTime);
            }
        }

        if ($stages !== []) {
            return intval($stages[array_key_last($stages)]['duration'] ?? $initialTime);
        }

        return $initialTime;
    }
}
