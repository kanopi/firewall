<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Plugins;

use Kanopi\Firewall\Logging\LoggingTrait;
use Kanopi\Firewall\Logging\Outcome;
use Kanopi\Firewall\Utility\LazyObjectRegistry;
use Kanopi\Firewall\Utility\Schedule;
use Symfony\Component\HttpFoundation\Request;

/**
 * Create an array of plugins prioritized.
 */
class PluginManager
{
    use LoggingTrait;

    /**
     * Construct a new Plugin Manager Service.
     *
     * @param LazyObjectRegistry $registry
     *   Plugin Registry
     */
    protected function __construct(protected LazyObjectRegistry $registry)
    {
        $this->getLogger()->debug('PluginManager initialized', [
            'plugin_count' => $registry->getCount(),
        ]);
    }

    /**
     * Initialize the plugins and return the resulting array.
     *
     * @param array $config
     *   Configuration for the plugins (legacy format keyed by plugin class).
     *
     * @return self
     *   Return a new instance of self.
     */
    public static function create(array $config = []): self
    {
        $lazyObjectRegistry = new LazyObjectRegistry();
        $enabledPlugins = [];
        $skippedPlugins = [];

        foreach ($config as $plugin => $pluginConfig) {
            if (!($pluginConfig['enable'] ?? false)) {
                $skippedPlugins[] = ['plugin' => $plugin, 'reason' => 'disabled'];
                continue;
            }

            if (!class_exists($plugin)) {
                $skippedPlugins[] = ['plugin' => $plugin, 'reason' => 'class_not_found'];
                continue;
            }

            if (!in_array(PluginInterface::class, class_implements($plugin), true)) {
                $skippedPlugins[] = ['plugin' => $plugin, 'reason' => 'invalid_interface'];
                continue;
            }

            $priority = ($pluginConfig['priority'] ?? 0);
            $priority = is_int($priority) ? $priority : 0;

            $lazyObjectRegistry->add(
                $plugin,
                fn(): object => new $plugin($pluginConfig['metadata'] ?? [], $pluginConfig['config'] ?? []),
                $priority
            );

            $enabledPlugins[] = [
                'plugin' => $plugin,
                'priority' => $priority,
            ];
        }

        $manager = new self($lazyObjectRegistry);

        if ($enabledPlugins !== []) {
            $manager->getLogger()->debug('Plugins loaded', [
                'enabled_plugins' => $enabledPlugins,
                'enabled_count' => count($enabledPlugins),
            ]);
        }

        if ($skippedPlugins !== []) {
            $manager->getLogger()->debug('Plugins skipped', [
                'skipped_plugins' => $skippedPlugins,
                'skipped_count' => count($skippedPlugins),
            ]);
        }

        return $manager;
    }

    /**
     * Create a plugin manager from the new plugins array format.
     *
     * Each plugin entry should have:
     *   - plugin: The fully qualified class name
     *   - weight: Priority/weight for ordering (lower executes first)
     *   - enable: Whether the plugin is enabled (defaults to true)
     *   - metadata: Plugin-specific configuration
     *   - config: Plugin rules/patterns
     *
     * @param array<int, array<string, mixed>> $plugins
     *   Array of plugin definitions in the new format.
     *
     * @return self
     *   A new PluginManager instance.
     */
    public static function createFromPluginsArray(array $plugins): self
    {
        $lazyObjectRegistry = new LazyObjectRegistry();
        $enabledPlugins = [];
        $skippedPlugins = [];

        foreach ($plugins as $index => $pluginDef) {
            // Read as a string or not at all: `plugin: 123` reached
            // class_exists(), which is typed `string` and threw a TypeError
            // rather than being reported as the misconfiguration it is (#281).
            $class = is_string($pluginDef['plugin'] ?? null) ? $pluginDef['plugin'] : '';

            if ($class === '') {
                $skippedPlugins[] = ['plugin' => 'index:' . $index, 'reason' => 'missing_plugin_class'];
                continue;
            }

            if (!class_exists($class)) {
                $skippedPlugins[] = ['plugin' => $class, 'reason' => 'class_not_found'];
                continue;
            }

            if (!in_array(PluginInterface::class, class_implements($class), true)) {
                $skippedPlugins[] = ['plugin' => $class, 'reason' => 'invalid_interface'];
                continue;
            }

            $weight = $pluginDef['weight'] ?? 0;
            $weight = is_int($weight) ? $weight : 0;

            // Use class:index as unique ID to support multiple instances of the same plugin
            $uniqueId = $class . ':' . $index;

            $lazyObjectRegistry->add(
                $uniqueId,
                fn(): object => new $class($pluginDef['metadata'] ?? [], $pluginDef['config'] ?? []),
                $weight
            );

            $enabledPlugins[] = [
                'plugin' => $class,
                'weight' => $weight,
            ];
        }

        $manager = new self($lazyObjectRegistry);

        if ($enabledPlugins !== []) {
            $manager->getLogger()->debug('Plugins loaded from array', [
                'enabled_plugins' => $enabledPlugins,
                'enabled_count' => count($enabledPlugins),
            ]);
        }

        if ($skippedPlugins !== []) {
            $manager->getLogger()->debug('Plugins skipped from array', [
                'skipped_plugins' => $skippedPlugins,
                'skipped_count' => count($skippedPlugins),
            ]);
        }

        return $manager;
    }

    /**
     * Check to see if the provided IP Address can bypass the checks.
     *
     * @param Request $request
     *   The request to evaluate.
     *
     * @return false|PluginInterface
     *   Return false if not evaluated or return Plugin that matched criteria.
     */
    public function evaluate(Request $request): false|PluginInterface
    {
        $evaluatedPlugins = [];

        /** @var PluginInterface $plugin */
        foreach ($this->registry->getIterator() as $plugin) {
            $pluginName = $plugin->getName();

            // Before evaluation, not after. A sleeping rule should cost a
            // comparison rather than a GeoIP lookup -- and a sleeping rate
            // limit must not spend a request out of somebody's budget for a
            // window it was never going to enforce (#205).
            if ($plugin instanceof ScheduledRuleInterface && !$plugin->isActiveNow()) {
                $schedule = $plugin->getSchedule();

                $this->getLogger()->debug('Rule is outside its active window', $this->getContext($request, [
                    'plugin_name' => $pluginName,
                    'plugin_type' => $plugin::class,
                    'active_window' => $schedule instanceof Schedule ? $schedule->describe() : null,
                ]));

                // Recorded rather than omitted, and flagged rather than left
                // to look like a rule that ran and matched nothing -- which is
                // what `--explain` would otherwise show, and is the confusion
                // scheduling exists to remove.
                $evaluatedPlugins[] = [
                    'plugin' => $pluginName,
                    'result' => false,
                    'active' => false,
                    'window' => $schedule instanceof Schedule ? $schedule->describe() : null,
                ];

                continue;
            }

            $startTime = microtime(true);

            $status = $plugin->evaluate($request);

            // A match on something the client asserts is only worth what the
            // assertion is worth. Verification runs after the match, so it costs
            // nothing on the requests that did not match -- which is nearly all
            // of them (#199).
            if ($status && $plugin instanceof IdentityVerificationInterface && !$plugin->passesIdentityVerification($request)) {
                $this->getLogger()->debug('Plugin matched but the client did not verify', $this->getContext($request, [
                    'plugin_name' => $pluginName,
                    'plugin_type' => $plugin::class,
                ]));

                $status = false;
            }

            $evaluationTime = round((microtime(true) - $startTime) * 1000, 2); // Convert to ms
            $observed = $status && $plugin instanceof ObserveModeInterface && $plugin->isObserveMode();
            $evaluatedPlugins[] = [
                'plugin' => $pluginName,
                'result' => $status,
                'enforced' => !$observed,
                'time_ms' => $evaluationTime,
            ];

            if ($observed) {
                // Warning, not debug: this is the line the operator turned the
                // rule on to read, and it has to survive a production log level
                // that drops debug. `enforced` is a separate key rather than a
                // different message so a query counting matches can tell the
                // two apart without parsing prose (#201).
                $this->getLogger()->warning('Rule matched in observe mode - not enforced', $this->getContext($request, [
                    Outcome::KEY => Outcome::Observed->value,
                    'plugin_name' => $pluginName,
                    'plugin_type' => $plugin::class,
                    'enforced' => false,
                    'evaluation_time_ms' => $evaluationTime,
                ]));

                continue;
            }

            if ($status) {
                $this->getLogger()->debug('Plugin evaluation matched', $this->getContext($request, [
                    'plugin' => $pluginName,
                    'evaluation_time_ms' => $evaluationTime,
                    'evaluated_plugins' => $evaluatedPlugins,
                ]));

                return $plugin;
            }
        }

        $this->getLogger()->debug('No plugins matched', $this->getContext($request, [
            'evaluated_plugins' => $evaluatedPlugins,
            'total_plugins' => count($evaluatedPlugins),
        ]));

        return false;
    }

    /**
     * How many rules are registered.
     *
     * Counts registrations, and constructs nothing. `count($manager->getPlugins())`
     * looks equivalent and is not: it builds every plugin to arrive at the same
     * number (#248).
     *
     * @return int
     *   The number of registered plugins.
     */
    public function count(): int
    {
        return $this->registry->getCount();
    }

    /**
     * The rules that could not be constructed, and why.
     *
     * A rule whose constructor throws is logged at `error`, marked failed and
     * never evaluated (#247). That is the right behaviour -- a rate limit
     * backend pointed at an unreachable Redis host should not take the site
     * down -- but it is a fail-open, and a log line is not something a status
     * report can read. This is (#260).
     *
     * Reports on construction already attempted, and attempts none itself.
     * Rules are built lazily, so on a request that has not evaluated yet this
     * is empty; `getPlugins()` builds them all, and `Firewall::getFailedRules()`
     * is the supported way to ask.
     *
     * @return array<int, array{plugin: string, error: string}>
     *   The failed rules, each with the message its constructor threw.
     */
    public function getFailedPlugins(): array
    {
        return array_map(
            // The registry keys an entry by the unique id
            // `createFromPluginsArray()` built -- `Class:index`, so two
            // instances of one plugin can be told apart. That is what a report
            // needs to name the rule, so it is passed through as it is.
            static fn(array $entry): array => [
                'plugin' => $entry['name'],
                'error' => $entry['error'],
            ],
            $this->registry->getFailed()
        );
    }

    /**
     * Get the list of plugins.
     *
     * @return array<PluginInterface>
     *   Array of plugins.
     */
    public function getPlugins(): array
    {
        return iterator_to_array($this->registry->getIterator());
    }
}
