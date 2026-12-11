<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Utility;

use Kanopi\Firewall\Exception\ConfigurationException;
use Symfony\Component\Yaml\Yaml;

/**
 * Config Loader
 *
 * A small, dependency-injection–free helper to parse YAML configuration with:
 *  - %env(...)% placeholder substitution (typed for full-scalar tokens).
 *  - Relative path resolution against the YAML file's directory (not the PHP CWD).
 *    Keys naming a file the library *reads* resolve only when that file exists;
 *    keys naming a file the library *writes* (see $creatablePathKeys) resolve
 *    whether or not it exists yet, since on a first run it never does (#142).
 *  - "configs" includes (relative/absolute paths, {config_dir} token, %env(...)%, and glob patterns).
 *  - Circular include protection and maximum include depth.
 *  - Optional per-key relative-path rewriting using dot-path patterns with '*' wildcards.
 *
 * Typical usage:
 *
 *   $config = ConfigLoader::load('/mnt/project/config.yml', [
 *       'logger.*.args.0',
 *       'block.\Kanopi\Firewall\Plugins\GeoLocation.metadata.reader.db',
 *   ]);
 *
 *   // or, when the YAML content is coming from a string, but you still want
 *   // relative paths to be based on a particular config file's location:
 *   $yaml   = file_get_contents('/mnt/project/config.yml');
 *   $config = ConfigLoader::parse($yaml, '/mnt/project/config.yml', [...]);
 */
final class ConfigLoader
{
    /** Maximum include depth to prevent accidental infinite recursion. */
    private const MAX_DEPTH = 20;

    /**
     * Inputs that parsed successfully but produced nothing usable.
     *
     * These are not exceptions. A YAML document that parses to a scalar is
     * *valid* YAML — it just is not configuration — so throwing would abort a
     * whole include chain over one stray file. Recording lets the offending
     * input contribute nothing while everything around it still loads, and
     * lets `Config` report it once a logger exists.
     *
     * @var array<int, array{file: string, message: string}>
     */
    private static array $loadErrors = [];

    /**
     * Files that loaded, but should not be loaded any more.
     *
     * Drained by `Config::loadFile()` alongside the errors, into its warnings.
     *
     * @var array<int, array{file: string, message: string}>
     */
    private static array $loadWarnings = [];

    /** @var array<string,true> Absolute file paths currently being included (circular guard). */
    private static array $includeStack = [];

    /**
     * Every file actually read during the current load, absolute path to mtime.
     *
     * The set of files a configuration depends on is not knowable from the
     * entry point: `configs:` includes recurse and glob, so what gets read is
     * only discovered by reading it. Recording it here is what lets the merged
     * result be cached and invalidated correctly (#227).
     *
     * Stored as "mtime:size" rather than mtime alone: mtime has one-second
     * granularity, so a rewrite inside the same second would otherwise go
     * unnoticed. Size does not close that window entirely -- a same-second
     * edit of identical length still slips through -- but it closes the common
     * case for the cost of one stat that has already been taken.
     *
     * @var array<string, string>
     */
    private static array $loadedFiles = [];

    /**
     * Parse a YAML string whose "origin" is a specific config file path.
     *
     * Relative paths and "configs" includes will be resolved against dirname($configFilePath).
     * %env(...)% placeholders are expanded. When a YAML scalar is exactly a single %env(...)%
     * token, the resolved value is returned as a native PHP type (bool/int/float/array/string).
     * When %env(...)% appears inside a larger string, it is interpolated as text.
     *
     * @param string $yaml
     *   The YAML content to parse.
     * @param string $configFilePath
     *   A file path used only to determine the base directory for relative paths/includes.
     * @param array<string> $relativePathKeys
     *   Dot-path patterns (supporting '*' wildcards) that should be treated as file paths and
     *   rewritten to absolute when they are relative and exist on disk.
     * @param array<string> $creatablePathKeys
     *   Dot-path patterns naming files the library creates itself (storage state, offense
     *   sidecars, rate-limit data). These are rewritten whether or not the target exists,
     *   because on a first run it does not — the storage layer reports a genuinely bad path.
     *
     * @return array<string,mixed>
     *   The parsed configuration array after env substitution, includes, and relative-path resolution.
     *
     * @throws ConfigurationException
     *   If the configFilePath does not exist, includes cause circular references, or %env(...)% fails.
     */
    /**
     * Take the recorded parse failures, clearing them.
     *
     * `Config::loadFile()` drains this after every call so the failures land in
     * the same list `Firewall::create()` already reports. A caller using
     * `ConfigLoader` directly should drain it too, or the failures go unseen.
     *
     * @return array<int, array{file: string, message: string}>
     *   One entry per input that parsed to something unusable.
     */
    /**
     * Record a file the parse depended on but did not itself parse.
     *
     * `%file(...)%` reads a file into a value, so the result is only valid
     * while that file is unchanged.
     *
     * @param string $path
     *   The file that was read.
     */
    public static function registerReadFile(string $path): void
    {
        $abs = Path::realOrGiven($path);
        self::$loadedFiles[$abs] = self::fileFingerprint($abs);
    }

    /**
     * A stamp for detecting that a file changed.
     *
     * The content, not the metadata. This was `mtime:size`, which is cheaper to
     * take and does not answer the question: a rewrite inside the same second
     * that keeps the byte count identical produces the same stamp for different
     * content, and the compiled configuration is then served from cache
     * indefinitely (#283).
     *
     * That is not a corner case. An application that compiles its settings into
     * a configuration file rewrites it whenever a setting is saved, and any
     * value swapped for one of the same length qualifies -- a status code, a
     * mode name, a reordering that keeps the length. `drupal/basic_firewall`
     * hit it changing 403 to 451.
     *
     * What makes it worth the read is how quietly it fails. The firewall goes
     * on enforcing the previous configuration and reports itself perfectly
     * healthy, so the operator sees a setting that visibly did not take effect
     * and has nothing to look at.
     *
     * Measured at 0.058 ms for the four files and 15 KB of a typical
     * deployment, against the ~2.2 ms parse the cache exists to avoid -- so it
     * costs about 3% of what it protects. It scales with file size rather than
     * count, which is the thing to watch if a configuration ever grows large.
     *
     * Content alone, with the mtime dropped rather than kept alongside: two
     * files with the same content *are* the same input, so a deploy that
     * rewrites identical files, or an rsync that moves mtimes without changing
     * anything, now keeps the cache instead of discarding it.
     *
     * @param string $path
     *   File to stamp.
     *
     * @return string
     *   A content hash, or `missing` when the file cannot be read -- which is
     *   itself a change worth invalidating on.
     */
    public static function fileFingerprint(string $path): string
    {
        $hash = @hash_file('xxh128', $path);

        return $hash === false ? 'missing' : $hash;
    }

    /**
     * Files read since the last call, with the mtime each had when read.
     *
     * @return array<string, string>
     *   Absolute path to fingerprint.
     */
    public static function takeLoadedFiles(): array
    {
        $files = self::$loadedFiles;
        self::$loadedFiles = [];

        return $files;
    }

    public static function takeLoadErrors(): array
    {
        $errors = self::$loadErrors;
        self::$loadErrors = [];

        return $errors;
    }

    /**
     * Take, and clear, the warnings recorded since the last call.
     *
     * @return array<int, array{file: string, message: string}>
     *   The warnings.
     */
    public static function takeLoadWarnings(): array
    {
        $warnings = self::$loadWarnings;
        self::$loadWarnings = [];

        return $warnings;
    }

    /**
     * A retired file still loads, as nothing, and says so (#500).
     *
     * A shipped preset cannot simply be deleted. An include naming a missing file is a load
     * error: with `require_config: true` the firewall refuses to start, so one
     * `composer update` would take a site down for a preset it may not even need any more.
     * So a retired preset ships
     * as `retired: "<why, and what to do>"`, and every load of it is a warning, in the log
     * at startup, in `firewall-doctor` and in the linter.
     *
     * Read per file, before includes merge, so the warning names the retired file rather
     * than whichever file included it.
     *
     * @param array<string, mixed> $data
     *   The file's own configuration.
     * @param string $origin
     *   The file.
     *
     * @return array<string, mixed>
     *   The same, without the `retired` key.
     */
    private static function withoutRetirement(array $data, string $origin): array
    {
        if (!array_key_exists('retired', $data)) {
            return $data;
        }

        $notice = $data['retired'];
        unset($data['retired']);

        self::$loadWarnings[] = [
            'file' => $origin,
            'message' => sprintf(
                'This file is retired and no longer configures anything. %s',
                is_string($notice) && trim($notice) !== '' ? trim($notice) : 'Remove the include.'
            ),
        ];

        return $data;
    }

    /**
     * Describe a parse that produced something other than configuration.
     *
     * The overwhelmingly common cause is a rule *list* — newline-delimited
     * addresses, user agents, or paths — being handed to a config loader.
     * YAML folds those lines into one plain scalar, so the parse succeeds and
     * the rules vanish. Naming that case in the message turns a silent empty
     * rule list into an obvious mistake.
     *
     * @param mixed $data
     *   Whatever the parse produced.
     *
     * @return string
     *   Operator-readable reason.
     */
    private static function describeNonArrayParse(mixed $data): string
    {
        $type = get_debug_type($data);

        if (is_string($data)) {
            return sprintf(
                'Parsed as a single %s, not a configuration mapping. A newline-delimited list folds '
                . 'into one YAML scalar — if this is a rule list, load it through a plugin source '
                . '(metadata.sources) rather than as configuration.',
                $type
            );
        }

        return sprintf('Parsed as %s, not a configuration mapping.', $type);
    }

    /**
     * Record an input that parsed to something unusable.
     *
     * @param string $file
     *   The input.
     * @param mixed $data
     *   What the parse produced.
     */
    private static function recordNonArrayParse(string $file, mixed $data): void
    {
        self::$loadErrors[] = [
            'file' => $file,
            'message' => self::describeNonArrayParse($data),
        ];
    }

    public static function parse(string $yaml, string $configFilePath, array $relativePathKeys = [], array $creatablePathKeys = []): array
    {
        $absOrigin = Path::looksLikeUrl($configFilePath) ? $configFilePath : Path::realOrGiven($configFilePath);
        $baseDir = \dirname($absOrigin);
        $data      = Yaml::parse($yaml) ?? [];

        if (!is_array($data)) {
            // Reached by remote `configs:` includes, where a URL serving a
            // plain list used to raise a TypeError out of postProcess() —
            // an Error, which loadFile()'s catch(\Exception) does not catch.
            self::recordNonArrayParse($absOrigin, $data);

            return [];
        }

        return self::postProcess($data, $baseDir, $relativePathKeys, $absOrigin, 0, $creatablePathKeys);
    }

    /**
     * Parse a YAML file from disk.
     *
     * Relative paths and "configs" includes are resolved relative to the file's own directory.
     * %env(...)% placeholders are expanded (typed for full-scalar tokens).
     *
     * @param string $filePath
     *   Absolute or relative path to a YAML file on disk.
     * @param array<string> $relativePathKeys
     *   See parse() for details; keys to treat as path-like.
     * @param array<string> $creatablePathKeys
     *   See parse() for details; keys naming files the library creates itself.
     *
     * @return array<string,mixed>
     *   The parsed configuration array after env substitution, includes, and relative-path resolution.
     *
     * @throws ConfigurationException
     *   If the file is missing/unreadable, circular includes occur, or %env(...)% fails.
     */
    public static function load(string $filePath, array $relativePathKeys = [], array $creatablePathKeys = []): array
    {
        return self::loadInternal($filePath, $relativePathKeys, 0, $creatablePathKeys);
    }

    /**
     * Internal loader for YAML files with include depth/circular guards.
     *
     * @param string $filePath
     *   Path to YAML file.
     * @param array<string> $relativePathKeys
     *   Path-like key patterns for post-processing.
     * @param int $depth
     *   Current include depth (for guard).
     * @param array<string> $creatablePathKeys
     *   Key patterns naming files the library creates itself.
     *
     * @return array<string,mixed>
     *   Fully post-processed configuration.
     *
     * @throws ConfigurationException
     *   On missing file, exceeded depth, circular include, or YAML/placeholder issues.
     */
    private static function loadInternal(string $filePath, array $relativePathKeys, int $depth, array $creatablePathKeys = []): array
    {
        $abs = Path::realOrGiven($filePath);

        if ($depth > self::MAX_DEPTH) {
            throw new ConfigurationException("Include depth exceeded at " . $abs);
        }

        if (isset(self::$includeStack[$abs])) {
            throw new ConfigurationException("Circular include detected at " . $abs);
        }

        self::$includeStack[$abs] = true;
        try {
            $baseDir = \dirname($abs);
            self::$loadedFiles[$abs] = self::fileFingerprint($abs);
            $data = Yaml::parseFile($abs) ?? [];

            if (!is_array($data)) {
                // An empty file parses to NULL and is coalesced to [] above, so
                // it never lands here: "nothing in it" stays legitimate, and
                // only a scalar or list document is reported.
                self::recordNonArrayParse($abs, $data);

                return [];
            }

            return self::postProcess($data, $baseDir, $relativePathKeys, $abs, $depth, $creatablePathKeys);
        } finally {
            unset(self::$includeStack[$abs]);
        }
    }

    /**
     * Common post-processing pipeline:
     *  1) %env(...)% substitution (typed for scalars that are purely a token).
     *  2) Process "configs" includes (relative to $baseDir, supporting {config_dir}, %env(...)%, and glob patterns).
     *  3) Resolve relative paths for configured key patterns against $baseDir.
     *  4) Resolve relative log file paths for file-based Monolog handlers.
     *
     * @param array<string,mixed> $data
     *   Parsed YAML as array.
     * @param string $baseDir
     *   Directory used for resolving relative paths and include entries.
     * @param array<string> $relativePathKeys
     *   Dot-path patterns for path-like values to rewrite to absolute paths.
     * @param string $origin
     *   Human-readable origin (filename) for error messages.
     * @param int $depth
     *   Current include depth (for guards).
     * @param array<string> $creatablePathKeys
     *   Dot-path patterns naming files the library creates itself; rewritten even when missing.
     *
     * @return array<string,mixed>
     *   Post-processed configuration array.
     *
     * @throws ConfigurationException
     *   On invalid include entries, circular includes, depth overflow, or env resolution issues.
     */
    private static function postProcess(array $data, string $baseDir, array $relativePathKeys, string $origin, int $depth, array $creatablePathKeys = []): array
    {
        $data = self::withoutRetirement($data, $origin);

        // 1) %env()% substitution
        $data = TokenSubstitute::substitute($data);

        // 2) Includes: configs:
        if (!empty($data['configs']) && \is_array($data['configs'])) {
            $includes = $data['configs'];
            unset($data['configs']);

            foreach ($includes as $include) {
                if (!\is_string($include)) {
                    throw new ConfigurationException("Invalid include entry (must be string) in " . $origin);
                }

                $norm = TokenSubstitute::normalizeInclude($include, $baseDir);
                $matches = self::includeMatches($norm, $origin);
                \sort($matches, \SORT_STRING);

                foreach ($matches as $match) {
                    $sub  = self::loadInternal($match, $relativePathKeys, $depth + 1, $creatablePathKeys);
                    $data = self::mergeConfigs($data, $sub); // replace-lists semantics
                }
            }
        }

        // 3) Resolve relative paths for selected keys (dot-paths with * wildcards)
        if ($relativePathKeys !== []) {
            $data = self::resolveRelativePathsForKeys($data, $baseDir, $relativePathKeys);
        }

        // 3b) Same, for files the library creates: resolve even when the target
        // does not exist yet, which on a first run is every one of them (#142).
        if ($creatablePathKeys !== []) {
            $data = self::resolveRelativePathsForKeys($data, $baseDir, $creatablePathKeys, true);
        }

        // 4) Log files are only a path for the handlers that take one, so they
        // cannot be expressed as a plain key pattern (#143).
        return self::resolveLoggerPaths($data, $baseDir);
    }

    /**
     * The files one `configs:` entry names.
     *
     * A missing include costs only that include, as a bad one does. It used to throw, which
     * failed the *including* file: its own rules, its storage and its `require_config` were
     * discarded with it, and the firewall started on whatever was left, usually nothing. A
     * site with `require_config: true` beside the include got no refusal either, because
     * that setting was in the file being discarded.
     *
     * A glob matching nothing is not a mistake (`sites/*.yml` with no sites yet) and is
     * silent. A literal path that is not there is a load error, so `require_config` still
     * refuses to start on it.
     *
     * @param string $norm
     *   The entry, tokens substituted and resolved against the including file's directory.
     * @param string $origin
     *   The including file.
     *
     * @return array<int, string>
     *   The paths to load.
     */
    private static function includeMatches(string $norm, string $origin): array
    {
        $matches = \glob($norm);

        if (\is_array($matches) && $matches !== []) {
            return $matches;
        }

        // `glob()` does not find a literal name that itself holds `[`, nor a path behind a
        // stream wrapper, so anything that exists is loaded as written.
        if (\file_exists($norm)) {
            return [$norm];
        }

        if (\strpbrk($norm, '*?[') === false) {
            self::$loadErrors[] = [
                'file' => $norm,
                'message' => sprintf(
                    'Config not found: %s. Included from %s; the include is skipped and the rest of that file still loads.',
                    $norm,
                    $origin
                ),
            ];
        }

        return [];
    }

    /**
     * Monolog handler classes whose first constructor argument is a file path.
     *
     * `args.0` is only path-shaped for the handlers listed here. Others take
     * something else entirely in that slot — `SyslogHandler` an ident string,
     * `NativeMailerHandler` an address — so resolving the key unconditionally
     * would rewrite those values into absolute paths (#143).
     *
     * @var array<int, class-string>
     */
    private const FILE_LOG_HANDLERS = [
        \Monolog\Handler\StreamHandler::class,
        \Monolog\Handler\RotatingFileHandler::class,
    ];

    /**
     * Resolve relative paths for configured dot-path patterns (supports '*' per path segment).
     *
     * For each matched scalar string value:
     *  - If it's a URL or already absolute, it is left unchanged.
     *  - If it's relative and the corresponding file exists relative to $baseDir,
     *    it is replaced with its absolute/real path.
     *  - If $allowMissing is true, it is replaced whether or not the file exists.
     *    That is the correct behaviour for a file the library creates itself: the
     *    existence check cannot tell "this path is wrong" from "this file has not
     *    been created yet", and for those keys the second case is the normal one.
     *    Left relative, the value would resolve against the process CWD instead —
     *    so the same config behaved differently under `php -S`, php-fpm, and cron,
     *    and a first run failed outright (#142).
     *
     * @param array<string,mixed> $data
     *   Configuration tree to scan/modify.
     * @param string $baseDir
     *   Base directory for relative paths.
     * @param array<string> $dotKeys
     *   Dot-path patterns to match (e.g., "storage.config.(storage_file|offense_file)").
     * @param bool $allowMissing
     *   Resolve a matched path even when nothing exists at it yet.
     *
     * @return array<string,mixed>
     *   Configuration with matched relative paths rewritten.
     */
    private static function resolveRelativePathsForKeys(array $data, string $baseDir, array $dotKeys, bool $allowMissing = false): array
    {
        foreach ($dotKeys as $dotKey) {
            foreach (DotPath::expand($data, $dotKey) as [$path, $value]) {
                if (\is_string($value) && !Path::isAbsolute($value) && !Path::looksLikeUrl($value)) {
                    $data = self::resolveOne($data, $path, $value, $baseDir, $allowMissing);
                }
            }
        }

        return $data;
    }

    /**
     * Rewrite one matched relative value to an absolute path.
     *
     * @param array<string,mixed> $data
     *   Configuration tree to modify.
     * @param array<int, string|int> $path
     *   Dot-path segments of the value being rewritten.
     * @param string $value
     *   The relative value found at that path.
     * @param string $baseDir
     *   Base directory for relative paths.
     * @param bool $allowMissing
     *   Resolve even when nothing exists at the candidate path.
     *
     * @return array<string,mixed>
     *   Configuration with the value rewritten, or unchanged when it was left alone.
     */
    private static function resolveOne(array $data, array $path, string $value, string $baseDir, bool $allowMissing): array
    {
        $candidate = $baseDir . DIRECTORY_SEPARATOR . $value;

        if (\file_exists($candidate)) {
            return self::setByPath($data, $path, Path::realOrGiven($candidate));
        }

        // A remote base directory has nothing to stat; the joined URL is the
        // best available answer either way.
        if ($allowMissing || Path::looksLikeUrl($baseDir)) {
            return self::setByPath($data, $path, $candidate);
        }

        return $data;
    }

    /**
     * Resolve relative log file paths against the config file's directory.
     *
     * Documented in `docs/configuration/logging.md` and the quick-start guide,
     * but never implemented: `logger.*.args.0` appeared only as an example in
     * this class's docblock and was absent from the list `Config` actually
     * passes, so the value reached Monolog untouched and `StreamHandler` opened
     * it relative to the process CWD (#143).
     *
     * The key cannot simply be added to that list, because `args.0` is a path
     * for some handlers and not others — hence the class check here. The path
     * is resolved whether or not the log file exists yet, for the same reason
     * storage files are (#142); Monolog creates the file, and the directory
     * with it.
     *
     * @param array<string,mixed> $data
     *   Configuration tree to scan/modify.
     * @param string $baseDir
     *   Base directory for relative paths.
     *
     * @return array<string,mixed>
     *   Configuration with relative log paths rewritten.
     */
    private static function resolveLoggerPaths(array $data, string $baseDir): array
    {
        if (empty($data['logger']) || !\is_array($data['logger'])) {
            return $data;
        }

        foreach ($data['logger'] as $index => $handler) {
            if (!\is_array($handler)) {
                continue;
            }

            if (!\is_array($handler['args'] ?? null)) {
                continue;
            }

            $class = $handler['class'] ?? '';
            if (!\is_string($class)) {
                continue;
            }

            if (!\in_array(\ltrim($class, '\\'), self::FILE_LOG_HANDLERS, true)) {
                continue;
            }

            // `args` is spread into the constructor, so the path arrives either
            // first or under the parameter's own name.
            foreach ([0, 'stream', 'filename'] as $argKey) {
                $value = $handler['args'][$argKey] ?? null;
                if (!\is_string($value)) {
                    continue;
                }

                // isAbsolute() is true for stream wrappers and URLs as well as
                // rooted paths, so `php://stdout`, `php://stderr` and any
                // scheme:// target are all left alone here. A separate
                // looksLikeUrl() check used to follow this one and could never
                // be reached.
                if (Path::isAbsolute($value)) {
                    continue;
                }

                $data = self::resolveOne($data, ['logger', $index, 'args', $argKey], $value, $baseDir, true);
            }
        }

        return $data;
    }

    /**
     * Merge two configuration arrays with "replace-lists" semantics.
     *
     * - If both sides are associative arrays, merge recursively (right overrides left).
     * - If both sides are lists (0..N integer keys in order), the right list REPLACES the left list entirely.
     * - Otherwise, the right value overwrites the left value.
     *
     * Special handling for plugin configurations (block/bypass sections):
     * - If a plugin has enable:false in the override, skip merging that plugin entirely
     * - The 'priority' key is preserved from the base config (not overridden)
     * - The 'config' array is appended (not replaced)
     *
     * Special handling for plugins: array (new format):
     * - Entries are APPENDED (not replaced) to support multiple plugin files
     *
     * @param array<string,mixed> $base
     *   Left-hand/base configuration.
     * @param array<string,mixed> $over
     *   Right-hand/override configuration.
     * @param array<string> $path
     *   Current path in the config tree (for detecting plugin configs).
     *
     * @return array<string,mixed>
     *   Merged configuration.
     */
    private static function mergeConfigs(array $base, array $over, array $path = []): array
    {
        foreach ($over as $k => $v) {
            $currentPath = array_merge($path, [$k]);

            if (!\array_key_exists($k, $base)) {
                $base[$k] = $v;
                continue;
            }

            if (\is_array($v) && \is_array($base[$k])) {
                // Special handling for 'plugins' array at root level: append entries
                if ($k === 'plugins' && $path === [] && (\array_is_list($base[$k]) && \array_is_list($v))) {
                    $base[$k] = array_merge($base[$k], $v);
                    continue;
                }

                // Detect plugin configuration: path is [block|bypass][PluginClassName]
                $isPluginConfig = count($currentPath) === 2
                    && in_array($currentPath[0], ['block', 'bypass'], true)
                    && str_contains($currentPath[1], '\\');

                if ($isPluginConfig) {
                    $baseEnabled = $base[$k]['enable'] ?? true;
                    $overEnabled = $v['enable'] ?? true;

                    // If both are disabled, remove the plugin
                    if (!$baseEnabled && !$overEnabled) {
                        unset($base[$k]);
                        continue;
                    }

                    // If base is disabled (and override is enabled, which must be true here), replace entirely
                    if (!$baseEnabled) {
                        $base[$k] = $v;
                        continue;
                    }

                    // If override is disabled, ignore it completely (don't modify base)
                    if (!$overEnabled) {
                        continue;
                    }

                    // Both enabled: merge with special rules
                    $base[$k] = self::mergePluginConfig($base[$k], $v);
                } else {
                    $base[$k] = self::mergeArrays($base[$k], $v, $currentPath);
                }
            } else {
                $base[$k] = $v;
            }
        }

        return $base;
    }

    /**
     * Merge plugin configuration with special rules:
     * - Preserve 'priority' from base config
     * - Append 'config' arrays instead of replacing
     * - Other keys follow normal merge rules
     *
     * @param array<string,mixed> $base
     *   Base plugin configuration.
     * @param array<string,mixed> $over
     *   Override plugin configuration.
     *
     * @return array<string,mixed>
     *   Merged plugin configuration.
     */
    private static function mergePluginConfig(array $base, array $over): array
    {
        foreach ($over as $k => $v) {
            // Preserve priority from base
            if ($k === 'priority' && isset($base['priority'])) {
                continue;
            }

            // Append config arrays
            if ($k === 'config' && isset($base['config']) && is_array($base['config']) && is_array($v)) {
                $base['config'] = array_merge($base['config'], $v);
                continue;
            }

            // Normal merge for other keys
            $base[$k] = is_array($v) && isset($base[$k]) && is_array($base[$k]) ? self::mergeArrays($base[$k], $v) : $v;
        }

        return $base;
    }

    /**
     * Merge two arrays found at the same key: a list replaces a list, maps merge.
     *
     * `array_is_list()`, because the hand-written check before it compared keys with
     * `range(0, count - 1)` -- which for an empty array is `[0, -1]`, not `[]`. So `[]` was
     * never a list, an included `[]` was merged as an empty map, and it could not clear
     * anything: an override emptying `lockdown_allow` left every earlier address in place
     * (#474). Inside a legacy plugin entry it was worse: lists were not checked at all and
     * merged position by position, so `[b]` over `[a, c]` was `[b, c]`.
     *
     * `[]` over a non-empty map still merges as an empty map and changes nothing. YAML
     * cannot tell `[]` from `{}`, and leaving a map alone is what someone writing either
     * most likely meant.
     *
     * @param array<mixed> $base
     *   The earlier value.
     * @param array<mixed> $over
     *   The later value.
     * @param array<int, int|string> $path
     *   Where it is, for detecting plugin configs.
     *
     * @return array<mixed>
     *   The merged value.
     */
    private static function mergeArrays(array $base, array $over, array $path = []): array
    {
        return \array_is_list($base) && \array_is_list($over)
            ? $over
            : self::mergeConfigs($base, $over, $path);
    }

    /**
     * Set an array value by a path of keys.
     *
     * @param array<string,mixed> $data
     *   The array to modify.
     * @param array<int|string> $path
     *   List of keys (including integer indexes).
     * @param mixed $value
     *   Value to set at the given path.
     *
     * @return array<string,mixed>
     *   The modified array.
     */
    private static function setByPath(array $data, array $path, mixed $value): array
    {
        $ref =& $data;
        foreach ($path as $seg) {
            if (!\is_array($ref)) {
                $ref = [];
            }

            if (!\array_key_exists($seg, $ref)) {
                $ref[$seg] = [];
            }

            $ref =& $ref[$seg];
        }

        $ref = $value;

        return $data;
    }
}
