<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Diagnostics;

use Kanopi\Firewall\Traits\EvaluateTrait;

/**
 * Whether two rule lists can match the same request (#489).
 *
 * Exact overlap of arbitrary conditions is undecidable in general -- two
 * regexes are enough -- so this answers one question conservatively: is there
 * *provably* a request both lists match? Anything it cannot reason about counts
 * as "no", so the error it makes is a missed overlap, never an invented one.
 *
 * Each list is expanded into alternatives, each a set of conditions that must
 * all hold (a plugin's list and `type: OR` are alternatives, `type: AND` is a
 * conjunction). Two alternatives can both hold unless some variable they both
 * constrain is constrained incompatibly. A variable only one side constrains is
 * free, which is exactly how a challenge on `path` overlaps a block on
 * `header.user-agent`.
 *
 * Two positive tests on the *same* variable count as compatible only where a
 * natural value passes both: equal values, nested prefixes or suffixes,
 * overlapping numeric ranges. `starts_with:/search` beside `contains:/.env` is
 * satisfiable by `/search/.env`, and reporting that would bury the real cases
 * -- which are across variables -- under ones nobody wrote a rule about.
 *
 * Conditions are parsed by the firewall's own parser, so a rule is read here
 * the way it is read when it runs.
 */
final class RuleOverlap
{
    use EvaluateTrait;

    /**
     * Past this many alternatives a list is not expanded, and counts as unknown.
     */
    private const MAX_ALTERNATIVES = 256;

    /**
     * Variables every rule-list plugin resolves from the request itself.
     *
     * The same name in two plugins is the same thing only for these. Anything
     * else -- UserAgent's `bot`, GeoLocation's `country` -- is the plugin's own,
     * and is kept apart by class.
     */
    private const REQUEST_VARIABLES = ['method', 'host', 'path', 'query', 'query_count', 'scheme', 'port', 'post', 'header', 'cookie'];

    private const NUMERIC = ['greater_than', 'less_than', 'greater_than_or_equal', 'less_than_or_equal'];

    private const STRING = ['equals', 'contains', 'starts_with', 'ends_with', 'regex'];

    /**
     * Headers that can decide the client address, behind a trusted proxy.
     *
     * A condition on one of these is not independent of an address list, so an
     * alternative that tests one is not counted as matching beside it.
     */
    private const ADDRESS_HEADERS = [
        'header.x-forwarded-for',
        'header.forwarded',
        'header.x-real-ip',
        'header.client-ip',
        'header.x-client-ip',
        'header.true-client-ip',
        'header.cf-connecting-ip',
        'header.fastly-client-ip',
    ];

    /**
     * Whether there is provably a request both rule lists match.
     *
     * @param string $classA
     *   The first rule's plugin class, for its own variables.
     * @param array<int, mixed> $rulesA
     *   Its rule list, as the plugin evaluates it.
     * @param string $classB
     *   The second rule's plugin class.
     * @param array<int, mixed> $rulesB
     *   Its rule list.
     */
    public static function canBothMatch(string $classA, array $rulesA, string $classB, array $rulesB): bool
    {
        $overlap = new self();
        $a = $overlap->alternatives($rulesA, $classA);
        $b = $overlap->alternatives($rulesB, $classB);

        if ($a === null || $b === null) {
            return false;
        }

        foreach ($a as $conditionsA) {
            foreach ($b as $conditionsB) {
                if ($overlap->compatible($conditionsA, $conditionsB)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether there is provably a client address both `IpAddress` lists match (#503).
     *
     * Each entry is read the way `IpAddress` reads it: one with a `-` is an IPv4
     * range, one with a `/` a CIDR block, anything else one address compared as a
     * string. Each is an interval of packed addresses, and two lists overlap when
     * an interval of one meets an interval of the other in the same family. An
     * entry the plugin would never match -- a malformed address, a prefix out of
     * range, an IPv6 range -- contributes nothing.
     *
     * @param array<int, mixed> $addressesA
     *   One rule's `config:`.
     * @param array<int, mixed> $addressesB
     *   The other's.
     */
    public static function canBothMatchAddresses(array $addressesA, array $addressesB): bool
    {
        foreach (self::intervals($addressesA) as $a) {
            foreach (self::intervals($addressesB) as $b) {
                if (self::meet($a, $b)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Whether an address list and a rule list can provably match one request.
     *
     * The address list must match some address, and the rule list must have an
     * alternative that tests only what the request carries independently of its
     * address: the path, the method, a header other than the forwarding ones. A
     * plugin's own variable -- a country, an ASN, a verified bot -- is derived
     * from the address, so an alternative testing one is not counted.
     *
     * @param array<int, mixed> $addresses
     *   An `IpAddress` rule's `config:`.
     * @param string $class
     *   The other rule's plugin class.
     * @param array<int, mixed> $rules
     *   Its rule list.
     */
    public static function canMatchBesideAddresses(array $addresses, string $class, array $rules): bool
    {
        if (self::intervals($addresses) === []) {
            return false;
        }

        $alternatives = (new self())->alternatives($rules, $class);

        foreach ($alternatives ?? [] as $conditions) {
            $independent = array_filter(
                $conditions,
                static fn(array $condition): bool => !str_contains((string) $condition['variable'], '::')
                    && !in_array($condition['variable'], self::ADDRESS_HEADERS, true)
            );

            if (count($independent) === count($conditions)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Address entries as intervals the plugin can match.
     *
     * @param array<int, mixed> $addresses
     *   Entries.
     *
     * @return array<int, array{0: string, 1: string, 2: ?string}>
     *   Low and high packed address, and for a single address, the entry as
     *   written: the plugin compares those as strings.
     */
    private static function intervals(array $addresses): array
    {
        $intervals = [];

        foreach ($addresses as $address) {
            if (!is_string($address)) {
                continue;
            }

            $interval = match (true) {
                str_contains($address, '-') => self::range($address),
                str_contains($address, '/') => self::block($address),
                default => ($packed = @inet_pton($address)) === false ? null : [$packed, $packed, $address],
            };

            if ($interval !== null) {
                $intervals[] = $interval;
            }
        }

        return $intervals;
    }

    /**
     * An IPv4 `start-end` range, as `IpAddress::inRange()` reads it.
     *
     * @return array{0: string, 1: string, 2: null}|null
     *   NULL when it can match nothing.
     */
    private static function range(string $entry): ?array
    {
        $parts = explode('-', $entry);
        $start = ip2long(trim($parts[0]));
        $end = ip2long(trim($parts[1]));

        if ($start === false || $end === false || $start > $end) {
            return null;
        }

        return [pack('N', $start), pack('N', $end), null];
    }

    /**
     * A CIDR block, as `IpAddress::isInBlock()` reads it.
     *
     * @return array{0: string, 1: string, 2: null}|null
     *   NULL when it can match nothing.
     */
    private static function block(string $entry): ?array
    {
        [$subnet, $prefix] = explode('/', $entry, 2);
        $packed = @inet_pton($subnet);

        if ($packed === false || !ctype_digit($prefix) || (int) $prefix > strlen($packed) * 8) {
            return null;
        }

        $low = '';
        $high = '';
        $bits = (int) $prefix;

        foreach (str_split($packed) as $byte) {
            $keep = max(0, min(8, $bits));
            $mask = (0xFF << (8 - $keep)) & 0xFF;
            $low .= chr(ord($byte) & $mask);
            $high .= chr((ord($byte) & $mask) | (~$mask & 0xFF));
            $bits -= 8;
        }

        return [$low, $high, null];
    }

    /**
     * Whether two intervals share an address the plugin would match for both.
     *
     * @param array{0: string, 1: string, 2: ?string} $a
     *   An interval.
     * @param array{0: string, 1: string, 2: ?string} $b
     *   An interval.
     */
    private static function meet(array $a, array $b): bool
    {
        if (strlen($a[0]) !== strlen($b[0])) {
            return false;
        }

        // Two single addresses are compared as written, as `in_array()` compares them.
        if ($a[2] !== null && $b[2] !== null) {
            return $a[2] === $b[2];
        }

        return strcmp($a[0], $b[1]) <= 0 && strcmp($b[0], $a[1]) <= 0;
    }

    /**
     * A rule list as alternatives, each a list of conditions that must all hold.
     *
     * @param array<array-key, mixed> $rules
     *   Alternatives.
     *
     * @return array<int, array<int, array<string, mixed>>>|null
     *   NULL when the list is too large to expand.
     */
    private function alternatives(array $rules, string $class): ?array
    {
        $alternatives = [];

        foreach ($rules as $rule) {
            $expanded = $this->expand($rule, $class);
            if ($expanded === null) {
                return null;
            }

            array_push($alternatives, ...$expanded);

            if (count($alternatives) > self::MAX_ALTERNATIVES) {
                return null;
            }
        }

        return $alternatives;
    }

    /**
     * One rule as alternatives.
     *
     * @return array<int, array<int, array<string, mixed>>>|null
     *   NULL when too large to expand. A rule the evaluator does not recognise
     *   never matches, so it contributes no alternatives at all.
     */
    private function expand(mixed $rule, string $class): ?array
    {
        if (is_array($rule) && isset($rule['type'], $rule['rules']) && is_array($rule['rules'])) {
            $type = is_string($rule['type']) ? strtoupper($rule['type']) : '';

            if ($type === 'OR') {
                return $this->alternatives($rule['rules'], $class);
            }

            if ($type !== 'AND') {
                return [];
            }

            // Every member must hold: the product of their alternatives.
            $product = [[]];
            foreach ($rule['rules'] as $member) {
                $options = $this->expand($member, $class);
                if ($options === null) {
                    return null;
                }

                $next = [];
                foreach ($product as $conditions) {
                    foreach ($options as $option) {
                        $next[] = [...$conditions, ...$option];
                    }
                }

                if (count($next) > self::MAX_ALTERNATIVES) {
                    return null;
                }

                $product = $next;
            }

            return $product;
        }

        if (is_string($rule)) {
            $rule = $this->parseSimpleStringRule($rule);
        }

        if (!is_array($rule) || !isset($rule['variable'], $rule['operator']) || !is_string($rule['variable']) || !is_string($rule['operator'])) {
            return [];
        }

        return $this->conditions($rule, $class);
    }

    /**
     * One structured condition as alternatives, with multi-value matching unrolled.
     *
     * @param array<string, mixed> $rule
     *   A structured rule.
     *
     * @return array<int, array<int, array<string, mixed>>>
     *   Alternatives.
     */
    private function conditions(array $rule, string $class): array
    {
        $variable = $this->variableKey((string) $rule['variable'], $class);
        $operator = (string) $rule['operator'];
        $value = $rule['value'] ?? null;
        $negated = !empty($rule['negate']);
        $matches = is_string($rule['matches'] ?? null) ? strtolower($rule['matches']) : null;
        $caseSensitive = !empty($rule['case_sensitive']);

        if ($operator === 'in') {
            $operator = 'equals';
            $matches ??= 'any';
        }

        if ($operator === 'not_equals') {
            $operator = 'equals';
            $negated = !$negated;
        }

        // An operator the evaluator does not know compares FALSE: the condition never
        // holds, and negated it always does.
        if ($operator !== 'exists' && !in_array($operator, [...self::STRING, ...self::NUMERIC], true)) {
            return $negated ? [[]] : [];
        }

        $condition = static fn(mixed $one, bool $not): array => [
            'variable' => $variable,
            'operator' => $operator,
            'value' => $caseSensitive || !is_string($one) ? $one : strtolower($one),
            'negated' => $not,
            'case_sensitive' => $caseSensitive,
        ];

        if (!is_array($value)) {
            return [[$condition($value, $negated)]];
        }

        // "Any of these" is one alternative per value; negated, it is none of them,
        // which is every negation at once. `none` is the negation of `any`.
        if ($matches === 'none') {
            $matches = 'any';
            $negated = !$negated;
        }

        if ($matches !== 'any') {
            // `all` and `some`, and a list with no mode, are not modelled.
            return [[['variable' => $variable, 'opaque' => true]]];
        }

        $values = array_values($value);

        return $negated
            ? [array_map(static fn(mixed $one): array => $condition($one, true), $values)]
            : array_map(static fn(mixed $one): array => [$condition($one, false)], $values);
    }

    private function variableKey(string $variable, string $class): string
    {
        $variable = trim($variable);
        $root = strtolower(explode('.', $variable, 2)[0]);

        if (!in_array($root, self::REQUEST_VARIABLES, true)) {
            return ltrim($class, '\\') . '::' . $variable;
        }

        // Header names are case-insensitive, and Symfony reads `_` as `-`.
        if ($root === 'header') {
            return strtolower(str_replace('_', '-', $variable));
        }

        return $variable;
    }

    /**
     * Whether two sets of conditions can all hold at once.
     *
     * @param array<int, array<string, mixed>> $a
     *   Conditions that must all hold.
     * @param array<int, array<string, mixed>> $b
     *   Conditions that must all hold.
     */
    private function compatible(array $a, array $b): bool
    {
        foreach ($a as $one) {
            foreach ($b as $other) {
                if ($one['variable'] === $other['variable'] && !$this->pairCompatible($one, $other)) {
                    return false;
                }
            }
        }

        return true;
    }

    /**
     * Whether two conditions on one variable can both hold. FALSE when unsure.
     *
     * @param array<string, mixed> $a
     *   A condition.
     * @param array<string, mixed> $b
     *   A condition on the same variable.
     */
    private function pairCompatible(array $a, array $b): bool
    {
        if (isset($a['opaque']) || isset($b['opaque'])) {
            return false;
        }

        if ($a === $b) {
            return true;
        }

        if ($a['case_sensitive'] !== $b['case_sensitive']) {
            return false;
        }

        $range = $this->rangeCompatible($a, $b);
        if ($range !== null) {
            return $range;
        }

        // An absent value satisfies no positive test but `exists`'s opposite.
        if ($a['operator'] === 'exists' || $b['operator'] === 'exists') {
            return $this->existsCompatible($a, $b);
        }

        // Only string tests are left: `conditions()` drops unknown operators, and
        // numbers and `exists` were answered above.
        if ($a['negated'] && $b['negated']) {
            return true;
        }

        if ($a['negated'] || $b['negated']) {
            [$not, $yes] = $a['negated'] ? [$a, $b] : [$b, $a];
            $implies = $this->implies($yes, $not);

            return $implies === false;
        }

        return $this->bothPossible($a, $b);
    }

    /**
     * Two positive string tests on one value.
     *
     * @param array<string, mixed> $a
     *   A positive condition.
     * @param array<string, mixed> $b
     *   A positive condition.
     */
    private function bothPossible(array $a, array $b): bool
    {
        if ($a['operator'] !== 'equals' && $b['operator'] === 'equals') {
            [$a, $b] = [$b, $a];
        }

        $x = (string) $a['value'];
        $y = (string) $b['value'];

        return match (true) {
            $a['operator'] === 'equals' => $this->holdsFor($b, $x) === true,
            $a['operator'] === 'regex' || $b['operator'] === 'regex' => false,
            $a['operator'] === 'starts_with' && $b['operator'] === 'starts_with' => str_starts_with($x, $y) || str_starts_with($y, $x),
            $a['operator'] === 'ends_with' && $b['operator'] === 'ends_with' => str_ends_with($x, $y) || str_ends_with($y, $x),
            // `/search` and `contains:/.env` can both hold -- for `/search/.env`. True,
            // and no reason to tell anyone: a value built to satisfy two unrelated tests
            // on one variable is not a request either rule was written about. Only the
            // pairs above, where a natural value satisfies both, count.
            default => false,
        };
    }

    /**
     * Whether every value passing `$yes` also passes `$not`'s test. NULL when unsure.
     *
     * @param array<string, mixed> $yes
     *   A positive condition.
     * @param array<string, mixed> $not
     *   A negated condition, read without its negation.
     */
    private function implies(array $yes, array $not): ?bool
    {
        $have = (string) $yes['value'];
        $want = (string) $not['value'];

        if ($yes['operator'] === 'equals') {
            return $this->holdsFor($not, $have);
        }

        if ($yes['operator'] === $not['operator'] && $have === $want) {
            return true;
        }

        if ($yes['operator'] === 'regex' || $not['operator'] === 'regex') {
            return null;
        }

        return match (sprintf('%s/%s', $yes['operator'], $not['operator'])) {
            'contains/contains' => str_contains($have, $want),
            'starts_with/starts_with' => str_starts_with($have, $want),
            'ends_with/ends_with' => str_ends_with($have, $want),
            'starts_with/contains', 'ends_with/contains' => str_contains($have, $want),
            default => false,
        };
    }

    /**
     * Whether a string test passes for a value. NULL when it cannot be told.
     *
     * @param array<string, mixed> $test
     *   A string condition, read without its negation.
     */
    private function holdsFor(array $test, string $value): ?bool
    {
        $expected = (string) $test['value'];

        return match ($test['operator']) {
            'equals' => $value === $expected,
            'contains' => str_contains($value, $expected),
            'starts_with' => str_starts_with($value, $expected),
            'ends_with' => str_ends_with($value, $expected),
            // The runtime's own check, so an invalid pattern is as unmatched here as there.
            'regex' => $this->isValidRegexMatch($expected, $value),
            default => null,
        };
    }

    /**
     * `exists` against anything on the same variable.
     *
     * @param array<string, mixed> $a
     *   A condition.
     * @param array<string, mixed> $b
     *   A condition.
     */
    private function existsCompatible(array $a, array $b): bool
    {
        if ($a['operator'] !== 'exists') {
            [$a, $b] = [$b, $a];
        }

        if (!$a['negated']) {
            // Present: anything that is not "absent" can hold too.
            return $b['operator'] !== 'exists' || !$b['negated'];
        }

        // Absent: only another negation holds for no value at all.
        return $b['negated'];
    }

    /**
     * Two numeric conditions as ranges. NULL when they are not both numeric.
     *
     * @param array<string, mixed> $a
     *   A condition.
     * @param array<string, mixed> $b
     *   A condition.
     */
    private function rangeCompatible(array $a, array $b): ?bool
    {
        $numeric = static fn(array $c): bool => in_array($c['operator'], self::NUMERIC, true)
            || ($c['operator'] === 'equals' && is_numeric($c['value']));

        if (!in_array($a['operator'], self::NUMERIC, true) && !in_array($b['operator'], self::NUMERIC, true)) {
            return null;
        }

        if (!$numeric($a) || !$numeric($b) || !is_numeric($a['value']) || !is_numeric($b['value'])) {
            return false;
        }

        foreach ($this->ranges($a) as $one) {
            foreach ($this->ranges($b) as $other) {
                if ($this->intersect($one, $other)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * The values a numeric condition accepts, as ranges.
     *
     * @param array<string, mixed> $c
     *   A numeric condition.
     *
     * @return array<int, array{0: float, 1: bool, 2: float, 3: bool}>
     *   Low bound, whether included, high bound, whether included.
     */
    private function ranges(array $c): array
    {
        // Numeric by the time it gets here: `rangeCompatible()` checks both sides.
        $v = is_numeric($c['value']) ? (float) $c['value'] : 0.0;
        $inf = INF;

        $range = match ($c['operator']) {
            'greater_than' => [$v, false, $inf, false],
            'greater_than_or_equal' => [$v, true, $inf, false],
            'less_than' => [-$inf, false, $v, false],
            'less_than_or_equal' => [-$inf, false, $v, true],
            default => [$v, true, $v, true],
        };

        if (!$c['negated']) {
            return [$range];
        }

        [$low, $lowIn, $high, $highIn] = $range;
        $complement = [];
        if ($low !== -$inf) {
            $complement[] = [-$inf, false, $low, !$lowIn];
        }

        if ($high !== $inf) {
            $complement[] = [$high, !$highIn, $inf, false];
        }

        return $complement;
    }

    /**
     * @param array{0: float, 1: bool, 2: float, 3: bool} $a
     * @param array{0: float, 1: bool, 2: float, 3: bool} $b
     */
    private function intersect(array $a, array $b): bool
    {
        [$low, $lowIn] = $a[0] > $b[0] || ($a[0] === $b[0] && !$a[1]) ? [$a[0], $a[1]] : [$b[0], $b[1]];
        [$high, $highIn] = $a[2] < $b[2] || ($a[2] === $b[2] && !$a[3]) ? [$a[2], $a[3]] : [$b[2], $b[3]];

        return $low < $high || ($low === $high && $lowIn && $highIn);
    }
}
