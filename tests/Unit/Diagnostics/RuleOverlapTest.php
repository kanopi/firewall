<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Diagnostics;

use Kanopi\Firewall\Diagnostics\RuleOverlap;
use Kanopi\Firewall\Plugins\Url;
use Kanopi\Firewall\Plugins\UserAgent;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Whether two rule lists provably match one request (#489).
 */
final class RuleOverlapTest extends AbstractTestCase
{
    /**
     * @param array<int, mixed> $rules
     *
     * @return array<int, mixed>
     */
    private static function and(array $rules): array
    {
        return [['type' => 'AND', 'rules' => $rules]];
    }

    /**
     * @return array<string, array{0: array<int, mixed>, 1: array<int, mixed>, 2: bool}>
     *   A challenge's rules, a block's rules, and whether they overlap.
     */
    public static function overlapProvider(): array
    {
        return [
            // The cases from the issue.
            'path challenge, user-agent block' => [['path@starts_with:/search'], ['header.user-agent@contains:Lightpanda'], true],
            'the block negated into the challenge' => [
                self::and(['path@starts_with:/search', '!header.user-agent@contains:lightpanda']),
                ['header.user-agent@contains:Lightpanda'],
                false,
            ],
            'a bounded challenge beside the block' => [
                self::and(['path@starts_with:/search', 'query_count.f <= 10']),
                ['query_count.f > 10'],
                false,
            ],

            // Numbers.
            'ranges that meet' => [['query_count.f >= 5'], ['query_count.f > 10'], true],
            'ranges that touch at an included end' => [['query_count.f <= 10'], ['query_count.f >= 10'], true],
            'ranges that touch at an excluded end' => [['query_count.f < 10'], ['query_count.f >= 10'], false],
            'a negated bound' => [['!query_count.f > 10'], ['query_count.f > 20'], false],
            'not_equals beside a bound' => [['query_count.f@not_equals:0'], ['query_count.f > 10'], true],
            'equals inside a range' => [['query_count.f:12'], ['query_count.f > 10'], true],
            'equals outside a range' => [['query_count.f:3'], ['query_count.f > 10'], false],
            'a negated equals that is the whole range' => [['!query_count.f@greater_than_or_equal:0'], ['query_count.f@less_than:0'], true],
            'a number against text' => [['query_count.f > 10'], ['query_count.f@contains:1'], false],

            // Text on one variable.
            'disjoint prefixes' => [['path@starts_with:/search'], ['path@starts_with:/admin'], false],
            'nested prefixes' => [['path@starts_with:/search'], ['path@starts_with:/search/advanced'], true],
            'nested suffixes' => [['path@ends_with:.php'], ['path@ends_with:/xmlrpc.php'], true],
            'disjoint suffixes' => [['path@ends_with:.php'], ['path@ends_with:.yml'], false],
            'a prefix beside a contains is not claimed' => [['path@starts_with:/search'], ['path@contains:/.env'], false],
            'equal values' => [['method:POST'], ['method:post'], true],
            'different values' => [['method:GET'], ['method:POST'], false],
            'a value a regex accepts' => [['header.user-agent:lightpanda/1.0'], ['header.user-agent@regex:#lightpanda#i'], true],
            'a value a regex refuses' => [['header.user-agent:curl/8'], ['header.user-agent@regex:#lightpanda#i'], false],
            'a value a prefix accepts' => [['path@starts_with:/wp-'], ['path:/wp-login.php'], true],
            'a value a contains accepts' => [['header.user-agent@contains:panda'], ['header.user-agent:lightpanda/1.0'], true],
            'a value a contains refuses' => [['header.user-agent@contains:panda'], ['header.user-agent:curl/8'], false],
            'a value a suffix accepts' => [['path@ends_with:.php'], ['path:/xmlrpc.php'], true],
            'a negated suffix beside a value it refuses' => [['!path@ends_with:.php'], ['path:/robots.txt'], true],
            'two regexes are not compared' => [['header.user-agent@regex:/a/'], ['header.user-agent@regex:/b/'], false],
            'a regex beside a prefix is not compared' => [['path@regex:#^/s#'], ['path@starts_with:/search'], false],
            'identical conditions' => [['header.user-agent@regex:/a/'], ['header.user-agent@regex:/a/'], true],

            // Negations.
            'a negated regex that is the block' => [
                self::and(['path:/x', '!header.user-agent@regex:#(lightpanda|headlesschrome)#i']),
                ['header.user-agent@regex:#(lightpanda|headlesschrome)#i'],
                false,
            ],
            'a negated regex beside a different regex' => [['!header.user-agent@regex:/a/'], ['header.user-agent@regex:/b/'], false],
            'a negated contains a longer contains implies' => [['!header.user-agent@contains:panda'], ['header.user-agent@contains:lightpanda'], false],
            'a negated contains a shorter contains does not imply' => [['!header.user-agent@contains:lightpanda'], ['header.user-agent@contains:panda'], true],
            'a negated prefix a longer prefix implies' => [['!path@starts_with:/search'], ['path@starts_with:/search/x'], false],
            'a negated suffix a longer suffix implies' => [['!path@ends_with:.php'], ['path@ends_with:x.php'], false],
            'a negated contains a prefix implies' => [['!path@contains:/wp-'], ['path@starts_with:/wp-admin'], false],
            'a negated contains a suffix implies' => [['!path@contains:.ph'], ['path@ends_with:.php'], false],
            'a negated prefix beside a contains' => [['!path@starts_with:/a'], ['path@contains:/b'], true],
            'a negated equals beside a different value' => [['!method:GET'], ['method:POST'], true],
            'a negated equals beside the same value' => [['!method:GET'], ['method:GET'], false],
            'two negations' => [['!method:GET'], ['!method:POST'], true],
            'a case-sensitive test beside an insensitive one' => [
                [['variable' => 'path', 'operator' => 'equals', 'value' => '/A', 'case_sensitive' => true]],
                ['path:/a'],
                false,
            ],

            // Presence.
            'a missing header beside a test of it' => [['!header.user-agent@exists'], ['header.user-agent@contains:x'], false],
            'a missing header beside its negation' => [['!header.user-agent@exists'], ['!header.user-agent@contains:x'], true],
            'a present header beside a test of it' => [['header.user-agent@exists'], ['header.user-agent@contains:x'], true],
            'present beside missing' => [['header.user-agent@exists'], ['!header.user-agent@exists'], false],
            'missing beside missing' => [['!header.user-agent@exists'], ['!header.user-agent@exists'], true],

            // Variable names.
            'header names ignore case and underscores' => [
                self::and(['path:/x', '!header.User_Agent@contains:bot']),
                ['header.user-agent@contains:bot'],
                false,
            ],

            // Lists of values.
            'in, with no shared value' => [['method@in:GET,HEAD'], ['method:POST'], false],
            'in, with a shared value' => [['method@in:GET,POST'], ['method:POST'], true],
            'none of a list, beside one of it' => [['method@equals:GET,HEAD#none'], ['method:GET'], false],
            'none of a list, beside another value' => [['method@equals:GET,HEAD#none'], ['method:POST'], true],
            'all of a list is not modelled' => [['header.accept@contains:a,b#all'], ['header.accept:a'], false],

            // Groups.
            'an OR group' => [[['type' => 'OR', 'rules' => ['path:/a', 'path:/b']]], ['path:/b'], true],
            'an unknown group type never matches' => [[['type' => 'XOR', 'rules' => ['path:/a']]], ['path:/a'], false],
            'an unrecognised rule never matches' => [[42], ['path:/a'], false],
            'an unknown operator never matches' => [['path@sounds_like:/a'], ['path:/a'], false],
            'a negated unknown operator always matches' => [['!path@sounds_like:/a'], ['path:/a'], true],
            'a list beside an empty list' => [['path:/a'], [], false],
        ];
    }

    /**
     * @param array<int, mixed> $challenge
     * @param array<int, mixed> $block
     */
    #[DataProvider('overlapProvider')]
    public function testOverlap(array $challenge, array $block, bool $expected): void
    {
        $this->assertSame($expected, RuleOverlap::canBothMatch(Url::class, $challenge, Url::class, $block));
        $this->assertSame($expected, RuleOverlap::canBothMatch(Url::class, $block, Url::class, $challenge), 'Not symmetric');
    }

    /**
     * A plugin's own variable is its own: the same name elsewhere is a different thing.
     */
    public function testAPluginsOwnVariablesAreKeptApartByClass(): void
    {
        $this->assertTrue(RuleOverlap::canBothMatch(UserAgent::class, ['bot:true'], Url::class, ['!bot:true']));
        $this->assertFalse(RuleOverlap::canBothMatch(UserAgent::class, ['bot:true'], UserAgent::class, ['!bot:true']));
    }

    /**
     * Past the expansion limit, a list counts as unknown, never as overlapping.
     */
    public function testAListTooLargeToExpandIsUnknown(): void
    {
        $wide = ['type' => 'OR', 'rules' => array_map(static fn(int $i): string => 'query.a' . $i . ':x', range(1, 20))];
        $product = [['type' => 'AND', 'rules' => [$wide, $wide]]];

        $this->assertFalse(RuleOverlap::canBothMatch(Url::class, $product, Url::class, ['path:/a']));
        $this->assertFalse(RuleOverlap::canBothMatch(
            Url::class,
            array_map(static fn(int $i): string => 'query.a' . $i . ':x', range(1, 300)),
            Url::class,
            ['path:/a']
        ));
        $this->assertFalse(RuleOverlap::canBothMatch(Url::class, [['type' => 'AND', 'rules' => [$product[0]]]], Url::class, ['path:/a']));
    }
}
