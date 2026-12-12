<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Diagnostics;

use Kanopi\Firewall\Diagnostics\ConfigLinter;
use Kanopi\Firewall\Diagnostics\Diagnosis;
use Kanopi\Firewall\Plugins\IpAddress;
use Kanopi\Firewall\Source\SourceCache;
use Kanopi\Firewall\Source\SourceDefinition;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\Config;

/**
 * Rules loaded from `metadata.sources` take part in the served-instead-of-block check (#502).
 */
final class ConfigLinterSourceOverlapTest extends AbstractTestCase
{
    private const URL = 'Kanopi\\Firewall\\Plugins\\Url';

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/fw-lint-sources-' . uniqid();
        mkdir($this->dir, 0700, true);
        Config::clearLoadErrors();
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            @unlink($file);
        }

        @rmdir($this->dir);
        parent::tearDown();
    }

    /**
     * @param array<int, array<string, mixed>|string> $configs
     *
     * @return array<int, string>
     */
    private function overlaps(array $configs): array
    {
        $findings = (new ConfigLinter(array_merge(
            [['global' => ['mode' => 'block'], 'challenge' => ['provider' => 'altcha', 'secret' => str_repeat('k', 40)]]],
            $configs
        )))->run();

        return array_values(array_map(
            static fn(Diagnosis $d): string => $d->title,
            array_filter($findings, static fn(Diagnosis $d): bool => str_contains($d->title, 'is served instead of block'))
        ));
    }

    /**
     * @param array<int, mixed> $config
     * @param array<string, mixed> $metadata
     *
     * @return array<string, mixed>
     */
    private function rule(string $name, string $response, array $config, array $metadata = [], string $plugin = self::URL): array
    {
        return [
            'plugin' => $plugin,
            'response' => $response,
            'enable' => true,
            'metadata' => ['name' => $name] + $metadata,
            'config' => $config,
        ];
    }

    private function list(string $name, string $contents): string
    {
        $path = $this->dir . '/' . $name;
        file_put_contents($path, $contents);

        return $path;
    }

    /**
     * @return array<string, mixed>
     */
    private function source(string $upstream, ?string $template = 'header.user-agent@contains:{value}'): array
    {
        return array_filter(['upstream' => $upstream, 'template' => $template]);
    }

    /**
     * The case in the issue: the two shipped AI-crawler presets read one list.
     *
     * Named by the presets' own rule names since #512; before, both were "Url".
     */
    public function testTheShippedCrawlerPresetsTogetherAreReported(): void
    {
        $presets = dirname(__DIR__, 3) . '/presets';

        $this->assertSame(
            ['Challenge rule "ai-crawlers-challenge" is served instead of block rule "ai-crawlers" for requests matching both'],
            $this->overlaps([$presets . '/ai-crawlers.yml', $presets . '/ai-crawlers-challenge.yml'])
        );
    }

    public function testALocalSourceIsReadAndTheSuggestedFixIsQuiet(): void
    {
        $list = $this->list('headless.txt', "# headless browsers\nLightpanda\nHeadlessChrome\n");
        $block = $this->rule('headless', 'block', [], ['sources' => [$this->source($list)]]);

        $this->assertSame(
            ['Challenge rule "search" is served instead of block rule "headless" for requests matching both'],
            $this->overlaps([['plugins' => [$this->rule('search', 'challenge', ['path@starts_with:/search']), $block]]])
        );

        $this->assertSame([], $this->overlaps([['plugins' => [
            $this->rule('search', 'challenge', [['type' => 'AND', 'rules' => [
                'path@starts_with:/search',
                '!header.user-agent@contains:Lightpanda',
                '!header.user-agent@contains:HeadlessChrome',
            ]]]),
            $block,
        ]]]));
    }

    /**
     * Inline rules still count beside a source's, and a source's entries come first.
     */
    public function testInlineRulesAndSourceEntriesAreBothRead(): void
    {
        $list = $this->list('admin.txt', "/admin\n");

        $this->assertCount(1, $this->overlaps([['plugins' => [
            $this->rule('admin-challenge', 'challenge', ['path@starts_with:/admin/reports']),
            $this->rule('paths', 'block', ['path@starts_with:/nothing-here'], ['sources' => [$this->source($list, 'path@starts_with:{value}')]]),
        ]]]));

        $this->assertCount(1, $this->overlaps([['plugins' => [
            $this->rule('admin-challenge', 'challenge', [], ['sources' => [$this->source($list, 'path@starts_with:{value}')]]),
            $this->rule('ua', 'block', ['header.user-agent@contains:curl']),
        ]]]));
    }

    /**
     * Address lists from a source count too.
     */
    public function testAnAddressListFromASourceIsRead(): void
    {
        $list = $this->list('bad.txt', "198.51.101.0/24\n");

        $this->assertCount(1, $this->overlaps([['plugins' => [
            $this->rule('hosting', 'challenge', ['198.51.100.0/22'], [], IpAddress::class),
            $this->rule('bad', 'block', [], ['sources' => [['upstream' => $list]]], IpAddress::class),
        ]]]));
    }

    /**
     * A remote source is read from the cache, never fetched.
     */
    public function testARemoteSourceIsReadFromTheCacheOnly(): void
    {
        $url = 'https://example.invalid/fw-lint-' . uniqid() . '.txt';
        $declaration = $this->source($url);
        $plugins = [['plugins' => [
            $this->rule('search', 'challenge', ['path@starts_with:/search']),
            $this->rule('headless', 'block', [], ['sources' => [$declaration]]),
        ]]];

        $this->assertSame([], $this->overlaps($plugins), 'Never fetched, so nothing to compare');

        $sourceCache = new SourceCache();
        $definition = SourceDefinition::fromArray($declaration);
        $sourceCache->store($definition, ['header.user-agent@contains:Lightpanda'], ['body_hash' => 'x']);

        try {
            $this->assertCount(1, $this->overlaps($plugins), 'Cached, so compared');
        } finally {
            $sourceCache->forget($definition);
        }
    }

    /**
     * A source the linter cannot read contributes nothing, and nothing fails.
     */
    public function testAnUnreadableSourceContributesNothing(): void
    {
        $challenge = $this->rule('search', 'challenge', ['path@starts_with:/search']);

        foreach ([
            'a missing file' => [$this->source($this->dir . '/missing.txt')],
            'a malformed declaration' => [['template' => 'header.user-agent@contains:{value}']],
            'a declaration that is not a map' => [42],
        ] as $label => $sources) {
            $this->assertSame([], $this->overlaps([['plugins' => [
                $challenge,
                $this->rule('headless', 'block', [], ['sources' => $sources]),
            ]]]), $label);
        }
    }
}
