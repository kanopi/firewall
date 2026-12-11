<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Utility;

use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\Config;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * A retired file still loads, as nothing, and says so (#500).
 *
 * A shipped preset cannot be deleted: an include naming a missing file discards the whole
 * including file, rules, storage and `require_config` with it.
 */
class ConfigRetiredFileTest extends AbstractTestCase
{
    private const URL = 'Kanopi\\Firewall\\Plugins\\Url';

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/fw-config-retired-' . uniqid();
        mkdir($this->dir, 0700, true);
        Config::clearLoadErrors();
    }

    protected function tearDown(): void
    {
        foreach (glob($this->dir . '/*') ?: [] as $file) {
            @unlink($file);
        }

        @rmdir($this->dir);
        Config::clearLoadErrors();
        parent::tearDown();
    }

    private function write(string $name, string $yaml): string
    {
        $path = $this->dir . '/' . $name;
        file_put_contents($path, $yaml);

        return $path;
    }

    private function presetsDir(): string
    {
        return dirname(__DIR__, 3) . '/presets';
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function noticeProvider(): array
    {
        return [
            'its own words' => ["retired: 'Use the other one.'\n", 'Use the other one.'],
            'an empty notice' => ["retired: ''\n", 'Remove the include.'],
            'a notice that is not a string' => ["retired: true\n", 'Remove the include.'],
        ];
    }

    #[DataProvider('noticeProvider')]
    public function testARetiredFileLoadsAsNothingAndWarns(string $yaml, string $advice): void
    {
        $file = $this->write('old.yml', $yaml . "logger: []\n");

        $this->assertSame(['logger' => []], Config::loadFile($file), 'Only the retired key is taken out');
        $this->assertSame([], Config::getLoadErrors());
        $this->assertSame([[
            'file' => realpath($file),
            'message' => 'This file is retired and no longer configures anything. ' . $advice,
        ]], Config::getLoadWarnings());
    }

    public function testAFileThatIsNotRetiredIsUntouched(): void
    {
        $file = $this->write('live.yml', "global:\n  mode: block\n");

        $this->assertSame(['global' => ['mode' => 'block']], Config::loadFile($file));
        $this->assertSame([], Config::getLoadWarnings());
    }

    /**
     * The include keeps the site's own configuration, where a deleted file would lose it.
     */
    public function testTheIncludingFileKeepsEverythingElse(): void
    {
        $site = $this->write('site.yml', <<<YAML
global:
  require_config: true
configs:
  - "{$this->presetsDir()}/logging-pantheon.yml"
plugins:
  - plugin: "Kanopi\\\\Firewall\\\\Plugins\\\\Url"
    response: block
    metadata: {name: mine}
    config: ['path@starts_with:/wp-login.php']
YAML);

        $config = Config::load([$site]);

        $this->assertSame([], Config::getLoadErrors());
        $this->assertTrue($config['global']['require_config']);
        $this->assertSame(self::URL, $config['plugins'][0]['plugin']);
        $this->assertArrayNotHasKey('logger', $config, 'The retired preset configures no logger');
        $this->assertArrayNotHasKey('retired', $config);
        $this->assertCount(1, Config::getLoadWarnings());
        $this->assertSame(realpath($this->presetsDir() . '/logging-pantheon.yml'), Config::getLoadWarnings()[0]['file'], 'The warning names the retired file, not the one including it');
    }

    /**
     * And the firewall starts on it, even with `require_config`, which only errors refuse.
     */
    public function testTheFirewallStartsWithTheRetiredPresetIncluded(): void
    {
        $site = $this->write('site.yml', <<<YAML
global:
  require_config: true
configs:
  - "{$this->presetsDir()}/logging-pantheon.yml"
YAML);

        $this->assertInstanceOf(Firewall::class, Firewall::create([$site]));
    }
}
