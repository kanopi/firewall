<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Utility;

use Kanopi\Firewall\Exception\ConfigurationException;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\Config;
use Kanopi\Firewall\Utility\ConfigLoader;

/**
 * A missing include costs only that include.
 *
 * It used to fail the including file, which discarded the site's own rules, its storage and
 * its `require_config` with it: the firewall started on its defaults, and the setting that
 * should have refused to start was in the file thrown away.
 */
class ConfigMissingIncludeTest extends AbstractTestCase
{
    private const URL = 'Kanopi\\Firewall\\Plugins\\Url';

    private string $dir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->dir = sys_get_temp_dir() . '/fw-config-missing-include-' . uniqid();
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

    private function site(string $include, bool $requireConfig): string
    {
        $require = $requireConfig ? "global:\n  require_config: true\n" : '';

        return $this->write('site.yml', <<<YAML
{$require}configs:
  - "{$include}"
plugins:
  - plugin: "Kanopi\\\\Firewall\\\\Plugins\\\\Url"
    response: block
    metadata: {name: mine}
    config: ['path@starts_with:/wp-login.php']
YAML);
    }

    public function testAMissingIncludeKeepsTheIncludingFileAndIsAnError(): void
    {
        $missing = $this->dir . '/gone.yml';
        $site = $this->site($missing, true);

        $config = Config::load([$site]);

        $this->assertTrue($config['global']['require_config'], 'The including file still loads');
        $this->assertSame(self::URL, $config['plugins'][0]['plugin']);

        $errors = Config::getLoadErrors();
        $this->assertCount(1, $errors);
        $this->assertSame($missing, $errors[0]['file'], 'The error names the missing file, not the one including it');
        $this->assertStringContainsString('Config not found: ' . $missing, $errors[0]['message']);
        $this->assertStringContainsString('Included from ' . realpath($site), $errors[0]['message']);
    }

    /**
     * A direct `ConfigLoader::load()` buffers its errors, and nobody drains them. Clearing
     * must drop them too, or the next `Config::load()` reports another file's problem.
     */
    public function testClearingDropsErrorsADirectLoaderCallLeftBehind(): void
    {
        $site = $this->site($this->dir . '/gone.yml', false);
        ConfigLoader::load($site);

        Config::clearLoadErrors();
        Config::load([$site]);

        $this->assertCount(1, Config::getLoadErrors());
    }

    /**
     * `require_config` is in the including file, so it now survives to refuse.
     */
    public function testRequireConfigRefusesToStartOnAMissingInclude(): void
    {
        $site = $this->site($this->dir . '/gone.yml', true);

        $this->expectException(ConfigurationException::class);
        Firewall::create([$site]);
    }

    /**
     * Without it, the firewall starts on the site's own rules rather than on nothing.
     */
    public function testWithoutRequireConfigTheSitesOwnRulesStillRun(): void
    {
        $site = $this->site($this->dir . '/gone.yml', false);

        $this->assertInstanceOf(Firewall::class, Firewall::create([$site]));
        $this->assertCount(1, Config::getLoadErrors());
    }

    /**
     * A glob that matches nothing yet (`sites/*.yml` before the first site) is not a mistake.
     */
    public function testAGlobMatchingNothingIsSilent(): void
    {
        $site = $this->site($this->dir . '/sites-*.yml', true);

        $config = Config::load([$site]);

        $this->assertSame([], Config::getLoadErrors());
        $this->assertTrue($config['global']['require_config']);
        $this->assertInstanceOf(Firewall::class, Firewall::create([$site]));
    }

    /**
     * `glob()` reads `[` as a character class, so it cannot find a file with one in its
     * name. One that exists is loaded as written.
     */
    public function testAnExistingFileGlobCannotFindIsLoadedAsWritten(): void
    {
        $odd = $this->write('odd[1].yml', "global:\n  mode: block\n");
        $site = $this->site($odd, false);

        $config = Config::load([$site]);

        $this->assertSame([], Config::getLoadErrors());
        $this->assertSame('block', $config['global']['mode']);
    }
}
