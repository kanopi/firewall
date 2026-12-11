<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Presets;

use Kanopi\Firewall\Exception\FirewallBlockedException;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Plugins\Url;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\Config;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;

/**
 * The headless-browser preset against real user-agent strings (#491).
 */
class HeadlessBrowserPresetTest extends AbstractTestCase
{
    private static function presetPath(): string
    {
        return dirname(__DIR__, 3) . '/presets/headless-browsers.yml';
    }

    private function plugin(): Url
    {
        $config = Config::loadFile(self::presetPath());

        $this->assertSame([], Config::getLoadErrors(), 'The preset itself must load cleanly.');

        return new Url($config['plugins'][0]['metadata'] ?? [], $config['plugins'][0]['config'] ?? []);
    }

    private function request(string $userAgent, string $ip = '203.0.113.9'): Request
    {
        return Request::create('/search?q=x', 'GET', [], [], [], [
            'REMOTE_ADDR' => $ip,
            'HTTP_USER_AGENT' => $userAgent,
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();
        Config::clearLoadErrors();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function headlessProvider(): array
    {
        return [
            'Lightpanda' => ['Lightpanda/1.0'],
            'Lightpanda, lower case' => ['lightpanda/0.2'],
            'HeadlessChrome' => ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.6099.109 Safari/537.36'],
            'PhantomJS' => ['Mozilla/5.0 (Unknown; Linux x86_64) AppleWebKit/538.1 (KHTML, like Gecko) PhantomJS/2.1.1 Safari/538.1'],
        ];
    }

    #[DataProvider('headlessProvider')]
    public function testHeadlessBrowsersThatNameThemselvesMatch(string $userAgent): void
    {
        $this->assertTrue($this->plugin()->evaluate($this->request($userAgent)), $userAgent);
    }

    /**
     * Browsers, crawlers, and the HTTP libraries the preset leaves to each site.
     *
     * @return array<string, array{string}>
     */
    public static function notHeadlessProvider(): array
    {
        return [
            'Chrome' => ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'],
            'Firefox' => ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14.2; rv:121.0) Gecko/20100101 Firefox/121.0'],
            'Googlebot' => ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'],
            'curl' => ['curl/8.5.0'],
            'python-requests' => ['python-requests/2.31.0'],
            'Go-http-client' => ['Go-http-client/2.0'],
            'no user agent' => [''],
        ];
    }

    #[DataProvider('notHeadlessProvider')]
    public function testEverythingElseIsLeftAlone(string $userAgent): void
    {
        $this->assertFalse($this->plugin()->evaluate($this->request($userAgent)), $userAgent);
    }

    /**
     * Refused, and nothing written: traffic spread one request per address makes a ban a
     * storage row per address that never returns.
     */
    public function testAMatchIsRefusedWithoutBanningTheAddress(): void
    {
        $firewall = Firewall::create([
            ['global' => ['mode' => 'exception'], 'storage' => ['type' => 'Kanopi\\Firewall\\Storage\\InMemoryStorage']],
            self::presetPath(),
        ]);
        $this->assertSame([], Config::getLoadErrors());

        $request = $this->request('Lightpanda/1.0');

        try {
            $firewall->evaluate($request);
            $this->fail('Expected the preset to refuse a Lightpanda request.');
        } catch (FirewallBlockedException) {
            $this->addToAssertionCount(1);
        }

        $storage = (new \ReflectionProperty($firewall, 'storage'))->getValue($firewall);
        $this->assertFalse($storage->isBlocked($storage->getKey($request)), 'The address must not be banned.');

        // The same address, as an ordinary browser, is let through.
        $firewall->evaluate($this->request('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'));
    }
}
