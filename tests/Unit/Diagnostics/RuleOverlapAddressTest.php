<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Diagnostics;

use Kanopi\Firewall\Diagnostics\RuleOverlap;
use Kanopi\Firewall\Plugins\IpAddress;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\HttpFoundation\Request;

/**
 * Address lists, read the way `IpAddress` reads them (#503).
 */
final class RuleOverlapAddressTest extends AbstractTestCase
{
    /**
     * @return array<string, array{0: array<int, mixed>, 1: array<int, mixed>, 2: bool, 3?: string}>
     *   Two lists, whether they overlap, and when they do, an address both match.
     */
    public static function addressProvider(): array
    {
        return [
            'one address, twice' => [['203.0.113.9'], ['203.0.113.9'], true, '203.0.113.9'],
            'two addresses' => [['203.0.113.9'], ['203.0.113.10'], false],
            'an address in a block' => [['203.0.113.9'], ['203.0.113.0/24'], true, '203.0.113.9'],
            'an address outside a block' => [['203.0.114.9'], ['203.0.113.0/24'], false],
            'nested blocks' => [['198.51.100.0/22'], ['198.51.101.128/25'], true, '198.51.101.200'],
            'adjacent blocks' => [['198.51.100.0/24'], ['198.51.101.0/24'], false],
            'host bits set on the subnet' => [['198.51.100.77/24'], ['198.51.100.200'], true, '198.51.100.200'],
            'an odd prefix' => [['10.0.0.0/9'], ['10.127.255.255'], true, '10.127.255.255'],
            'just past an odd prefix' => [['10.0.0.0/9'], ['10.128.0.0'], false],
            'everything' => [['0.0.0.0/0'], ['192.0.2.1'], true, '192.0.2.1'],
            'a range and a block' => [['192.0.2.10-192.0.2.20'], ['192.0.2.16/30'], true, '192.0.2.17'],
            'a range and a block apart' => [['192.0.2.10-192.0.2.20'], ['192.0.2.32/30'], false],
            'a range with spaces' => [['192.0.2.10 - 192.0.2.20'], ['192.0.2.20'], true, '192.0.2.20'],
            'ranges touching' => [['192.0.2.1-192.0.2.5'], ['192.0.2.5-192.0.2.9'], true, '192.0.2.5'],
            'a range backwards matches nothing' => [['192.0.2.20-192.0.2.10'], ['192.0.2.0/24'], false],
            'an IPv6 range matches nothing' => [['2001:db8::1-2001:db8::9'], ['2001:db8::/32'], false],
            'IPv6 blocks' => [['2001:db8::/32'], ['2001:db8:abcd::/48'], true, '2001:db8:abcd::1'],
            'IPv6 apart' => [['2001:db8::/32'], ['2001:db9::/32'], false],
            'IPv4 never meets IPv6' => [['0.0.0.0/0'], ['::/0'], false],
            'a prefix out of range' => [['10.0.0.0/33'], ['10.0.0.1'], false],
            'a prefix that is not a number' => [['10.0.0.0/x'], ['10.0.0.1'], false],
            'a malformed address' => [['10.0.0.300'], ['10.0.0.0/8'], false],
            'not a string' => [[42], ['0.0.0.0/0'], false],
            'two spellings of one address are two strings' => [['2001:DB8::1'], ['2001:db8::1'], false],
            'but one spelling is in a block' => [['2001:DB8::1'], ['2001:db8::/32'], true, '2001:DB8::1'],
        ];
    }

    /**
     * @param array<int, mixed> $a
     * @param array<int, mixed> $b
     */
    #[DataProvider('addressProvider')]
    public function testAddressListsOverlapAsThePluginMatchesThem(array $a, array $b, bool $expected, ?string $witness = null): void
    {
        $this->assertSame($expected, RuleOverlap::canBothMatchAddresses($a, $b));
        $this->assertSame($expected, RuleOverlap::canBothMatchAddresses($b, $a), 'Overlap is symmetric');

        if ($witness !== null) {
            // The claim is checked against the plugin itself, not only the arithmetic.
            $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $witness]);
            $this->assertTrue((new IpAddress([], $a))->evaluate($request), 'The first list matches ' . $witness);
            $this->assertTrue((new IpAddress([], $b))->evaluate($request), 'The second list matches ' . $witness);
        }
    }

    public function testAnAddressListThatMatchesNothingIsBesideNothing(): void
    {
        $this->assertFalse(RuleOverlap::canMatchBesideAddresses(['nope'], 'Kanopi\\Firewall\\Plugins\\Url', ['path:/x']));
        $this->assertTrue(RuleOverlap::canMatchBesideAddresses(['10.0.0.0/8'], 'Kanopi\\Firewall\\Plugins\\Url', ['path:/x']));
    }

    public function testARuleListTooLargeToExpandIsBesideNothing(): void
    {
        $rules = [['type' => 'AND', 'rules' => array_map(
            static fn(int $i): array => ['type' => 'OR', 'rules' => ['path:/a' . $i, 'path:/b' . $i]],
            range(1, 9)
        )]];

        $this->assertFalse(RuleOverlap::canMatchBesideAddresses(['10.0.0.0/8'], 'Kanopi\\Firewall\\Plugins\\Url', $rules));
    }
}
