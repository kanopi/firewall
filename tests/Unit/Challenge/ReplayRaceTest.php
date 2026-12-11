<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Challenge;

use Kanopi\Firewall\Challenge\ChallengeProviderInterface;
use Kanopi\Firewall\Challenge\SingleUseSolutionInterface;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Plugins\PluginManager;
use Kanopi\Firewall\Storage\InMemoryStorage;
use Kanopi\Firewall\Storage\StorageInterface;
use Kanopi\Firewall\Tests\Storage\NonQueryableStorage;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * One solved challenge posted twice at once passes once (#486).
 *
 * The replay guard read the store and then wrote it, so two posts of one
 * solution arriving together both read "not spent" and both passed. The race
 * is made deterministic with a store whose reads never see the other
 * request's write, which is what the slower of two concurrent requests saw.
 */
final class ReplayRaceTest extends AbstractTestCase
{
    private function provider(): ChallengeProviderInterface&SingleUseSolutionInterface
    {
        return new class implements ChallengeProviderInterface, SingleUseSolutionInterface {
            public function getName(): string
            {
                return 'single-use';
            }

            public function renderInterstitial(Request $request, array $context): string
            {
                return '';
            }

            public function verifySolution(Request $request): bool
            {
                return true;
            }

            public function getSolutionReceipt(Request $request): ?array
            {
                return ['id' => 'one-solution', 'expires' => time() + 300];
            }
        };
    }

    private function firewall(StorageInterface $storage): Firewall
    {
        $ref = new \ReflectionClass(Firewall::class);
        $firewall = $ref->newInstanceWithoutConstructor();
        $constructor = $ref->getConstructor();
        $this->assertNotNull($constructor);
        $constructor->invoke(
            $firewall,
            $storage,
            PluginManager::createFromPluginsArray([]),
            PluginManager::createFromPluginsArray([]),
            PluginManager::createFromPluginsArray([]),
            ['mode' => 'exception']
        );

        (new \ReflectionProperty(Firewall::class, 'challengeProvider'))->setValue($firewall, $this->provider());

        return $firewall;
    }

    private function consume(Firewall $firewall, string $ip = '198.51.100.7'): bool
    {
        $request = Request::create('/_firewall/challenge', 'POST', [], [], [], ['REMOTE_ADDR' => $ip]);

        return (bool) (new \ReflectionMethod(Firewall::class, 'consumeSingleUseSolution'))->invoke($firewall, $request);
    }

    /**
     * Both posts read "not spent"; the atomic add still lets only one through.
     */
    public function testTwoPostsThatBothReadNotSpentPassOnce(): void
    {
        $storage = new class extends InMemoryStorage {
            public function get(string $key, mixed $default = null): mixed
            {
                // Neither request has seen the other's write yet.
                return $default;
            }
        };

        $firewall = $this->firewall($storage);

        $this->assertTrue($this->consume($firewall));
        $this->assertFalse($this->consume($firewall), 'The second post of one solution passed.');
    }

    /**
     * Sequential replays are refused, as they always were.
     */
    public function testASpentSolutionIsRefused(): void
    {
        $firewall = $this->firewall(new InMemoryStorage());

        $this->assertTrue($this->consume($firewall));
        $this->assertFalse($this->consume($firewall));
    }

    /**
     * A storage written against `StorageInterface` alone keeps the guard it had.
     */
    public function testAStorageWithoutAtomicAddStillRefusesASequentialReplay(): void
    {
        $firewall = $this->firewall(new NonQueryableStorage());

        $this->assertTrue($this->consume($firewall));
        $this->assertFalse($this->consume($firewall));
    }

    /**
     * A store that cannot be asked does not lock every solver out.
     *
     * NULL from `add()` is "unknown", not "spent". The guard falls back to the
     * read and write it always made, so a solver passes during an outage, as it
     * did before.
     */
    public function testAStoreThatCannotBeAskedFallsBackRatherThanRefusing(): void
    {
        $storage = new class extends InMemoryStorage {
            public function add(string $key, array $value, int $expire = 0): ?bool
            {
                return null;
            }
        };

        $firewall = $this->firewall($storage);

        $this->assertTrue($this->consume($firewall));
        $this->assertFalse($this->consume($firewall), 'The fallback still records what it let through.');
    }
}
