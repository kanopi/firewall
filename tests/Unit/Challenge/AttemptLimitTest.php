<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Challenge;

use Kanopi\Firewall\Challenge\AttemptLimitedSolutionInterface;
use Kanopi\Firewall\Challenge\ChallengeProviderInterface;
use Kanopi\Firewall\Firewall;
use Kanopi\Firewall\Plugins\PluginManager;
use Kanopi\Firewall\Storage\InMemoryStorage;
use Kanopi\Firewall\Storage\StorageInterface;
use Kanopi\Firewall\Tests\Storage\NonQueryableStorage;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Symfony\Component\HttpFoundation\Request;

/**
 * A guessable challenge takes a fixed number of answers (#511).
 *
 * `Firewall::claimSolutionAttempt()` is driven directly, as `ReplayRaceTest`
 * drives the replay guard, so each storage shape can be tried without a
 * provider whose answers have to be solved.
 */
final class AttemptLimitTest extends AbstractTestCase
{
    /**
     * A provider taking `$max` answers per challenge, all for one challenge.
     *
     * @param array{id: string, expires: int}|null $receipt
     */
    private function provider(int $max = 3, ?array $receipt = ['id' => 'one-challenge', 'expires' => 0]): ChallengeProviderInterface&AttemptLimitedSolutionInterface
    {
        if ($receipt !== null && $receipt['expires'] === 0) {
            $receipt['expires'] = time() + 300;
        }

        return new class ($max, $receipt) implements ChallengeProviderInterface, AttemptLimitedSolutionInterface {
            /**
             * @param array{id: string, expires: int}|null $receipt
             */
            public function __construct(private readonly int $max, private readonly ?array $receipt)
            {
            }

            public function getName(): string
            {
                return 'guessable';
            }

            public function renderInterstitial(Request $request, array $context): string
            {
                return '';
            }

            public function verifySolution(Request $request): bool
            {
                return false;
            }

            public function getAttemptReceipt(Request $request): ?array
            {
                return $this->receipt;
            }

            public function getMaxAttempts(): int
            {
                return $this->max;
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

        return $firewall;
    }

    private function claim(Firewall $firewall, ChallengeProviderInterface $provider): bool
    {
        $request = Request::create('/_firewall/challenge', 'POST', [], [], [], ['REMOTE_ADDR' => '198.51.100.7']);

        return (bool) (new \ReflectionMethod(Firewall::class, 'claimSolutionAttempt'))->invoke($firewall, $request, $provider);
    }

    /**
     * @return array<int, bool>
     */
    private function claims(Firewall $firewall, ChallengeProviderInterface $provider, int $count): array
    {
        $results = [];
        for ($i = 0; $i < $count; ++$i) {
            $results[] = $this->claim($firewall, $provider);
        }

        return $results;
    }

    public function testTheAnswerAfterTheCapIsRefused(): void
    {
        $firewall = $this->firewall(new InMemoryStorage());

        $this->assertSame([true, true, true, false, false], $this->claims($firewall, $this->provider(), 5));
    }

    public function testTheCapIsTheProvidersOwn(): void
    {
        $firewall = $this->firewall(new InMemoryStorage());

        $this->assertSame([true, false], $this->claims($firewall, $this->provider(1), 2));
    }

    public function testEachChallengeIsCountedSeparately(): void
    {
        $firewall = $this->firewall(new InMemoryStorage());
        $first = $this->provider(1, ['id' => 'first', 'expires' => time() + 300]);
        $second = $this->provider(1, ['id' => 'second', 'expires' => time() + 300]);

        $this->assertTrue($this->claim($firewall, $first));
        $this->assertTrue($this->claim($firewall, $second));
        $this->assertFalse($this->claim($firewall, $first));
    }

    /**
     * Guesses posted together are capped too.
     *
     * Every read misses, as it would for requests that all arrive before any
     * of them writes. Slots are claimed with `add()`, so the cap still holds.
     */
    public function testABurstOfGuessesThatAllReadNothingIsStillCapped(): void
    {
        $storage = new class extends InMemoryStorage {
            public function get(string $key, mixed $default = null): mixed
            {
                return $default;
            }

            public function exists(string $key): bool
            {
                return false;
            }
        };

        $firewall = $this->firewall($storage);

        $this->assertSame([true, true, true, false], $this->claims($firewall, $this->provider(), 4));
    }

    public function testAStorageWithoutAtomicAddStillCapsSequentialGuesses(): void
    {
        $firewall = $this->firewall(new NonQueryableStorage());

        $this->assertSame([true, true, true, false], $this->claims($firewall, $this->provider(), 4));
    }

    /**
     * NULL from `add()` is "unknown": fall back to looking, as the replay guard does.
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

        $this->assertSame([true, true, true, false], $this->claims($firewall, $this->provider(), 4));
    }

    public function testAChallengeThatCannotPassIsNotCounted(): void
    {
        $storage = new class extends InMemoryStorage {
            public int $writes = 0;

            public function add(string $key, array $value, int $expire = 0): ?bool
            {
                ++$this->writes;

                return parent::add($key, $value, $expire);
            }
        };
        $firewall = $this->firewall($storage);

        $this->assertSame([true, true, true, true], $this->claims($firewall, $this->provider(1, null), 4));
        $this->assertSame(0, $storage->writes, 'A challenge no answer can pass wrote a counter.');
    }

    public function testAProviderWithoutACapIsNotCounted(): void
    {
        $firewall = $this->firewall(new InMemoryStorage());
        $provider = $this->createStub(ChallengeProviderInterface::class);

        $this->assertSame([true, true, true, true], $this->claims($firewall, $provider, 4));
    }
}
