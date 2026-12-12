<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Unit\Storage;

use Doctrine\DBAL\Driver\PDO\Exception as PdoDriverException;
use Doctrine\DBAL\Exception\DeadlockException;
use Kanopi\Firewall\Logging\LoggingFactory;
use Kanopi\Firewall\Storage\AtomicAddInterface;
use Kanopi\Firewall\Storage\DatabaseStorage;
use Kanopi\Firewall\Storage\FileStorage;
use Kanopi\Firewall\Storage\InMemoryStorage;
use Kanopi\Firewall\Storage\SharedStorage;
use Kanopi\Firewall\Storage\StorageInterface;
use Kanopi\Firewall\Tests\Logging\TestLogHandler;
use Kanopi\Firewall\Tests\Storage\NonQueryableStorage;
use Kanopi\Firewall\Tests\Unit\AbstractTestCase;
use Kanopi\Firewall\Utility\DegradedBackends;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Two writers for one key at the same moment (#486).
 *
 * Both races are made deterministic without concurrency: a write is forced
 * past the existence check, as the slower of two concurrent requests would be,
 * or the same atomic add is simply asked twice.
 */
final class StorageRaceTest extends AbstractTestCase
{
    /**
     * @var array<int, string>
     */
    private array $paths = [];

    protected function setUp(): void
    {
        parent::setUp();

        LoggingFactory::setLogger(LoggingFactory::create([
            ['class' => TestLogHandler::class],
        ]));
        DegradedBackends::reset();
    }

    protected function tearDown(): void
    {
        foreach ($this->paths as $path) {
            foreach (glob($path . '*') ?: [] as $file) {
                @unlink($file);
            }
        }

        DegradedBackends::reset();

        parent::tearDown();
    }

    private function path(string $suffix): string
    {
        $path = sys_get_temp_dir() . '/fw-race-' . bin2hex(random_bytes(6)) . $suffix;
        $this->paths[] = $path;

        return $path;
    }

    private function logged(): TestLogHandler
    {
        $handler = LoggingFactory::logger()->getHandlers()[0] ?? null;
        $this->assertInstanceOf(TestLogHandler::class, $handler);

        return $handler;
    }

    /**
     * Messages logged at error or above.
     *
     * @return array<int, string>
     */
    private function errors(): array
    {
        return array_values(array_map(
            static fn($record): string => $record->message,
            array_filter(
                $this->logged()->records,
                static fn($record): bool => $record->level->value >= \Monolog\Level::Error->value
            )
        ));
    }

    private function database(): DatabaseStorage
    {
        return new DatabaseStorage(['connection' => ['driver' => 'pdo_sqlite', 'path' => $this->path('.sqlite')]]);
    }

    /**
     * A database storage that never sees the row the other request wrote.
     *
     * `exists()` answering FALSE is exactly what the slower of two concurrent
     * blocks saw: the faster one had not inserted yet when it asked.
     */
    private function racingDatabase(): DatabaseStorage
    {
        return new class (['connection' => ['driver' => 'pdo_sqlite', 'path' => $this->path('.sqlite')]]) extends DatabaseStorage {
            public bool $racing = true;

            public function exists(string $key): bool
            {
                return !$this->racing && parent::exists($key);
            }
        };
    }

    /**
     * @return array<string, mixed>
     */
    private function block(): array
    {
        return ['request' => ['uri' => '/'], 'timestamp' => time(), 'plugin' => 'scanner', 'event_id' => 'e1'];
    }

    /**
     * The losing block is an update, not an error (#486).
     *
     * It used to fail on the duplicate key, log "Failed to set value in database
     * storage" at error, return FALSE so the firewall logged "Failed to block IP",
     * and skip the offense, so escalation saw one fewer than there were.
     */
    public function testTheSecondOfTwoConcurrentBlocksSucceedsQuietly(): void
    {
        $storage = $this->racingDatabase();

        $this->assertTrue($storage->set('203.0.113.9', $this->block(), 60));
        $this->assertTrue($storage->set('203.0.113.9', $this->block(), 60), 'The block that lost the race failed.');

        $this->assertSame([], $this->errors());
        $this->assertSame(2, $storage->countOffenses('203.0.113.9'), 'Both requests were blocked; both are offenses.');
        $storage->racing = false;
        $this->assertNotFalse($storage->isBlocked('203.0.113.9'));
    }

    /**
     * Every built-in backend that can run here, freshly made.
     *
     * @return array<string, array{0: callable(self): AtomicAddInterface&StorageInterface}>
     */
    public static function backendProvider(): array
    {
        return [
            'memory' => [static fn(self $test): InMemoryStorage => new InMemoryStorage()],
            'file' => [static fn(self $test): FileStorage => new FileStorage([
                'storage_file' => $test->path('.data'),
                'offense_file' => $test->path('.offenses'),
            ])],
            'database' => [static fn(self $test): DatabaseStorage => $test->database()],
            'shared' => [static fn(self $test): SharedStorage => new SharedStorage([
                'shared' => new InMemoryStorage(),
                'local' => new InMemoryStorage(),
            ])],
        ];
    }

    /**
     * Of two adds for one key, exactly one wins, and the winner's value stays.
     *
     * @param callable(self): (AtomicAddInterface&StorageInterface) $make
     */
    #[DataProvider('backendProvider')]
    public function testOnlyTheFirstAddForAKeyWins(callable $make): void
    {
        $storage = $make($this);

        $this->assertTrue($storage->add('fw_challenge_solution:abc', ['client' => 'first'], 60));
        $this->assertFalse($storage->add('fw_challenge_solution:abc', ['client' => 'second'], 60));

        $held = $storage->get('fw_challenge_solution:abc');
        $this->assertIsArray($held);
        $this->assertSame('first', $held['client']);
        $this->assertSame([], $this->errors());
    }

    /**
     * A key that never expires is never free.
     *
     * @param callable(self): (AtomicAddInterface&StorageInterface) $make
     */
    #[DataProvider('backendProvider')]
    public function testAPermanentKeyIsNeverTakenOver(callable $make): void
    {
        $storage = $make($this);

        $this->assertTrue($storage->add('k', ['n' => 1], 0));
        $this->assertFalse($storage->add('k', ['n' => 2], 0));
    }

    /**
     * Adding is not blocking: no offense is recorded for what it writes.
     *
     * `set()` counted a consumed challenge solution as an offense on every backend
     * but the database, filing a record under a hash rather than an address.
     *
     * @param callable(self): (AtomicAddInterface&StorageInterface) $make
     */
    #[DataProvider('backendProvider')]
    public function testAnAddIsNotAnOffense(callable $make): void
    {
        $storage = $make($this);

        $storage->add('fw_challenge_solution:abc', ['client' => 'c'], 60);

        $this->assertSame(0, $storage->countOffenses('fw_challenge_solution:abc'));
    }

    /**
     * An entry past its lifetime that nobody has removed yet is free.
     */
    public function testAnExpiredEntryInMemoryIsTakenOver(): void
    {
        $storage = new InMemoryStorage();
        $this->assertTrue($storage->add('k', ['n' => 1], 60));

        $store = new \ReflectionProperty(InMemoryStorage::class, 'store');
        $held = $store->getValue($storage);
        $held['k']['expire'] = time() - 1;
        $store->setValue($storage, $held);

        $this->assertTrue($storage->add('k', ['n' => 2], 60));
        $this->assertSame(['n' => 2], $storage->get('k'));
    }

    /**
     * The database takes over an expired row, and only an expired one.
     */
    public function testAnExpiredRowInTheDatabaseIsTakenOver(): void
    {
        $storage = $this->database();
        $this->assertTrue($storage->add('k', ['client' => 'old'], 60));

        $connection = (new \ReflectionProperty(DatabaseStorage::class, 'connection'))->getValue($storage);
        $connection->executeStatement('UPDATE firewall_storage SET expire = ? WHERE remote_address = ?', [time() - 1, 'k']);

        $this->assertTrue($storage->add('k', ['client' => 'new'], 60));
        $this->assertFalse($storage->add('k', ['client' => 'later'], 60));
    }

    /**
     * A file add is seen by every process on the host, not just this one.
     */
    public function testAFileAddIsSeenByAnotherInstance(): void
    {
        $config = ['storage_file' => $this->path('.data'), 'offense_file' => $this->path('.offenses')];

        $this->assertTrue((new FileStorage($config))->add('k', ['n' => 1], 60));
        $this->assertFalse((new FileStorage($config))->add('k', ['n' => 2], 60));
    }

    /**
     * A database whose claim loses a deadlock this many times, then behaves.
     */
    private function deadlockingDatabase(int $deadlocks): DatabaseStorage
    {
        return new class ($deadlocks, ['connection' => ['driver' => 'pdo_sqlite', 'path' => $this->path('.sqlite')]]) extends DatabaseStorage {
            /**
             * @param array<string, mixed> $config
             */
            public function __construct(public int $deadlocks, array $config)
            {
                parent::__construct($config);
            }

            protected function claim(string $key, array $data): bool
            {
                if ($this->deadlocks-- > 0) {
                    throw new DeadlockException(PdoDriverException::new(new \PDOException('Deadlock found when trying to get lock')), null);
                }

                return parent::claim($key, $data);
            }
        };
    }

    /**
     * A claim that loses a deadlock is asked again, not answered "unknown" (#515).
     *
     * One caller deleting an expired row while others wait to insert the same key
     * is InnoDB's documented three-session deadlock. Eight processes racing for an
     * expired row on MariaDB got a NULL about one run in twenty-five.
     */
    public function testADatabaseClaimThatLosesADeadlockIsAskedAgain(): void
    {
        $this->assertTrue($this->deadlockingDatabase(2)->add('k', ['n' => 1], 60));
        $this->assertSame([], $this->errors());
    }

    /**
     * A claim that keeps losing gives up, and says it could not tell.
     */
    public function testADatabaseClaimThatKeepsLosingDeadlocksIsUnknown(): void
    {
        $this->assertNull($this->deadlockingDatabase(3)->add('k', ['n' => 1], 60));
        $this->assertContains('Failed to add value to database storage', $this->errors());
    }

    /**
     * A database that cannot be asked says so, rather than "already there".
     *
     * Reading NULL as "spent" would refuse every solved challenge for as long as
     * the database is down.
     */
    public function testADatabaseErrorIsUnknownNotTaken(): void
    {
        $storage = $this->database();
        $connection = (new \ReflectionProperty(DatabaseStorage::class, 'connection'))->getValue($storage);
        $connection->executeStatement('DROP TABLE firewall_storage');

        $this->assertNull($storage->add('k', ['n' => 1], 60));
        $this->assertContains('Failed to add value to database storage', $this->errors());
    }

    /**
     * Shared storage adds on the shared store, and mirrors the win to local.
     */
    public function testSharedStorageAddsOnTheShareAndMirrorsLocally(): void
    {
        $shared = new InMemoryStorage();
        $local = new InMemoryStorage();
        $storage = new SharedStorage(['shared' => $shared, 'local' => $local]);

        $this->assertTrue($storage->add('k', ['n' => 1], 60));

        $this->assertSame(['n' => 1], $shared->get('k'));
        $this->assertSame(['n' => 1], $local->get('k'), 'The win is mirrored, as a set() is.');
    }

    /**
     * The mirror of a won add() records no offense locally (#510).
     *
     * It used `set()`, which on every built-in store but the database also
     * records an offense, so each spent challenge solution counted as one.
     */
    #[DataProvider('localStores')]
    public function testSharedStorageMirrorRecordsNoOffense(string $kind): void
    {
        $local = $kind === 'file'
            ? new FileStorage(['storage_file' => $this->path('.data')])
            : new InMemoryStorage();
        $storage = new SharedStorage(['shared' => new InMemoryStorage(), 'local' => $local]);

        $this->assertTrue($storage->add('fw_challenge_solution:abc', ['consumed_at' => time()], 60));

        $this->assertArrayHasKey('consumed_at', $local->get('fw_challenge_solution:abc'), 'Still mirrored');
        $this->assertSame(0, $local->countOffenses('fw_challenge_solution:abc'));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function localStores(): array
    {
        return ['in memory' => ['memory'], 'file' => ['file']];
    }

    /**
     * A stale local copy is replaced by the mirror, as `set()` replaced it.
     *
     * The share has just said the key was free, so whatever the local store
     * still holds under it is older than the fleet's answer.
     */
    public function testSharedStorageMirrorReplacesAStaleLocalCopy(): void
    {
        $local = new InMemoryStorage();
        $local->add('k', ['n' => 'stale'], 60);
        $storage = new SharedStorage(['shared' => new InMemoryStorage(), 'local' => $local]);

        $this->assertTrue($storage->add('k', ['n' => 'fresh'], 60));

        $this->assertSame(['n' => 'fresh'], $local->get('k'));
        $this->assertSame(0, $local->countOffenses('k'));
    }

    /**
     * A local store without add() is mirrored with set(), its only write.
     */
    public function testSharedStorageMirrorsWithSetWhenTheLocalStoreCannotAdd(): void
    {
        $local = new NonQueryableStorage();
        $storage = new SharedStorage(['shared' => new InMemoryStorage(), 'local' => $local]);

        $this->assertTrue($storage->add('k', ['n' => 1], 60));

        $this->assertSame(1, $local->get('k')['n']);
    }

    /**
     * Shared storage over a backend that cannot add answers "unknown".
     */
    public function testSharedStorageOverANonAtomicBackendCannotTell(): void
    {
        $storage = new SharedStorage([
            'shared' => new NonQueryableStorage(),
            'local' => new InMemoryStorage(),
        ]);

        $this->assertNull($storage->add('k', ['n' => 1], 60));
    }

    /**
     * With the share down, shared storage adds locally and does not mirror to itself.
     */
    public function testSharedStorageAddsLocallyWhileTheShareIsDown(): void
    {
        $shared = new InMemoryStorage();
        $local = new InMemoryStorage();
        DegradedBackends::record('block list', InMemoryStorage::class, 'Connection refused');

        $storage = new SharedStorage(['shared' => $shared, 'local' => $local]);

        $this->assertTrue($storage->add('k', ['n' => 1], 60));
        $this->assertFalse($storage->add('k', ['n' => 2], 60));
        $this->assertNull($shared->get('k'));
    }
}
