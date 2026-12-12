<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Integration\Storage;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Tools\DsnParser;
use Kanopi\Firewall\Storage\AtomicAddInterface;
use Kanopi\Firewall\Storage\DatabaseStorage;
use Kanopi\Firewall\Storage\FileStorage;
use Kanopi\Firewall\Storage\MemcachedStorage;
use Kanopi\Firewall\Storage\RedisStorage;
use Kanopi\Firewall\Storage\StorageInterface;
use Kanopi\Firewall\Tests\Integration\IntegrationTestCase;
use Kanopi\Firewall\Utility\DegradedBackends;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * Several processes writing one key at the same moment, on each real backend (#515).
 *
 * `StorageRaceTest` and `ReplayRaceTest` make the races of #486 deterministic in one
 * process, by forcing the second writer past the existence check. That proves the code
 * handles the interleaving the test builds. It says nothing about whether the backend's
 * claim is atomic when separate connections really do arrive together, which is what
 * this checks: each writer is its own PHP process with its own connection, built before
 * a shared start signal, so the writes land as close together as the machine allows.
 *
 * Memcached runs twice: plain, and over SASL. SASL turns on the binary protocol, where a
 * duplicate `add` answers DATA_EXISTS rather than NOT_STORED. CI's plain service never
 * exercised that, and it hid a bug fixed before 2.39.0.
 *
 * Each backend skips when it is not reachable, as its own integration test does. CI runs
 * all of them.
 */
final class ConcurrentWritersTest extends IntegrationTestCase
{
    private const WRITERS = 8;

    /**
     * Undo what a test created on a shared server.
     *
     * @var array<int, callable(): void>
     */
    private array $cleanups = [];

    protected function setUp(): void
    {
        parent::setUp();

        DegradedBackends::reset();
    }

    protected function tearDown(): void
    {
        foreach ($this->cleanups as $cleanup) {
            try {
                $cleanup();
            } catch (\Throwable) {
                // Best effort: the server may be the thing that failed.
            }
        }

        DegradedBackends::reset();

        parent::tearDown();
    }

    /**
     * @return array<string, array{string}>
     */
    public static function backends(): array
    {
        return [
            'file' => ['file'],
            'sqlite' => ['sqlite'],
            'mysql' => ['mysql'],
            'pgsql' => ['pgsql'],
            'redis' => ['redis'],
            'memcached' => ['memcached'],
            'memcached over SASL' => ['memcached-sasl'],
        ];
    }

    /**
     * @return array<string, array{string}>
     */
    public static function databases(): array
    {
        return [
            'sqlite' => ['sqlite'],
            'mysql' => ['mysql'],
            'pgsql' => ['pgsql'],
        ];
    }

    /**
     * Of several processes adding one key at once, exactly one wins.
     *
     * The rest are told "already there", not "could not tell": a NULL would send
     * the replay guard to its non-atomic fallback.
     */
    #[DataProvider('backends')]
    public function testExactlyOneConcurrentAddWins(string $backend): void
    {
        [$class, $config] = $this->backend($backend);

        $results = $this->race($class, $config, 'add', 'fw_challenge_solution:race', ['consumed_at' => time()], 3600);

        $this->assertSame(['true' => 1, 'false' => self::WRITERS - 1, 'null' => 0], $this->tally($results));
    }

    /**
     * An expired row that `expire()` has not removed yet has exactly one taker.
     *
     * Only the database keeps such a row: Redis and Memcached drop an expired key
     * themselves. Every writer finds the key taken, deletes the row only if it is
     * still expired, and claims again (#509).
     */
    #[DataProvider('databases')]
    public function testExactlyOneConcurrentAddTakesAnExpiredRow(string $backend): void
    {
        [$class, $config] = $this->backend($backend);
        $storage = new DatabaseStorage($config);
        $this->assertTrue($storage->add('fw_challenge_solution:race', ['consumed_at' => 1], 3600));
        $this->connection($storage)->executeStatement(
            sprintf('UPDATE %s SET expire = ? WHERE remote_address = ?', $config['storage_table']),
            [time() - 1, 'fw_challenge_solution:race']
        );

        $results = $this->race($class, $config, 'add', 'fw_challenge_solution:race', ['consumed_at' => time()], 3600);

        $this->assertSame(['true' => 1, 'false' => self::WRITERS - 1, 'null' => 0], $this->tally($results));
    }

    /**
     * Several processes blocking one address at once all succeed, and each counts.
     *
     * Two requests from one address blocked together are both right. On the
     * database the slower one used to fail its INSERT, log at `error`, and skip
     * its offense, so escalation saw fewer offenses than there were (#486).
     */
    #[DataProvider('backends')]
    public function testConcurrentBlocksOfOneAddressAllSucceed(string $backend): void
    {
        [$class, $config] = $this->backend($backend);
        $block = ['request' => ['uri' => '/'], 'timestamp' => time(), 'plugin' => 'race', 'event_id' => 'e1'];

        $results = $this->race($class, $config, 'set', '192.0.2.77', $block, 3600);

        $this->assertSame(['true' => self::WRITERS, 'false' => 0, 'null' => 0], $this->tally($results));

        $storage = new $class($config);
        $this->assertInstanceOf(StorageInterface::class, $storage);
        $this->assertTrue($storage->exists('192.0.2.77'));
        $this->assertSame(self::WRITERS, $storage->countOffenses('192.0.2.77'), 'Every block counts as an offense');
    }

    /**
     * The SASL service really requires SASL, so the tests above prove something.
     *
     * Without this, a server that accepted anyone would let a misconfigured job
     * pass over the text protocol and never touch the binary path.
     */
    public function testTheSaslServiceRefusesAnUnauthenticatedClient(): void
    {
        [, $config] = $this->backend('memcached-sasl');
        $options = $config['memcached'];

        $client = new \Memcached();
        $client->setOption(\Memcached::OPT_BINARY_PROTOCOL, true);
        $client->addServer($options['host'], $options['port']);
        $client->setSaslAuthData($options['username'], $options['password'] . '-wrong');

        $this->assertFalse($client->set($options['prefix'] . 'probe', 1, 60));
    }

    /**
     * The class and config for a backend, after checking it is there to test.
     *
     * The storage is built once here, before any writer starts, so the database
     * tables exist and no writer races another to create them.
     *
     * @return array{class-string<StorageInterface&AtomicAddInterface>, array<string, mixed>}
     */
    private function backend(string $name): array
    {
        $suffix = bin2hex(random_bytes(4));

        [$class, $config] = match ($name) {
            'file' => [FileStorage::class, ['storage_file' => $this->tempDir . '/race.data']],
            'sqlite' => [DatabaseStorage::class, [
                'connection' => ['driver' => 'pdo_sqlite', 'path' => $this->tempDir . '/race.sqlite'],
                'storage_table' => 'fw_race_' . $suffix,
                'offenses_table' => 'fw_race_offenses_' . $suffix,
            ]],
            'mysql', 'pgsql' => [DatabaseStorage::class, [
                'connection' => $this->serverDatabase($name),
                'storage_table' => 'fw_race_' . $suffix,
                'offenses_table' => 'fw_race_offenses_' . $suffix,
            ]],
            'redis' => [RedisStorage::class, ['redis' => $this->redisOptions($suffix)]],
            'memcached', 'memcached-sasl' => [MemcachedStorage::class, ['memcached' => $this->memcachedOptions($name, $suffix)]],
        };

        try {
            $storage = new $class($config);
        } catch (\Throwable $throwable) {
            $this->markTestSkipped(sprintf('%s is not usable here: %s', $name, $throwable->getMessage()));
        }

        if (DegradedBackends::all() !== []) {
            $this->failOrSkip($name, sprintf('%s is not reachable: %s', $name, json_encode(DegradedBackends::all())));
        }

        $this->cleanups[] = static function () use ($storage, $config): void {
            if ($storage instanceof DatabaseStorage && isset($config['storage_table'])) {
                $connection = (new \ReflectionProperty(DatabaseStorage::class, 'connection'))->getValue($storage);
                $connection->executeStatement('DROP TABLE ' . $config['storage_table']);
                $connection->executeStatement('DROP TABLE ' . $config['offenses_table']);

                return;
            }

            $storage->reset();
        };

        return [$class, $config];
    }

    /**
     * Connection parameters for MySQL or PostgreSQL, or skip.
     *
     * @return array<string, mixed>
     */
    private function serverDatabase(string $name): array
    {
        $this->skipIfGroupDisabled('database');
        $dsn = self::getDatabaseDsn($name);
        if (!is_string($dsn) || $dsn === '') {
            $this->markTestSkipped(sprintf('No %s DSN configured.', $name));
        }

        return (new DsnParser())->parse($dsn);
    }

    /**
     * @return array<string, mixed>
     */
    private function redisOptions(string $suffix): array
    {
        $this->skipIfGroupDisabled('redis');
        if (!extension_loaded('redis')) {
            $this->markTestSkipped('ext-redis is not loaded.');
        }

        $config = self::getRedisConfig();

        return ['host' => (string) $config['host'], 'port' => (int) $config['port'], 'prefix' => 'fwrace:' . $suffix . ':'];
    }

    /**
     * Options for the plain Memcached service, or the SASL one.
     *
     * The SASL one is named by MEMCACHED_SASL_HOST, MEMCACHED_SASL_PORT,
     * MEMCACHED_SASL_USERNAME and MEMCACHED_SASL_PASSWORD, which CI sets.
     *
     * @return array<string, mixed>
     */
    private function memcachedOptions(string $name, string $suffix): array
    {
        $this->skipIfGroupDisabled('memcached');
        if (!extension_loaded('memcached')) {
            $this->markTestSkipped('ext-memcached is not loaded.');
        }

        $options = ['prefix' => 'fwrace:' . $suffix . ':'];

        if ($name === 'memcached') {
            $config = self::getMemcachedConfig();

            return $options + ['host' => (string) $config['host'], 'port' => (int) $config['port']];
        }

        $host = (string) self::getEnv('MEMCACHED_SASL_HOST', '');
        if ($host === '') {
            $this->markTestSkipped('No SASL Memcached configured (MEMCACHED_SASL_HOST).');
        }

        return $options + [
            'host' => $host,
            'port' => (int) self::getEnv('MEMCACHED_SASL_PORT', 11211),
            'username' => (string) self::getEnv('MEMCACHED_SASL_USERNAME', ''),
            'password' => (string) self::getEnv('MEMCACHED_SASL_PASSWORD', ''),
        ];
    }

    /**
     * Skip a backend that is not there, except the SASL one once it is configured.
     *
     * Naming a SASL server and then skipping because it does not answer would let
     * a broken CI service pass silently, which is the gap this test closes.
     */
    private function failOrSkip(string $name, string $message): never
    {
        if ($name === 'memcached-sasl') {
            $this->fail($message);
        }

        $this->markTestSkipped($message);
    }

    private function connection(DatabaseStorage $storage): Connection
    {
        $connection = (new \ReflectionProperty(DatabaseStorage::class, 'connection'))->getValue($storage);
        $this->assertInstanceOf(Connection::class, $connection);

        return $connection;
    }

    /**
     * Run the same write in several processes at once, and collect what each returned.
     *
     * @param array<string, mixed> $config
     * @param array<string, mixed> $value
     *
     * @return array<int, bool|null>
     */
    private function race(string $class, array $config, string $op, string $key, array $value, int $expire): array
    {
        $go = $this->tempDir . '/go-' . bin2hex(random_bytes(4));
        $spec = json_encode([
            'autoload' => dirname(__DIR__, 3) . '/vendor/autoload.php',
            'class' => $class,
            'config' => $config,
            'op' => $op,
            'key' => $key,
            'value' => $value,
            'expire' => $expire,
            'go' => $go,
        ], JSON_THROW_ON_ERROR);

        $writers = [];
        $results = [];

        try {
            for ($i = 0; $i < self::WRITERS; $i++) {
                // display_errors=stderr: the CI image prints "Module ... is already
                // loaded" on every PHP start, and stdout is the result. Xdebug off,
                // since nothing in a writer counts toward coverage and it would
                // only stretch the window the writes are meant to share.
                $process = proc_open(
                    [PHP_BINARY, '-d', 'display_errors=stderr', '-d', 'xdebug.mode=off', __DIR__ . '/Fixtures/concurrent-writer.php', $spec],
                    [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                    $pipes
                );
                $this->assertIsResource($process);
                $writers[] = [$process, $pipes];
            }

            foreach ($writers as [, $pipes]) {
                $line = fgets($pipes[1]);
                // Stderr only on failure: reading it waits for the writer to exit.
                if ($line !== "ready\n") {
                    $this->fail('A writer did not start: ' . $line . stream_get_contents($pipes[2]));
                }
            }
        } finally {
            // Always, so a writer that did start is never left waiting.
            touch($go);
        }

        foreach ($writers as [$process, $pipes]) {
            $output = (string) stream_get_contents($pipes[1]);
            $errors = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);

            $this->assertSame(0, proc_close($process), 'A writer failed: ' . $errors);
            $decoded = json_decode(trim($output), true);
            $this->assertIsArray($decoded, 'A writer printed no result: ' . $output . $errors);
            $results[] = $decoded['result'];
        }

        return $results;
    }

    /**
     * @param array<int, bool|null> $results
     *
     * @return array{true: int, false: int, null: int}
     */
    private function tally(array $results): array
    {
        return [
            'true' => count(array_filter($results, static fn($result): bool => $result === true)),
            'false' => count(array_filter($results, static fn($result): bool => $result === false)),
            'null' => count(array_filter($results, static fn($result): bool => $result === null)),
        ];
    }
}
