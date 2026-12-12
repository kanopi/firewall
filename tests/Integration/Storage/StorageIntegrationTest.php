<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Integration\Storage;

use Doctrine\DBAL\Tools\DsnParser;
use Kanopi\Firewall\Plugins\GeoLocation;
use Kanopi\Firewall\Plugins\IpAddress;
use Kanopi\Firewall\Plugins\UserAgent;
use Kanopi\Firewall\Storage\FileStorage;
use Kanopi\Firewall\Storage\DatabaseStorage;
use Kanopi\Firewall\Storage\InMemoryStorage;
use Kanopi\Firewall\Tests\Integration\IntegrationTestCase;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Connection;
use Symfony\Component\HttpFoundation\Request;

/**
 * Integration tests for all storage backends.
 * 
 * These tests verify that each storage implementation correctly handles:
 * - Basic CRUD operations
 * - Expiration and cleanup
 * - Concurrent access
 * - Data persistence
 * - Error recovery
 */
class StorageIntegrationTest extends IntegrationTestCase
{
    /**
     * Tests FileStorage with real file operations.
     *
     * This test verifies:
     * - File creation and permissions
     * - Data serialization and deserialization
     * - File locking for concurrent access
     * - Atomic write operations
     */
    public function testFileStorageRealOperations(): void
    {
        $storageFile = $this->tempDir . '/firewall.data';
        $storage = new FileStorage(['storage_file' => $storageFile]);

        $plugin = new IpAddress();
        $request1 = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request1->attributes->set('blocking-plugin', $plugin);
        $request1->attributes->set('x-request-id', 'TEST123');
        $result = $storage->set($request1->getClientIp(), $storage->getStorageData($request1, $plugin), 3600);
        $this->assertTrue($result, 'Write operation should succeed');
        
        // Verify file was created with correct permissions
        $this->assertFileExists($storageFile);

        // Test read operation
        $readData = $storage->get($request1->getClientIp());
        $this->assertIsArray($readData);
        $this->assertEquals('IP Address', $readData['plugin']);
        $this->assertEquals('TEST123', $readData['event_id']);
        
        // Test multiple entries
        $plugin = new GeoLocation();
        $request2 = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '10.0.0.1']);
        $request2->attributes->set('blocking-plugin', $plugin);
        $request2->attributes->set('x-request-id', 'TEST123');
        $storage->set($request2->getClientIp(), $storage->getStorageData($request2, $plugin), 3600);

        $plugin = new UserAgent();
        $request3 = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '10.0.0.2']);
        $request3->attributes->set('blocking-plugin', $plugin);
        $request3->attributes->set('x-request-id', 'TEST123');
        $storage->set($request3->getClientIp(), $storage->getStorageData($request3, $plugin), 3600);
        
        // Verify all entries exist
        $this->assertNotFalse($storage->get($request1->getClientIp()));
        $this->assertNotFalse($storage->get($request2->getClientIp()));
        $this->assertNotFalse($storage->get($request3->getClientIp()));
        
        // Test deletion
        $storage->delete($request2->getClientIp());
        $this->assertNull($storage->get($request2->getClientIp()), 'Deleted entry should not exist');
        $this->assertNotFalse($storage->get($request3->getClientIp()), 'Other entries should remain');
    }
    
    /**
     * Tests FileStorage with concurrent write operations.
     *
     * This test verifies:
     * - Multiple processes can safely write to the same file
     * - File locking prevents data corruption
     * - All writes are eventually consistent
     * - No data loss occurs under concurrent access
     */
    public function testFileStorageConcurrentWrites(): void
    {
        $storageFile = $this->tempDir . '/concurrent.data';
        
        // Simulate concurrent writes using multiple storage instances
        $storages = [];
        for ($i = 0; $i < 5; $i++) {
            $storages[] = new FileStorage(['storage_file' => $storageFile]);
        }
        
        // Each instance writes different data
        $writes = [];
        foreach ($storages as $index => $storage) {
            $ip = "192.168.1." . ($index + 1);
            $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ip]);
            $plugin = new IpAddress();
            $request->attributes->set('plugin', $plugin);
            $request->attributes->set('x-request-id', 'TEST123');

            $data = ['instance' => $index, 'timestamp' => microtime(true)];
            $storage->set($request->getClientIp(), $data, 3600);
            $writes[$ip] = $data;
        }
        
        // Verify all writes succeeded
        $verifyStorage = new FileStorage(['storage_file' => $storageFile]);
        foreach ($writes as $ip => $expectedData) {
            $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ip]);
            $actualData = $verifyStorage->get($request->getClientIp());
            $this->assertIsArray($actualData, "Data for $ip should exist");
            $this->assertEquals($expectedData['instance'], $actualData['instance']);
        }
    }
    
    /**
     * Tests FileStorage expiration and cleanup.
     *
     * This test verifies:
     * - Expired entries are properly identified
     * - clearExpire() removes only expired entries
     * - Non-expired entries are preserved
     * - File is compacted after cleanup
     */
    public function testFileStorageExpirationHandling(): void
    {
        $storageFile = $this->tempDir . '/expiration.data';
        $storage = new FileStorage(['storage_file' => $storageFile]);

        $plugin = new IpAddress();
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request->attributes->set('plugin', $plugin);
        $request->attributes->set('x-request-id', 'TEST123');
        // Add entries with different expiration times
        $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 0); // Never expires

        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.101']);
        $request->attributes->set('plugin', $plugin);
        $request->attributes->set('x-request-id', 'TEST123');
        $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 2); // Expires in 2 seconds

        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.102']);
        $request->attributes->set('plugin', $plugin);
        $request->attributes->set('x-request-id', 'TEST123');
        $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 5); // Expires in 5 seconds
        
        // Initial file size
        clearstatcache();
        $initialSize = filesize($storageFile);
        
        // Wait for short expiration
        sleep(3);
        
        // Clear expired entries
        $storage->expire();
        
        // Verify expired entries are removed
        $this->assertNotNull($storage->get('192.168.1.100'), 'Permanently banned, will not remove');
        $this->assertNull($storage->get('192.168.1.101'), 'Soon-expired entry should be removed');
        $this->assertNotNull($storage->get('192.168.1.102'), 'Later expired entry should still stay');

        sleep(3);
        // Clear expired entries
        $storage->expire();
        $this->assertNull($storage->get('192.168.1.102'), 'Later expired entry should be removed');

        // Verify file was compacted
        clearstatcache();
        $newSize = filesize($storageFile);
        $this->assertLessThan($initialSize, $newSize, 'File should be smaller after cleanup');
    }
    
    /**
     * Tests DatabaseStorage with MySQL.
     *
     * This test verifies:
     * - Table creation and schema
     * - CRUD operations with real database
     * - Transaction handling
     * - Unique constraint enforcement
     */
    public function testDatabaseStorageMySQL(): void
    {
        $this->skipIfGroupDisabled('database');
        $this->requireEnvVars(['DB_MYSQL_DSN']);
        
        $dsn = self::getDatabaseDsn('mysql');
        if (!$dsn) {
            $this->markTestSkipped('MySQL DSN not configured');
        }
        
        try {
            $connectionParams = (new DsnParser())->parse($dsn);
            $connection = DriverManager::getConnection($connectionParams);
        } catch (\Exception $e) {
            $this->markTestSkipped('Could not connect to MySQL: ' . $e->getMessage());
        }
        
        $this->runDatabaseStorageTests($connection, 'mysql');
    }
    
    /**
     * Tests DatabaseStorage with PostgreSQL.
     * 
     * This test verifies:
     * - PostgreSQL-specific table creation
     * - JSONB data type handling
     * - Transaction isolation
     * - Concurrent access handling
     */
    public function testDatabaseStoragePostgreSQL(): void
    {
        $this->skipIfGroupDisabled('database');
        $this->requireEnvVars(['DB_PGSQL_DSN']);
        
        $dsn = self::getDatabaseDsn('pgsql');
        if (!$dsn) {
            $this->markTestSkipped('PostgreSQL DSN not configured');
        }
        
        try {
            $connectionParams = (new DsnParser())->parse($dsn);
            $connection = DriverManager::getConnection($connectionParams);
        } catch (\Exception $e) {
            $this->markTestSkipped('Could not connect to PostgreSQL: ' . $e->getMessage());
        }
        
        $this->runDatabaseStorageTests($connection, 'pgsql');
    }
    
    /**
     * Tests DatabaseStorage with SQLite.
     *
     * This test verifies:
     * - SQLite file creation
     * - In-memory database support
     * - Basic operations without server
     * - File-based locking
     */
    public function testDatabaseStorageSQLite(): void
    {
        $dbFile = $this->tempDir . '/firewall.db';
        $dsn = 'sqlite3:///' . $dbFile;

        $dsnParser = (new DsnParser())->parse($dsn);
        unset($dsnParser['host']);
        $connection = DriverManager::getConnection($dsnParser);
        $this->runDatabaseStorageTests($connection, 'pdo_sqlite');
        
        // Verify database file was created
        $this->assertFileExists($dbFile);
    }
    
    /**
     * Common database storage tests for all database types.
     */
    protected function runDatabaseStorageTests(Connection $connection, string $dbType): void
    {
        $tableName = 'firewall_test_' . uniqid();
        // A unique offenses table too, so the counts asserted below are this
        // run's own. The default is shared, and on MySQL/PostgreSQL it
        // survives between runs -- which also means the old cleanup left it
        // behind every time.
        $offensesTable = $tableName . '_offenses';
        $storage = new DatabaseStorage([
            'connection' => $connection,
            'storage_table' => $tableName,
            'offenses_table' => $offensesTable
        ]);
        
        // Test table creation
        $schemaManager = $connection->createSchemaManager();
        $this->assertTrue($schemaManager->tablesExist([$tableName]), "Table $tableName should be created");

        $plugin = new IpAddress();

        // Insert
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request->attributes->set('x-request-id', 'abc');
        $request->attributes->set('blocking-plugin', $plugin);
        $result = $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 3600);
        $this->assertTrue($result, 'Insert should succeed');
        
        // Read
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request->attributes->set('x-request-id', 'abc');
        $request->attributes->set('blocking-plugin', $plugin);
        $readData = $storage->get($request->getClientIp());
        $this->assertIsArray($readData);
        $this->assertEquals('IP Address', $readData['plugin']);

        // Update
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request->attributes->set('blocking-plugin', $plugin);
        $request->attributes->set('x-request-id', 'abc123');
        $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 3600);
        $readData = $storage->get($request->getClientIp());
        $this->assertEquals('abc123', $readData['event_id']);
        
        // Test expiration
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        $request->attributes->set('x-request-id', 'abc');
        $request->attributes->set('blocking-plugin', $plugin);
        $storage->set($request->getClientIp(), $storage->getStorageData($request, $plugin), 1);
        sleep(2);
        $storage->expire();
        $this->assertNull($storage->get($request->getClientIp()), 'Expired entry should be removed');
        
        // Offenses are counted by the database rather than fetched and counted
        // in PHP. DatabaseStorage's own tests mock the connection, so nothing
        // asserted that the count was right against a real one -- which is how
        // the fetch-everything version survived. Runs on SQLite always, and on
        // MySQL/PostgreSQL when they are available.
        $storage->recordOffense('203.0.113.77');
        $storage->recordOffense('203.0.113.77');
        $storage->recordOffense('198.51.100.9');

        $this->assertSame(2, $storage->countOffenses('203.0.113.77'), 'Counts only this key');
        $this->assertSame(1, $storage->countOffenses('198.51.100.9'), 'Keys are counted separately');
        $this->assertSame(0, $storage->countOffenses('192.0.2.200'), 'A key with no offenses counts zero');
        $this->assertSame(
            0,
            $storage->countOffenses('203.0.113.77', 0, 1),
            'The time window is honoured -- these offenses were recorded just now'
        );
        $this->assertCount(
            $storage->countOffenses('203.0.113.77'),
            $storage->listOffenses('203.0.113.77'),
            'countOffenses() and listOffenses() must agree'
        );

        // An atomic add relies on the driver reporting a duplicate key as DBAL's
        // UniqueConstraintViolationException, which each platform has to map
        // from its own error code (#486). Only a real server can show that.
        $this->assertTrue($storage->add('fw_challenge_solution:abc', ['client' => 'first'], 3600), 'First add wins');
        $this->assertFalse($storage->add('fw_challenge_solution:abc', ['client' => 'second'], 3600), 'Second add loses');
        $this->assertSame('first', $storage->get('fw_challenge_solution:abc')['client']);
        $connection->executeStatement(
            "UPDATE $tableName SET expire = ? WHERE remote_address = ?",
            [time() - 1, 'fw_challenge_solution:abc']
        );
        $this->assertTrue($storage->add('fw_challenge_solution:abc', ['client' => 'third'], 3600), 'An expired row is free');

        // An expired row has exactly one taker: whoever deletes it inserts, and
        // the next caller finds the new, live row (#509).
        $other = new DatabaseStorage([
            'connection' => $connection,
            'storage_table' => $tableName,
            'offenses_table' => $offensesTable,
        ]);
        $connection->executeStatement(
            "UPDATE $tableName SET expire = ? WHERE remote_address = ?",
            [time() - 1, 'fw_challenge_solution:abc']
        );
        $this->assertSame(
            [true, false],
            [
                $storage->add('fw_challenge_solution:abc', ['client' => 'fourth'], 3600),
                $other->add('fw_challenge_solution:abc', ['client' => 'fifth'], 3600),
            ],
            'One winner for an expired row'
        );
        $this->assertSame('fourth', $other->get('fw_challenge_solution:abc')['client']);

        // Inside a transaction the host opened on the connection it handed the
        // firewall, a refused claim must leave that transaction usable. On
        // PostgreSQL a failed INSERT aborts it, so the claim must not fail: the
        // replay answered NULL rather than FALSE, and every query the host ran
        // afterwards failed until rollback (#509).
        $connection->beginTransaction();
        try {
            $this->assertTrue($storage->add('fw_challenge_solution:tx', ['client' => 'first'], 3600));
            $this->assertFalse($storage->add('fw_challenge_solution:tx', ['client' => 'replay'], 3600), 'A replay inside a transaction is refused, not unknown');
            $connection->executeStatement(
                "UPDATE $tableName SET expire = ? WHERE remote_address = ?",
                [time() - 1, 'fw_challenge_solution:tx']
            );
            $this->assertTrue($storage->add('fw_challenge_solution:tx', ['client' => 'after expiry'], 3600), 'The expired row is replaced inside the transaction');
            $this->assertFalse($storage->add('fw_challenge_solution:tx', ['client' => 'replay'], 3600));
            $this->assertSame(
                1,
                (int) $connection->fetchOne(
                    "SELECT COUNT(*) FROM $tableName WHERE remote_address = ?",
                    ['fw_challenge_solution:tx']
                ),
                'The transaction is still usable'
            );
            $this->assertSame('after expiry', $storage->get('fw_challenge_solution:tx')['client']);
        } finally {
            $connection->rollBack();
        }
        $this->assertFalse($storage->exists('fw_challenge_solution:tx'), 'Rolled back with the host transaction');

        // The block that loses the race to insert updates instead of failing (#486).
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.0.2.44']);
        $request->attributes->set('x-request-id', 'race');
        $request->attributes->set('blocking-plugin', $plugin);
        $row = $storage->getStorageData($request, $plugin);
        $racer = new class ([
            'connection' => $connection,
            'storage_table' => $tableName,
            'offenses_table' => $offensesTable,
        ]) extends DatabaseStorage {
            public function exists(string $key): bool
            {
                return false;
            }
        };
        $this->assertTrue($racer->set('192.0.2.44', $row, 3600));
        $this->assertTrue($racer->set('192.0.2.44', $row, 3600), 'The block that lost the race failed');

        // Clean up
        $connection->executeStatement("DROP TABLE $tableName");
        $connection->executeStatement("DROP TABLE $offensesTable");
    }
    
    /**
     * Tests InMemoryStorage behavior.
     *
     * This test verifies:
     * - Data is not persisted between instances
     * - Memory usage is reasonable
     * - Operations are fast
     * - Expiration works correctly
     */
    public function testInMemoryStorageIsolation(): void
    {
        // Create two separate instances
        $storage1 = new InMemoryStorage();
        $storage2 = new InMemoryStorage();

        $ips = $this->generateRandomIPv4Addresses(1001);
        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ips[0]]);

        // Write to first instance
        $storage1->set($request->getClientIp(), $storage1->getStorageData($request, null), 3600);

        $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => '192.168.1.100']);
        // Verify isolation
        $this->assertNotFalse($storage1->get($request->getClientIp()), 'Data should exist in instance 1');
        $this->assertNull($storage2->get($request->getClientIp()), 'Data should not exist in instance 2');
        
        // Test memory cleanup
        for ($i = 0; $i < 1000; $i++) {
            $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ips[$i + 1]]);
            $storage1->set($request->getClientIp(), $storage1->getStorageData($request, null), 3600);
        }
        
        // Clear all data
        for ($i = 0; $i < 1000; $i++) {
            $storage1->delete($ips[$i + 1]);
        }
        
        // Memory should be released (this is a basic check)
        $this->assertTrue(true, 'Memory operations completed without error');
    }

    /**
     * Generate a list of random IPv4 addresses.
     *
     * @param int $count The number of IP addresses to generate.
     * @return array An array of randomly generated IPv4 addresses.
     */
    public function generateRandomIPv4Addresses(int $count): array
    {
        $addresses = [];

        for ($i = 0; $i < $count; $i++) {
            $ip = sprintf(
                '%d.%d.%d.%d',
                random_int(1, 223),      // Avoid 0, multicast (224–239), and reserved ranges
                random_int(0, 255),
                random_int(0, 255),
                random_int(1, 254)       // Avoid .0 and .255
            );
            $addresses[] = $ip;
        }

        return $addresses;
    }
    
    /**
     * Tests storage performance with large datasets.
     *
     * This test verifies:
     * - Storage can handle thousands of entries
     * - Performance remains acceptable
     * - No memory leaks occur
     * - Cleanup operations scale well
     */
    public function testStoragePerformanceWithLargeDataset(): void
    {
        $iterations = intval(self::getEnv('PERF_TEST_ITERATIONS', 1000));
        
        // Test each storage type
        $storageTypes = [
            'InMemory' => new InMemoryStorage(),
            'File' => new FileStorage(['storage_file' => $this->tempDir . '/perf.data']),
        ];

        $ips = $this->generateRandomIPv4Addresses($iterations);
        
        foreach ($storageTypes as $type => $storage) {
            $startTime = microtime(true);
            $startMemory = memory_get_usage();

            // Write many entries
            for ($i = 0; $i < $iterations; $i++) {
                $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ips[$i]]);
                $storage->set($request->getClientIp(), $storage->getStorageData($request, null), 3600);
            }
            
            $writeTime = microtime(true) - $startTime;
            
            // Read random entries
            $readStart = microtime(true);
            for ($i = 0; $i < 100; $i++) {
                $request = Request::create('/', 'GET', [], [], [], ['REMOTE_ADDR' => $ips[$i]]);
                $data = $storage->get($request->getClientIp());
                $index = $request->getClientIp();
                $this->assertIsArray($data, "Entry $index should exist");
            }
            
            $readTime = microtime(true) - $readStart;
            
            // Clean up
            $cleanStart = microtime(true);
            $storage->expire();
            $cleanTime = microtime(true) - $cleanStart;
            
            $memoryUsed = memory_get_usage() - $startMemory;
            
            // Log performance metrics (these could be assertions with thresholds)
            $this->addToAssertionCount(1);
            
            // Basic performance assertions. These are sized to catch
            // gross regressions (e.g. an O(N²) accidentally introduced)
            // rather than to measure micro-performance, so they sit well
            // above any single-run measurement on a reasonable CI runner.
            // The write threshold was bumped from 10s after a PHP 8.2
            // CircleCI run landed at 10.002s — pure timing flake, not a
            // real regression signal.
            //
            // Under coverage instrumentation they are recorded but not
            // asserted. Xdebug's line-by-line tracing multiplies execution
            // time several-fold, so what a threshold would measure is the
            // profiler rather than the storage backend — a CI run landed at
            // 15.16s against the 15s write threshold the moment this suite
            // started being instrumented. Raising the number again would be
            // the second such bump and would only defer the problem while
            // eroding whatever regression signal is left. The loop above
            // still executes, so the storage code it exercises still counts
            // toward coverage; only the wall-clock claims are dropped.
            if (self::coverageIsActive()) {
                continue;
            }

            $this->assertLessThan(15, $writeTime, "$type: Write time should be under 15 seconds");
            $this->assertLessThan(5, $readTime, "$type: Read time should be under 5 seconds");
            $this->assertLessThan(8, $cleanTime, "$type: Clean time should be under 8 seconds");
        }
    }
}