<?php

declare(strict_types=1);

namespace Kanopi\Firewall\Tests\Integration\Logging;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Tools\DsnParser;
use Kanopi\Firewall\Logging\Handler\DatabaseHandler;
use Kanopi\Firewall\Tests\Integration\IntegrationTestCase;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\Attributes\DataProvider;

/**
 * The `outcome` column on every platform the handler targets (#490).
 *
 * What only a real server shows: that the nullable column and the three-column
 * index are created and migrated in, and that a table from before the column
 * existed reports the missing column as `InvalidFieldNameException`, which is
 * what the handler falls back on. Each platform maps that from its own error
 * code -- 1054 on MySQL, 42703 on PostgreSQL, a message on SQLite.
 */
class OutcomeColumnIntegrationTest extends IntegrationTestCase
{
    /**
     * @return array<string, array{0: string}>
     */
    public static function platformProvider(): array
    {
        return [
            'mysql' => ['mysql'],
            'pgsql' => ['pgsql'],
            'sqlite' => ['sqlite'],
        ];
    }

    private function connect(string $platform): Connection
    {
        if ($platform === 'sqlite') {
            return DriverManager::getConnection(['driver' => 'pdo_sqlite', 'path' => $this->tempDir . '/outcome.sqlite']);
        }

        $dsn = self::getDatabaseDsn($platform);
        if (!is_string($dsn) || $dsn === '') {
            $this->markTestSkipped($platform . ' DSN not configured');
        }

        try {
            $connection = DriverManager::getConnection((new DsnParser())->parse($dsn));
            $connection->executeQuery('SELECT 1');
        } catch (\Exception $exception) {
            $this->markTestSkipped('Could not connect to ' . $platform . ': ' . $exception->getMessage());
        }

        return $connection;
    }

    private function record(string $message, array $context = []): LogRecord
    {
        return new LogRecord(new \DateTimeImmutable(), 'firewall', Level::Warning, $message, $context);
    }

    #[DataProvider('platformProvider')]
    public function testTheOutcomeColumnIsCreatedFallenBackFromAndMigratedIn(string $platform): void
    {
        $this->skipIfGroupDisabled('database');

        $connection = $this->connect($platform);
        $table = 'fw_outcome_' . bin2hex(random_bytes(4));
        $handler = fn(): DatabaseHandler => new DatabaseHandler(['table' => $table, 'connection' => $connection, 'buffer' => false]);

        try {
            // A new table has the column, and a verdict lands in it.
            $handler()->handle($this->record('Request blocked by plugin', ['outcome' => 'blocked', 'plugin_name' => 'r']));
            $handler()->handle($this->record('Not a verdict'));

            $rows = $connection->fetchAllAssociative("SELECT message, outcome, context FROM $table ORDER BY id");
            $this->assertSame('blocked', $rows[0]['outcome']);
            $this->assertNull($rows[1]['outcome']);

            // As 2.38 left it.
            $connection->createSchemaManager()->dropIndex($table . '_logged_at_plugin_name_outcome_idx', $table);
            $connection->executeStatement("ALTER TABLE $table DROP COLUMN outcome");

            $old = $handler();
            $old->handle($this->record('Sending challenge response', ['outcome' => 'challenged']));

            $rows = $connection->fetchAllAssociative("SELECT message, context FROM $table ORDER BY id");
            $this->assertCount(3, $rows, 'Logging carried on without the column.');
            $this->assertSame(['outcome' => 'challenged'], json_decode((string) $rows[2]['context'], true));

            $applied = array_column(array_filter(
                $old->migrateSchema(),
                static fn(array $result): bool => $result['applied']
            ), 'name');
            $this->assertContains('outcome', $applied);
            $this->assertContains($table . '_logged_at_plugin_name_outcome_idx', $applied);

            $old->handle($this->record('Sending challenge response', ['outcome' => 'challenged']));

            $rows = $connection->fetchAllAssociative("SELECT outcome FROM $table ORDER BY id");
            // Dropping the column took the first row's value with it; nothing is backfilled.
            $this->assertSame([null, null, null, 'challenged'], array_column($rows, 'outcome'));
            $this->assertSame([], $handler()->pendingSchemaChanges());
        } finally {
            $connection->executeStatement("DROP TABLE IF EXISTS $table");
        }
    }
}
