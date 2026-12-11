<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Logging\Handler;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Exception\InvalidFieldNameException;
use Doctrine\DBAL\Schema\Index;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Type;
use Kanopi\Firewall\Logging\LoggingFactory;
use Kanopi\Firewall\Logging\Outcome;
use Kanopi\Firewall\Traits\DatabaseTrait;
use Kanopi\Firewall\Utility\DegradedBackends;
use Monolog\Handler\AbstractProcessingHandler;
use Monolog\Handler\ErrorLogHandler;
use Monolog\Level;
use Monolog\LogRecord;
use Monolog\Logger;

/**
 * Write firewall events to a relational table so they can be queried.
 *
 * Monolog ships no generic SQL handler — its own documentation tells you to
 * write one — so a table is the single destination `logger[].class` cannot
 * reach on its own. That matters here more than it would for diagnostic
 * output, because these particular lines are the record of what the firewall
 * did to real traffic, and the questions asked of them ("which rule blocked
 * the most clients this week", "did this rule ever match", "what did we do to
 * this address before it complained") are queries. A rotating file answers
 * none of them without `grep` and a reconstruction of JSON across rotations.
 *
 * Configured as a single associative array so it stays readable in YAML,
 * where the alternative is a dozen positional arguments:
 *
 * ```yaml
 * logger:
 *   - class: "Kanopi\\Firewall\\Logging\\Handler\\DatabaseHandler"
 *     args:
 *       - table: firewall_log
 *         connection:
 *           driver: pdo_mysql
 *           host: db
 *           dbname: app
 *           user: "%env(DB_USER)%"
 *           password: "%env(DB_PASSWORD)%"
 *         level: Monolog\Level::Warning
 *         retention_days: 30
 * ```
 *
 * Omit `connection` entirely and the handler reuses whatever
 * `storage.config.connection` already declares, since a deployment logging to
 * a database almost certainly has one configured for blocked clients.
 *
 * @see \Kanopi\Firewall\Traits\DatabaseTrait
 */
class DatabaseHandler extends AbstractProcessingHandler
{
    // Both aliases exist so this class can connect before answering. They reach
    // for `$this->connection`, and unlike the storage classes -- which connect
    // in their constructors -- this handler connects lazily on its first write,
    // so on a status page that has written nothing the property is
    // uninitialized and the call was a fatal Error (#277).
    use DatabaseTrait {
        pendingSchemaChanges as private connectedPendingSchemaChanges;
        migrateSchema as private connectedMigrateSchema;
    }

    /**
     * Default table name, used when `table` is not configured.
     */
    public const DEFAULT_TABLE = 'firewall_log';

    /**
     * Rows the retention delete removes per statement, unless configured.
     */
    public const DEFAULT_PRUNE_BATCH_SIZE = 1000;

    /**
     * Batches a winning flush may delete at most, unless configured.
     */
    public const DEFAULT_PRUNE_MAX_BATCHES = 10;

    /**
     * Columns promoted out of the record context, in table order.
     *
     * Everything here is written to its own column *and* left out of the
     * `context` JSON blob, which carries the remainder so nothing is lost.
     *
     * @var array<int, string>
     */
    private const PROMOTED_CONTEXT_KEYS = [
        'request_id',
        'client_ip',
        'plugin_name',
        'plugin_type',
        'method',
        'path',
        'host',
        'user_agent',
    ];

    /**
     * Tables known to be missing the `outcome` column, by connection and table.
     *
     * A table created before 2.39.0 has no `outcome` until `bin/firewall-migrate`
     * adds it, and a firewall that stopped logging until then would be worse
     * than one that logs the outcome into `context` instead. The first insert
     * that names the column finds out; this keeps every later one in the same
     * process from asking again (#490). That is one PHP process: under PHP-FPM
     * or mod_php statics last one request, so until the migration runs each
     * request that logs a verdict pays one failed insert and one warning. The
     * warning is the point -- it says to run `bin/firewall-migrate`.
     *
     * @var array<string, bool>
     */
    private static array $outcomeColumnMissing = [];

    /**
     * Table this handler writes to.
     */
    private string $table;

    /**
     * Connection parameters, or NULL to fall back on the storage connection.
     *
     * @var array<string, mixed>|Connection|null
     */
    private array|Connection|null $connectionParameters;

    /**
     * Whether records are held in memory and written in one go.
     */
    private bool $buffered;

    /**
     * Records to hold before flushing early. `0` holds until shutdown.
     */
    private int $bufferLimit;

    /**
     * Days of history to keep. `0` keeps everything.
     */
    private int $retentionDays;

    /**
     * Chance, per flush, of running the retention delete.
     */
    private float $pruneProbability;

    /**
     * Rows the retention delete removes per statement.
     */
    private int $pruneBatchSize;

    /**
     * Batches a winning flush may delete at most.
     */
    private int $pruneMaxBatches;

    /**
     * Tables this process has said request-path pruning is behind on.
     *
     * Static, as `DatabaseTrait`'s schema check is: the handler is built per
     * request, and a site that is behind is behind on every winning flush, so
     * once per worker is enough to act on.
     *
     * @var array<string, true>
     */
    private static array $backlogReported = [];

    /**
     * Records held back from the database until the buffer is flushed.
     *
     * @var array<int, array<string, mixed>>
     */
    private array $buffer = [];

    /**
     * Whether `connect()` has run, successfully or not.
     */
    private bool $connectionAttempted = false;

    /**
     * Set once the database has refused us, to stop retrying every record.
     */
    private bool $disabled = false;

    /**
     * Logger for this handler's own failures — never the firewall logger.
     */
    private ?Logger $internalLogger = null;

    /**
     * Construct the handler from a single configuration array.
     *
     * @param array<string, mixed> $config
     *   Recognised keys:
     *   - `table`: table name. Defaults to `firewall_log`.
     *   - `connection`: Doctrine parameters, a `dsn`, or a `Connection`.
     *     Defaults to the connection `storage.config.connection` declares.
     *   - `level`: minimum level to record. Defaults to `Warning`, because
     *     `debug` on this handler means a row per allowed request.
     *   - `bubble`: whether handled records continue down the stack.
     *   - `buffer`: hold records in memory and write them together at
     *     shutdown, in one statement per 66 records rather than one round
     *     trip each. On by default.
     *   - `buffer_limit`: flush early once this many records are held. `0`
     *     (the default) holds everything until shutdown.
     *   - `retention_days`: delete rows older than this. `0` keeps forever.
     *   - `prune_probability`: chance, per flush, of running that delete.
     *     Ignored when `retention_days` is `0`.
     *   - `prune_batch_size`: rows that delete removes per statement. Defaults
     *     to `1000`. `prune()` with no limit, which is what
     *     `bin/firewall-log-prune` calls, runs until done.
     *   - `prune_max_batches`: batches a winning flush may delete at most.
     *     Defaults to `10`. A flush runs as many as it takes to cover what it
     *     wrote, up to this.
     */
    public function __construct(array $config = [])
    {
        parent::__construct(
            $this->resolveLevel($config['level'] ?? Level::Warning),
            (bool) ($config['bubble'] ?? true)
        );

        $table = $config['table'] ?? self::DEFAULT_TABLE;
        $this->table = is_string($table) && $table !== '' ? $table : self::DEFAULT_TABLE;

        $this->buffered = (bool) ($config['buffer'] ?? true);
        $this->bufferLimit = max(0, (int) ($config['buffer_limit'] ?? 0));
        $this->retentionDays = max(0, (int) ($config['retention_days'] ?? 0));

        $probability = $config['prune_probability'] ?? 0.01;
        $this->pruneProbability = is_numeric($probability) ? min(1.0, max(0.0, (float) $probability)) : 0.01;

        $batchSize = $config['prune_batch_size'] ?? self::DEFAULT_PRUNE_BATCH_SIZE;
        $this->pruneBatchSize = is_numeric($batchSize) ? max(1, (int) $batchSize) : self::DEFAULT_PRUNE_BATCH_SIZE;

        $maxBatches = $config['prune_max_batches'] ?? self::DEFAULT_PRUNE_MAX_BATCHES;
        $this->pruneMaxBatches = is_numeric($maxBatches) ? max(1, (int) $maxBatches) : self::DEFAULT_PRUNE_MAX_BATCHES;

        $this->schemaCheckProbability = self::normalizeSchemaCheckProbability(
            $config['schema_check_probability'] ?? null
        );

        $this->connectionParameters = self::normalizeConnectionParameters($config['connection'] ?? null);
    }

    /**
     * Describe the log table.
     *
     * The columns are the design: what can be asked of this table is decided
     * entirely by what is promoted out of the record context, so the eight
     * context keys `Firewall::getContext()` puts on every record each get one.
     *
     * `logged_at` is a Unix timestamp rather than a datetime so the column
     * sorts, ranges and prunes identically on MySQL, PostgreSQL and SQLite —
     * the same choice `DatabaseStorage` already makes for `timestamp`.
     */
    protected function getStorageTables(): array
    {
        return [
            new Table(
                $this->table,
                [
                    new Column('id', Type::getType('integer'), ['autoincrement' => true, 'unsigned' => true]),
                    new Column('logged_at', Type::getType('integer'), ['unsigned' => true, 'default' => 0]),
                    new Column('level', Type::getType('string'), ['length' => 16, 'default' => '']),
                    new Column('level_value', Type::getType('integer'), ['unsigned' => true, 'default' => 0]),
                    new Column('channel', Type::getType('string'), ['length' => 64, 'default' => '']),
                    new Column('message', Type::getType('text'), ['default' => '']),
                    new Column('request_id', Type::getType('string'), ['length' => 64, 'default' => '']),
                    new Column('client_ip', Type::getType('string'), ['length' => 45, 'default' => '']),
                    new Column('plugin_name', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('plugin_type', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('method', Type::getType('string'), ['length' => 16, 'default' => '']),
                    new Column('path', Type::getType('text'), ['default' => '']),
                    new Column('host', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('user_agent', Type::getType('text'), ['default' => '']),
                    new Column('context', Type::getType('text'), ['default' => '']),
                    // Nullable, unlike every column above: most records are not a
                    // verdict, and NULL is the honest answer for them. It also makes
                    // the column one `bin/firewall-migrate` can add to a table that
                    // already has rows (#490).
                    new Column('outcome', Type::getType('string'), ['length' => 32, 'notnull' => false, 'default' => null]),
                ],
                [
                    new Index('PRIMARY', ['id'], true, true),
                    // Every question this table exists to answer is bounded by
                    // time, by address, or by rule, so all three are indexed.
                    new Index($this->indexName('logged_at'), ['logged_at']),
                    new Index($this->indexName('client_ip'), ['client_ip']),
                    new Index($this->indexName('plugin_type'), ['plugin_type']),
                    // The rule is `plugin_name`; `plugin_type` is the class,
                    // which four IpAddress rules share. Both orders, because
                    // the two rule questions want opposite ones (#458).
                    //
                    // Rule first answers anything filtered to one rule: did it
                    // match, and its records newest first.
                    new Index($this->indexName('plugin_name_logged_at'), ['plugin_name', 'logged_at']),
                    // Time first answers per-rule totals over a window from
                    // the index alone. Without it MySQL abandons the range and
                    // scans the table to group, so "last day" cost nearly what
                    // "all history" did: 0.42 s against 0.02 s on 2.8M rows.
                    new Index($this->indexName('logged_at_plugin_name'), ['logged_at', 'plugin_name']),
                    // "What did each rule do this week" -- `GROUP BY plugin_name,
                    // outcome` over a time range -- from the index alone (#490).
                    new Index($this->indexName('logged_at_plugin_name_outcome'), ['logged_at', 'plugin_name', 'outcome']),
                ]
            ),
        ];
    }

    /**
     * {@inheritdoc}
     */
    protected function write(LogRecord $record): void
    {
        if ($this->disabled) {
            return;
        }

        $this->buffer[] = $this->toRow($record);

        if (!$this->buffered) {
            $this->flush();
            return;
        }

        if ($this->bufferLimit > 0 && count($this->buffer) >= $this->bufferLimit) {
            $this->flush();
        }
    }

    /**
     * {@inheritdoc}
     *
     * Monolog calls this from `AbstractHandler::__destruct()`, which runs on a
     * normal shutdown and on `exit()` — including the `exit()` a blocking
     * response ends on. A fatal error skips destructors, and a buffered record
     * is lost with it; that is the cost of not paying for a round trip on the
     * request path, and `buffer: false` is the way to decline it.
     */
    public function close(): void
    {
        $this->flush();
    }

    /**
     * {@inheritdoc}
     */
    public function reset(): void
    {
        $this->flush();

        parent::reset();
    }

    /**
     * Write everything held in the buffer, then prune if it is time to.
     */
    public function flush(): void
    {
        if ($this->buffer === []) {
            return;
        }

        $rows = $this->buffer;

        // Cleared before the write, not after: a failing insert that left the
        // rows in place would be retried by the next flush and by close(),
        // turning one unreachable database into a growing pile of retries.
        $this->buffer = [];

        if (!$this->connect()) {
            return;
        }

        // One statement per chunk, not per row (#460). Each row was its own
        // round trip and, under autocommit, its own transaction -- so its own
        // redo log flush on InnoDB -- which made buffering a matter of *when*
        // the round trips happened rather than how many there were.
        foreach (array_chunk($rows, $this->insertChunkSize($rows[0])) as $chunk) {
            try {
                $this->insertRows($chunk);
            } catch (\Throwable $throwable) {
                $this->reportFailure('Failed to write a firewall log record', $throwable);
                return;
            }
        }

        $this->pruneIfDue(count($rows));
    }

    /**
     * Write rows in one multi-row `INSERT`.
     *
     * Multi-row `VALUES` is common to every platform this handler targets:
     * MySQL, MariaDB, PostgreSQL, and SQLite from 3.7.11. Identifiers are
     * written as `Connection::insert()` wrote them, unquoted, so a table name
     * that worked before still resolves to the same table.
     *
     * @param array<int, array<string, mixed>> $rows
     *   Rows from `toRow()`, which all carry the same columns in the same
     *   order.
     */
    private function insertRows(array $rows): void
    {
        $memoKey = $this->outcomeMemoKey();

        if (self::$outcomeColumnMissing[$memoKey] ?? false) {
            $this->executeInsert($this->foldOutcomeIntoContext($rows));

            return;
        }

        // A batch with no verdict in it does not name the column, so a table
        // that lacks it is only ever asked about it by a record that has one.
        if (array_filter(array_column($rows, 'outcome'), static fn(mixed $value): bool => $value !== null) === []) {
            $this->executeInsert(array_map(static function (array $row): array {
                unset($row['outcome']);

                return $row;
            }, $rows));

            return;
        }

        try {
            $this->executeInsert($rows);
        } catch (InvalidFieldNameException $invalidFieldNameException) {
            // Most likely a table from before `outcome` existed. Retried without
            // it, and remembered only if that worked: a table missing some other
            // column fails the retry too, and that is reported as it always was.
            $this->executeInsert($this->foldOutcomeIntoContext($rows));
            self::$outcomeColumnMissing[$memoKey] = true;

            $this->getLogger()->warning('The firewall log table has no `outcome` column, so outcomes are written into `context`; run bin/firewall-migrate to add it', [
                'table' => $this->table,
                'error' => $invalidFieldNameException->getMessage(),
            ]);
        }
    }

    /**
     * Write rows in one multi-row `INSERT`.
     *
     * Multi-row `VALUES` is common to every platform this handler targets:
     * MySQL, MariaDB, PostgreSQL, and SQLite from 3.7.11. Identifiers are
     * written as `Connection::insert()` wrote them, unquoted, so a table name
     * that worked before still resolves to the same table.
     *
     * @param array<int, array<string, mixed>> $rows
     *   Rows that all carry the same columns in the same order.
     */
    private function executeInsert(array $rows): void
    {
        $columns = array_keys($rows[0]);
        $tuple = '(' . implode(', ', array_fill(0, count($columns), '?')) . ')';

        $parameters = [];
        foreach ($rows as $row) {
            foreach ($columns as $column) {
                $parameters[] = array_key_exists($column, $row) ? $row[$column] : '';
            }
        }

        $this->connection->executeStatement(
            sprintf(
                'INSERT INTO %s (%s) VALUES %s',
                $this->table,
                implode(', ', $columns),
                implode(', ', array_fill(0, count($rows), $tuple))
            ),
            $parameters
        );
    }

    /**
     * Put each row's outcome back into its `context`, and drop the column.
     *
     * @param array<int, array<string, mixed>> $rows
     *   Rows from `toRow()`.
     *
     * @return array<int, array<string, mixed>>
     *   The rows, for a table without the column.
     */
    private function foldOutcomeIntoContext(array $rows): array
    {
        return array_map(static function (array $row): array {
            $outcome = $row['outcome'] ?? null;
            unset($row['outcome']);

            if (is_string($outcome)) {
                $context = json_decode((string) $row['context'], true);
                $context = is_array($context) ? $context : [];
                $context[Outcome::KEY] = $outcome;
                $row['context'] = json_encode($context, JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR) ?: '{}';
            }

            return $row;
        }, $rows);
    }

    /**
     * What `$outcomeColumnMissing` is keyed by for this handler's table.
     */
    private function outcomeMemoKey(): string
    {
        return self::tableMemoKey($this->connection->getParams(), $this->table) ?? 'object:' . spl_object_id($this);
    }

    /**
     * Rows per statement that keep it under 999 bound parameters.
     *
     * SQLite's historical limit, and the lowest of the platforms supported.
     * MySQL and PostgreSQL take far more, but one fixed rule is one code path,
     * and past a few dozen rows per statement the round trip is already paid
     * for: fifteen columns makes it 66.
     *
     * @param array<string, mixed> $row
     *   A representative row.
     */
    private function insertChunkSize(array $row): int
    {
        return max(1, intdiv(999, max(1, count($row))));
    }

    /**
     * Delete rows older than `retention_days`, in batches.
     *
     * A log table that only grows is a support ticket six months out, and
     * nothing in a library can promise an operator has a cron. So the delete
     * runs from here on a probability, and `bin/firewall-log-prune` runs it
     * deterministically for deployments that would rather schedule it —
     * set `prune_probability: 0` to leave pruning entirely to the script.
     *
     * In batches of `prune_batch_size`, because one statement was unbounded.
     * The first prune after rows begin leaving the window -- retention just
     * enabled, or lowered, or pruning off for a while -- deleted the whole
     * backlog at once: 2.17M rows took 25.9 s on MariaDB, inside a request
     * that had already sent its response, holding row locks over most of a
     * table every other request was inserting into (#459). Selecting ids and
     * then deleting them is the portable form: DBAL has no `LIMIT` on a
     * `DELETE`, and the platforms disagree on how to write one.
     *
     * @param int|null $maxBatches
     *   Stop after this many batches. NULL runs until nothing is left, which
     *   is what the CLI and a host's cron want; a flush passes `1`.
     *
     * @return int|null
     *   Number of rows deleted, 0 when retention is off, or NULL when the
     *   delete could not run — a distinction `bin/firewall-log-prune` reports
     *   as a failure rather than as a quiet success.
     */
    public function prune(?int $maxBatches = null): ?int
    {
        if ($this->retentionDays <= 0) {
            return 0;
        }

        if (!$this->connect()) {
            return null;
        }

        $cutoff = $this->retentionCutoff();
        $deleted = 0;
        $batches = 0;

        try {
            do {
                // Oldest first, which is a range on the `logged_at` index, so
                // finding a batch costs the batch rather than the table.
                $ids = $this->connection->createQueryBuilder()
                    ->select('id')
                    ->from($this->table)
                    ->where('logged_at < :cutoff')
                    ->setParameter('cutoff', $cutoff)
                    ->orderBy('logged_at')
                    ->setMaxResults($this->pruneBatchSize)
                    ->executeQuery()
                    ->fetchFirstColumn();

                if ($ids === []) {
                    break;
                }

                // Written into the statement rather than bound. They are
                // integers this method just read, and a bound list of 1000 is
                // over the 999 parameters older SQLite allows.
                $queryBuilder = $this->connection->createQueryBuilder();
                $deleted += (int) $queryBuilder
                    ->delete($this->table)
                    ->where($queryBuilder->expr()->in('id', array_map(
                        static fn(mixed $id): string => (string) (int) $id,
                        $ids
                    )))
                    ->executeStatement();

                $batches++;
            } while (count($ids) === $this->pruneBatchSize && ($maxBatches === null || $batches < $maxBatches));
        } catch (\Throwable $throwable) {
            $this->disabled = true;

            $this->getLogger()->error('Failed to prune the firewall log table', [
                'table' => $this->table,
                'error' => $throwable->getMessage(),
                // Committed already: each batch is its own statement, so what
                // went before the failure stays gone.
                'deleted_before_failure' => $deleted,
            ]);

            return null;
        }

        if ($deleted > 0) {
            $this->getLogger()->info('Pruned firewall log records', [
                'table' => $this->table,
                'retention_days' => $this->retentionDays,
                'deleted' => $deleted,
                'batches' => $batches,
            ]);
        }

        return $deleted;
    }

    /**
     * Count the rows `prune()` would delete, without deleting them.
     *
     * @return int|null
     *   Number of rows outside the retention window, 0 when retention is off,
     *   or NULL when the table could not be read.
     */
    public function countPrunable(): ?int
    {
        if ($this->retentionDays <= 0) {
            return 0;
        }

        if (!$this->connect()) {
            return null;
        }

        try {
            return $this->countRows(
                $this->connection->createQueryBuilder()
                    ->from($this->table)
                    ->where('logged_at < :cutoff')
                    ->setParameter('cutoff', $this->retentionCutoff())
            );
        } catch (\Throwable $throwable) {
            $this->reportFailure('Failed to count prunable firewall log records', $throwable);

            return null;
        }
    }

    /**
     * Return the timestamp before which rows are outside the retention window.
     */
    private function retentionCutoff(): int
    {
        return time() - ($this->retentionDays * 86400);
    }

    /**
     * Return the table this handler writes to.
     */
    public function getTable(): string
    {
        return $this->table;
    }

    /**
     * Return the retention window, in days. `0` means keep everything.
     */
    public function getRetentionDays(): int
    {
        return $this->retentionDays;
    }

    /**
     * Return the connection this handler was configured with, if any.
     *
     * @return array<string, mixed>|Connection|null
     *   Parameters as normalised by the constructor, or NULL when the handler
     *   declares none and will fall back on the storage connection.
     */
    public function getConnectionParameters(): array|Connection|null
    {
        return $this->connectionParameters;
    }

    /**
     * Log this handler's own failures somewhere that is not this handler.
     *
     * `DatabaseTrait` logs through `getLogger()`, and the firewall logger is
     * the one holding *this* handler. Left alone, a failed insert would be
     * reported through the handler that just failed, which would fail again
     * and report that — unbounded recursion triggered by exactly the outage
     * the message is trying to describe. Overriding the trait's accessor
     * (a class method wins over a trait method) redirects every such line,
     * including the trait's own connection diagnostics, to the PHP error log.
     *
     * Warnings as well as errors (#464). At `Error` only, the two warnings this
     * handler has -- the table is behind the declared schema, and retention is
     * behind the rows -- went nowhere, though each is the only way an operator
     * learns to run `bin/firewall-migrate` or `bin/firewall-log-prune`. Both
     * are once per process, so neither can flood the log.
     */
    protected function getLogger(): Logger
    {
        if (!$this->internalLogger instanceof Logger) {
            $this->internalLogger = new Logger('firewall.log-handler');
            $this->internalLogger->pushHandler(new ErrorLogHandler(ErrorLogHandler::OPERATING_SYSTEM, Level::Warning));
        }

        return $this->internalLogger;
    }

    /**
     * Open the connection, once, on first use.
     *
     * Lazily, rather than in the constructor, for two reasons. The handler is
     * built during `Firewall::create()`, so a constructor that threw would
     * take the whole firewall down because its *log* destination was
     * unreachable — failing closed on a diagnostic. And a request that logs
     * nothing (every allowed request, at the default level) should not pay
     * for a connection it never uses.
     *
     * @return bool
     *   TRUE when the connection is usable.
     */
    private function connect(): bool
    {
        if ($this->disabled) {
            return false;
        }

        if ($this->connectionAttempted) {
            return true;
        }

        $this->connectionAttempted = true;

        $connection = $this->connectionParameters;

        if ($connection === null) {
            $this->disabled = true;
            DegradedBackends::record('firewall log', self::class, 'no `connection` configured');
            // Reported rather than thrown: a log destination that cannot be
            // reached must not take the firewall down with it. But a config
            // that declares this handler and forgets its `connection` looks
            // complete and would otherwise just never produce a table, so the
            // message says exactly what is missing.
            $this->getLogger()->error('Firewall log handler has no `connection` configured, so it can write nowhere and is disabled', [
                'table' => $this->table,
            ]);

            return false;
        }

        try {
            $this->createConnection($connection);
        } catch (\Throwable $throwable) {
            // Already described by `DatabaseTrait`, which redacts the target.
            $this->disabled = true;

            // Also recorded, so `Firewall::getDegradedBackends()` can say the
            // log table is unreachable. Without it, the only signal is a line
            // in whichever log still works -- and the whole point of this
            // handler is that the log is the thing being written here (#277).
            DegradedBackends::record('firewall log', self::class, $throwable->getMessage());

            return false;
        }

        return true;
    }

    /**
     * The additive schema changes this handler's table is missing.
     *
     * Connects first. The storage classes connect in their constructors, so the
     * trait's version works for them; this handler connects on its first write,
     * deliberately, so that an unreachable log database does not take the
     * firewall down at startup. A status page has written nothing, which is
     * exactly when this is asked -- and reaching for the connection there was a
     * fatal `Error`, not an `Exception`, so a host catching `\Exception` did not
     * catch it either (#277).
     *
     * **An empty array means the schema is current, or that the database could
     * not be reached.** The two are not the same fact and this cannot tell them
     * apart, so it does not try: a database that could not be reached is
     * recorded, and `Firewall::getDegradedBackends()` reports it. Reporting a
     * healthy schema for a database nobody can reach is the false clean bill of
     * health that #260 and #273 both exist to prevent, so the answer lives
     * where it can be given honestly rather than being guessed at here.
     *
     * @return array<int, array{table: string, kind: string, name: string, sql: array<int, string>, safe: bool, reason: string}>
     *   Missing columns and indexes, or empty.
     */
    public function pendingSchemaChanges(): array
    {
        if (!$this->connect()) {
            return [];
        }

        return $this->connectedPendingSchemaChanges();
    }

    /**
     * Add the columns and indexes this handler's table is missing.
     *
     * Connects first, for the reason above. A database it cannot reach is
     * recorded and nothing is applied.
     *
     * @return array<int, array{table: string, kind: string, name: string, sql: array<int, string>, safe: bool, reason: string, applied: bool}>
     *   Every pending change, each marked with whether it ran.
     */
    public function migrateSchema(): array
    {
        if (!$this->connect()) {
            return [];
        }

        $results = $this->connectedMigrateSchema();

        // A table that just gained `outcome` is written with it from now on.
        unset(self::$outcomeColumnMissing[$this->outcomeMemoKey()]);

        return $results;
    }

    /**
     * Turn a Monolog record into a row for the log table.    /**
     * Turn a Monolog record into a row for the log table.
     *
     * @param LogRecord $logRecord
     *   The record being written.
     *
     * @return array<string, mixed>
     *   Column values, keyed by column name.
     */
    private function toRow(LogRecord $logRecord): array
    {
        $context = self::redact($logRecord->context);

        $row = [
            'logged_at' => $logRecord->datetime->getTimestamp(),
            'level' => $logRecord->level->getName(),
            'level_value' => $logRecord->level->value,
            'channel' => $logRecord->channel,
            'message' => $logRecord->message,
        ];

        foreach (self::PROMOTED_CONTEXT_KEYS as $key) {
            $value = $context[$key] ?? '';
            unset($context[$key]);

            $row[$key] = is_scalar($value) ? (string) $value : '';
        }

        // Only a verdict the firewall itself names. Anything else under the
        // key -- a custom plugin's own `outcome` -- stays in `context`, where
        // it cannot be longer than the column or collide with the vocabulary.
        $outcome = $context[Outcome::KEY] ?? null;
        $row['outcome'] = null;
        if (is_string($outcome) && Outcome::tryFrom($outcome) instanceof Outcome) {
            $row['outcome'] = $outcome;
            unset($context[Outcome::KEY]);
        }

        // The remainder, so a column that was never promoted — `mode`,
        // `provider`, whatever a custom plugin adds — is still queryable by
        // whatever JSON support the database has, and readable regardless.
        $row['context'] = json_encode(
            array_merge($context, $logRecord->extra),
            JSON_UNESCAPED_SLASHES | JSON_PARTIAL_OUTPUT_ON_ERROR
        ) ?: '{}';

        return $row;
    }

    /**
     * Replace values whose names are on the redaction list.
     *
     * A table is a more durable place to leak a session cookie than a file
     * that rotates away, so the list `LoggingFactory` already applies to
     * rule-match logging is applied again here, over the whole context —
     * covering context a plugin assembled itself rather than through
     * `EvaluateTrait`. Names are dotted paths, matching how the list is
     * written: a nested `['header' => ['cookie' => …]]` is tested as
     * `header.cookie`.
     *
     * @param array<mixed, mixed> $context
     *   Record context.
     * @param string $prefix
     *   Dotted path of the parent, when recursing.
     *
     * @return array<mixed, mixed>
     *   The context with redacted values replaced.
     */
    private static function redact(array $context, string $prefix = ''): array
    {
        $redacted = [];

        foreach ($context as $key => $value) {
            $path = $prefix === '' ? (string) $key : $prefix . '.' . $key;

            if (LoggingFactory::shouldRedactVariable($path)) {
                $redacted[$key] = '[REDACTED]';
                continue;
            }

            $redacted[$key] = is_array($value) ? self::redact($value, $path) : $value;
        }

        return $redacted;
    }

    /**
     * Run the retention delete on a fraction of flushes.
     *
     * A winning flush deletes enough batches to cover what it wrote, in
     * expectation: with a probability `p` and batches of `b`, a flush of `n`
     * rows runs `ceil(n / (p * b))` of them, so `p` flushes in every one delete
     * at least the `n` each wrote. One batch, which is all a flush ran before,
     * removes `p * b` -- ten rows with the defaults -- so any site whose
     * logging requests wrote more than that grew the table forever, and said
     * nothing (#464).
     *
     * Capped at `prune_max_batches`, because the uncapped figure is unbounded
     * in `p`: one in a million and a single row would ask a thousand batches
     * of whichever request drew the roll, which is the unbounded delete #459
     * removed. The cap is where keeping up stops being guaranteed -- a hundred
     * rows a flush with the defaults -- and past it, the notice below says so.
     *
     * @param int $written
     *   Rows the flush just wrote.
     */
    private function pruneIfDue(int $written): void
    {
        if ($this->retentionDays <= 0 || $this->pruneProbability <= 0.0) {
            return;
        }

        // `mt_rand()` rather than `random_int()`: this decides whether to run
        // housekeeping, not anything an attacker gains from predicting, and it
        // is on the request path.
        if (mt_rand(1, PHP_INT_MAX) / PHP_INT_MAX > $this->pruneProbability) {
            return;
        }

        $batches = (int) min(
            $this->pruneMaxBatches,
            max(1, ceil($written / ($this->pruneProbability * $this->pruneBatchSize)))
        );

        $deleted = $this->prune($batches);

        // Every batch came back full, so rows older than the window are still
        // waiting. A warning, because it is the level that reaches anyone: see
        // getLogger().
        if ($deleted !== null && $deleted >= $batches * $this->pruneBatchSize && !isset(self::$backlogReported[$this->table])) {
            self::$backlogReported[$this->table] = true;

            $this->getLogger()->warning('Firewall log retention is behind: rows older than retention_days remain', [
                'table' => $this->table,
                'retention_days' => $this->retentionDays,
                'prune_batch_size' => $this->pruneBatchSize,
                'prune_max_batches' => $this->pruneMaxBatches,
                'hint' => 'Run bin/firewall-log-prune to clear the backlog, or raise prune_max_batches or prune_probability.',
            ]);
        }
    }

    /**
     * Report a failure and stop writing, so one outage is one message.
     *
     * @param string $message
     *   What was being attempted.
     * @param \Throwable $throwable
     *   The failure.
     */
    private function reportFailure(string $message, \Throwable $throwable): void
    {
        $this->disabled = true;

        $this->getLogger()->error($message, [
            'table' => $this->table,
            'error' => $throwable->getMessage(),
        ]);
    }

    /**
     * Build an index name scoped to the configured table.
     *
     * Index names are schema-wide on PostgreSQL, so two handlers writing to
     * two tables in one database would collide on a bare `logged_at`.
     *
     * @param string $column
     *   Column the index covers.
     *
     * @return string
     *   Index name.
     */
    private function indexName(string $column): string
    {
        return $this->table . '_' . $column . '_idx';
    }

    /**
     * Resolve a configured level to a Monolog `Level`.
     *
     * `LoggingFactory` rewrites `Monolog\Level::Warning` strings found in the
     * top level of `args`, but this handler takes one associative array, so
     * its `level` is nested a layer deeper than that pass reaches. Accepting
     * the same spelling here keeps the YAML consistent with every other
     * handler rather than making this one the exception.
     *
     * @param mixed $level
     *   A `Level`, a level name, a Monolog integer, or a
     *   `Monolog\Level::Warning` string.
     *
     * @return Level
     *   The resolved level, defaulting to `Warning`.
     */
    private function resolveLevel(mixed $level): Level
    {
        if ($level instanceof Level) {
            return $level;
        }

        if (is_int($level)) {
            return Level::tryFrom($level) ?? Level::Warning;
        }

        if (!is_string($level) || $level === '') {
            return Level::Warning;
        }

        $prefix = Level::class . '::';

        if (str_starts_with($level, $prefix)) {
            $level = substr($level, strlen($prefix));
        }

        try {
            return Level::fromName($level);
        } catch (\Throwable) {
            return Level::Warning;
        }
    }
}
