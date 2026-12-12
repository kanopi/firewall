<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Storage;

use Doctrine\DBAL\Exception\DeadlockException;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\DBAL\Schema\Column;
use Doctrine\DBAL\Schema\Index;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\Type;
use Kanopi\Firewall\Traits\AddressMatchTrait;
use Kanopi\Firewall\Traits\DatabaseTrait;
use Symfony\Component\HttpFoundation\Request;

/**
 * Connection to Database Storage related items.
 */
class DatabaseStorage extends AbstractStorageBase implements QueryableStorageInterface, AtomicAddInterface
{
    use AddressMatchTrait;
    use DatabaseTrait;

    /**
     * How many times `add()` tries a claim that keeps losing a deadlock.
     */
    private const DEADLOCK_ATTEMPTS = 3;

    /**
     * Whether `add()` claims with `ON CONFLICT DO NOTHING`; NULL until asked.
     */
    private ?bool $onConflict = null;

    /**
     * Constructs a new DatabaseStorage Object.
     *
     * @param array<string, mixed> $config
     *   Storage configuration, including the `connection` parameters.
     *
     * @throws \Kanopi\Firewall\Exception\StorageConnectionException
     *   When the database cannot be reached or its schema cannot be prepared.
     *   Construction fails loudly rather than handing back an object whose
     *   first query dies on an uninitialized property (#144), matching how
     *   `FileStorage` already refuses a backing file it cannot use.
     */
    public function __construct(array $config)
    {
        // The connection is genuinely optional here -- a caller that injects it
        // after load, or a misconfiguration -- and createConnection() below
        // already reports its absence as a StorageConnectionException.
        // `normalizeConnectionParameters()` gives back NULL rather than
        // reaching for a key that may not be there, so no PHP warning lands in
        // front of the message that explains the real problem.
        $config['connection'] = self::normalizeConnectionParameters($config['connection'] ?? null) ?? [];

        parent::__construct($config);
        $this->config['storage_table'] ??= 'firewall_storage';
        $this->config['offenses_table'] ??= 'firewall_offenses';
        $this->schemaCheckProbability = self::normalizeSchemaCheckProbability(
            $config['schema_check_probability'] ?? null
        );

        $this->createConnection($config['connection']);
        $this->getLogger()->info('Database storage initialized', [
            'storage_table' => $this->config['storage_table'],
            'offenses_table' => $this->config['offenses_table'],
        ]);
    }

    /**
     * Get the storage table.
     */
    protected function getStorageTables(): array
    {
        return [
            new Table(
                $this->config['storage_table'],
                [
                    new Column('remote_address', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('plugin', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('event_id', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('timestamp', Type::getType('integer'), ['unsigned' => true, 'default' => 0]),
                    new Column('request', Type::getType('text'), ['default' => '']),
                    new Column('expire', Type::getType('integer'), ['unsigned' => true, 'length' => 10, 'default' => 0]),
                    new Column('metadata', Type::getType('text'), ['default' => ''])
                ], // Columns.
                [
                    new Index('remote_address', ['remote_address'], true, true),
                ], // Indexes.
            ),
            new Table(
                $this->config['offenses_table'],
                [
                    new Column('id', Type::getType('integer'), ['autoincrement' => true]),
                    new Column('remote_address', Type::getType('string'), ['length' => 255, 'default' => '']),
                    new Column('timestamp', Type::getType('integer'), ['unsigned' => true, 'default' => 0]),
                ],
                [
                    new Index('idx', ['id'], true, true),
                    new Index('remote_address_x', ['remote_address'], false, false),
                ]
            )
        ];
    }

    /**
     * {@inheritdoc}
     */
    public function recordOffense(string $key): bool
    {
        try {
            $this->connection->insert($this->config['offenses_table'], [
                'remote_address' => $key,
                'timestamp' => strtotime(date('c')),
            ]);
            $this->getLogger()->debug('Recorded offense', [
                'remote_address' => $key,
                'timestamp' => date('c'),
            ]);
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to record offense', [
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function set(string $key, array $value, int $expire = 0): bool
    {
        // Read before the try, so the tail of this method cannot see it undefined.
        $isBlockRecord = isset($value['request']);

        try {
            $data = $this->storageRow($key, $value, $expire);
            if ($this->exists($key)) {
                $this->updateRow($key, $data, $expire);
            } else {
                try {
                    $this->connection->insert($this->config['storage_table'], $data);
                    $this->getLogger()->debug('Inserted new entry in database storage', [
                        'key' => $key,
                        'table' => $this->config['storage_table'],
                        'expire' => $expire,
                    ]);
                } catch (UniqueConstraintViolationException) {
                    // Another request wrote this key between `exists()` and here: two
                    // requests from one address blocked at the same moment, which a
                    // scanner's parallel burst makes routine. Both blocks are right, so
                    // this one becomes the update it would have been a moment later.
                    // It used to be logged at `error`, return FALSE, log "Failed to
                    // block IP" on top, and skip `recordOffense()`, so escalation saw
                    // one offense fewer than there were (#486).
                    $this->updateRow($key, $data, $expire);
                }
            }
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to set value in database storage', [
                'key' => $key,
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        // Only for an actual block. The offenses table drives repeat-offender
        // escalation and is never pruned, so counting a consumed challenge solution
        // as an offense would file a permanent row under a key that is a hash rather
        // than an address, growing the table once per solved challenge, forever.
        if ($isBlockRecord) {
            $this->recordOffense($key);
        }

        return true;
    }

    /**
     * {@inheritdoc}
     *
     * An `INSERT` that the primary key on `remote_address` makes atomic; see
     * `insertIfAbsent()` for how each database reports "already there". A row
     * that is there but expired, waiting for `expire()`, is deleted -- only if
     * it is still expired, in the same statement -- and the insert tried once
     * more. If a concurrent call takes the key in between, the second insert
     * finds it taken and this call lost, which is correct.
     *
     * Records no offense: `set()` only does for a block record, and nothing
     * written through here is one.
     */
    public function add(string $key, array $value, int $expire = 0): ?bool
    {
        try {
            $data = $this->storageRow($key, $value, $expire);

            for ($attempt = 1;; $attempt++) {
                try {
                    return $this->claim($key, $data);
                } catch (DeadlockException $deadlockException) {
                    // InnoDB's documented three-session deadlock: one caller
                    // deletes an expired row while others wait to insert the
                    // same key, and when the delete commits, two of the waiters
                    // deadlock. The victim's statement is rolled back, so asking
                    // again gives the real answer, where the exception used to
                    // make this NULL. Eight processes racing for one expired
                    // row on MariaDB got a NULL about one run in twenty-five
                    // (#515).
                    if ($attempt >= self::DEADLOCK_ATTEMPTS) {
                        throw $deadlockException;
                    }
                }
            }
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to add value to database storage', [
                'key' => $key,
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);

            return null;
        }
    }

    /**
     * Take a key: insert, or replace a row that has expired.
     *
     * Every statement commits on its own, so a caller may run this again after
     * a deadlock without having changed anything it would need to undo.
     *
     * @param array<string, mixed> $data
     *   A row from `storageRow()`.
     *
     * @return bool
     *   TRUE when this call took the key, FALSE when a live row holds it.
     *
     * @phpstan-impure
     *   It writes: a second call for the same row answers differently.
     */
    protected function claim(string $key, array $data): bool
    {
        if ($this->insertIfAbsent($data)) {
            return true;
        }

        $freed = $this->connection->createQueryBuilder()
            ->delete($this->config['storage_table'])
            ->where('remote_address = :remote_address')
            ->andWhere('expire > 0')
            ->andWhere('expire < :now')
            ->setParameter('remote_address', $key)
            ->setParameter('now', time())
            ->executeStatement();

        return $freed > 0 && $this->insertIfAbsent($data);
    }

    /**
     * Insert a row, and say whether the key was free.
     *
     * @param array<string, mixed> $data
     *   A row from `storageRow()`.
     *
     * @return bool
     *   TRUE when inserted, FALSE when the key was already taken.
     *
     * @phpstan-impure
     *   It writes: a second call for the same row answers differently.
     */
    private function insertIfAbsent(array $data): bool
    {
        if ($this->claimsWithOnConflict()) {
            // A taken key is not an error here, so nothing fails. On PostgreSQL
            // a failed INSERT aborts the transaction it runs in, and a host can
            // hand this class its own connection mid-transaction: a replayed
            // challenge solution cost the host its transaction, the DELETE
            // below failed with it, and `add()` answered NULL. Each refusal
            // also wrote a duplicate-key ERROR to the server log (#509).
            $columns = array_keys($data);
            $inserted = $this->connection->executeStatement(
                sprintf(
                    'INSERT INTO %s (%s) VALUES (%s) ON CONFLICT (remote_address) DO NOTHING',
                    $this->config['storage_table'],
                    implode(', ', $columns),
                    implode(', ', array_fill(0, count($columns), '?'))
                ),
                array_values($data)
            );
            if ($inserted === 0) {
                return false;
            }
        } else {
            // MySQL and MariaDB roll back only the statement on a duplicate key.
            // `INSERT IGNORE` would also swallow errors that are not "taken",
            // and the affected-row count of `ON DUPLICATE KEY UPDATE` depends on
            // the CLIENT_FOUND_ROWS flag of a connection the host may own: with
            // it set, a duplicate counts as 1 and both callers would win.
            try {
                $this->connection->insert($this->config['storage_table'], $data);
            } catch (UniqueConstraintViolationException) {
                return false;
            }
        }

        $this->getLogger()->debug('Added new entry to database storage', [
            'key' => $data['remote_address'] ?? null,
            'table' => $this->config['storage_table'],
        ]);

        return true;
    }

    /**
     * Whether the database takes `INSERT ... ON CONFLICT DO NOTHING`.
     *
     * PostgreSQL has since 9.5, older than DBAL 4 supports. SQLite has since
     * 3.24, and PHP can be linked against an older system library, where the
     * statement would be a syntax error on every call.
     */
    private function claimsWithOnConflict(): bool
    {
        if ($this->onConflict !== null) {
            return $this->onConflict;
        }

        $platform = $this->connection->getDatabasePlatform();

        return $this->onConflict = $platform instanceof PostgreSQLPlatform
            || ($platform instanceof SQLitePlatform
                && version_compare($this->connection->getServerVersion(), '3.24.0', '>='));
    }

    /**
     * Overwrite the row for a key.
     *
     * @param array<string, mixed> $data
     *   A row from `storageRow()`.
     */
    private function updateRow(string $key, array $data, int $expire): void
    {
        $this->connection->update(
            $this->config['storage_table'],
            $data,
            [
                'remote_address' => $key,
            ]
        );
        $this->getLogger()->debug('Updated existing entry in database storage', [
            'key' => $key,
            'table' => $this->config['storage_table'],
            'expire' => $expire,
        ]);
    }

    /**
     * The row `set()` and `add()` write for a key.
     *
     * @param array<string, mixed> $value
     *   What the caller stores.
     *
     * @return array<string, mixed>
     *   Column values for the storage table.
     *
     * @throws \JsonException
     *   When the request cannot be encoded.
     */
    private function storageRow(string $key, array $value, int $expire): array
    {
        // Pre-fix this used `@serialize(...)`, so any future caller who
        // unserialize()'d the column would have a CWE-502 PHP Object
        // Injection sink fed by the row's content. `serializeRequest()`
        // returns a plain array (scalars + nested arrays + headers/
        // cookies bags pre-flattened to arrays), which JSON round-trips
        // cleanly. The `@` is dropped — json_encode failures should be
        // logged and abort the write rather than store a "false" string
        // silently.
        //
        // `set()` is the interface's general key/value write, not only the
        // block-record writer, and this implementation used to assume otherwise.
        // `Firewall::consumeSingleUseSolution()` stores `['consumed_at' => ...]`
        // through it to make a solved challenge single-use, and that value has no
        // request, no timestamp, no plugin and no event id.
        //
        // Measured on a site using database storage: reading those keys
        // unconditionally emitted two PHP warnings, and with `display_errors` on
        // they were written into the challenge endpoint's response *ahead of its
        // JSON body*, so the browser's JSON.parse() failed and the interstitial
        // reported "Verification failed" on a challenge the visitor had in fact
        // just passed. The insert then failed anyway on `plugin`, which is NOT
        // NULL with no default, so `set()` returned FALSE and stored nothing --
        // the replay guard recorded no solution and a solved token stayed
        // replayable until it expired. `InMemoryStorage` and `FileStorage` store
        // the array as given and had neither problem.
        //
        // The defaults are supplied here rather than added to the schema because
        // `getStorageTables()` only runs when the table is missing, so a column
        // default would not reach any installation already carrying this table.
        $value['request'] = json_encode(
            $value['request'] ?? null,
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );

        // Accepts what the block path sends (an ISO-8601 string from
        // `getStorageData()`), a Unix timestamp, or nothing at all. A failed parse
        // used to store 0, which reads back as 1970.
        $timestamp = $value['timestamp'] ?? null;
        $value['timestamp'] = is_numeric($timestamp)
            ? (int) $timestamp
            : (strtotime((string) $timestamp) ?: time());

        // Both are NOT NULL in `getStorageTables()`.
        $value['plugin'] ??= '';
        $value['event_id'] ??= '';

        $data = array_merge(
            $value,
            [
                'remote_address' => $key,
                'expire' => $expire > 0 ? time() + $expire : $expire,
            ]
        );
        $data['metadata'] = json_encode($data);
        return $this->enforceTableData($this->config['storage_table'], $data);
    }

    /**
     * {@inheritdoc}
     */
    public function delete(string $key): bool
    {
        try {
            $affected = $this->connection->delete($this->config['storage_table'], [
                'remote_address' => $key,
            ]);

            if ($affected > 0) {
                $this->getLogger()->debug('Deleted entry from database storage', [
                    'key' => $key,
                    'table' => $this->config['storage_table'],
                ]);
            }
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to delete from database storage', [
                'key' => $key,
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function get(string $key, mixed $default = null): mixed
    {
        if ($this->exists($key)) {
            try {
                $count = $this->connection->createQueryBuilder()
                    ->select('*')
                    ->from($this->config['storage_table'])
                    ->where('remote_address = :remote_address')
                    ->setParameter('remote_address', $key)
                    ->executeQuery();
                $row = $count->fetchAssociative();

                return is_array($row) ? $this->hydrateRow($row) : $row;
            } catch (\Exception $exception) {
                $this->getLogger()->error('Failed to get entry from database storage', [
                    'table' => $this->config['storage_table'],
                    'key' => $key,
                    'error' => $exception->getMessage(),
                ]);
            }
        }

        return $default;
    }

    /**
     * {@inheritdoc}
     */
    public function reset(): bool
    {
        try {
            $affected = $this->connection->delete($this->config['storage_table']);
            $this->getLogger()->info('Database storage reset', [
                'table' => $this->config['storage_table'],
                'entries_cleared' => $affected,
            ]);
            return true;
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to reset database storage', [
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);
        }

        return false;
    }

    /**
     * {@inheritdoc}
     */
    public function exists(string $key): bool
    {
        try {
            $results = $this->connection->createQueryBuilder()
                ->select('remote_address')
                ->from($this->config['storage_table'])
                ->where('remote_address = :remote_address')
                ->setParameter('remote_address', $key)
                ->executeQuery()
                ->fetchAllAssociative();
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to check if key exists', [
                'table' => $this->config['storage_table'],
                'key' => $key,
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        return $results !== [];
    }

    /**
     * {@inheritdoc}
     */
    public function expire(): bool
    {
        try {
            $result = $this->connection->createQueryBuilder()
                ->delete($this->config['storage_table'])
                ->where('expire < :expire AND expire > 0')
                ->setParameter('expire', time())
                ->executeQuery();

            $affected = $result->rowCount();
            if ($affected > 0) {
                $this->getLogger()->debug('Cleared expired entries from database storage', [
                    'table' => $this->config['storage_table'],
                    'entries_cleared' => $affected,
                ]);
            }
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to clear expired entries', [
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function addToExpire(string $key, int $amount): bool
    {
        try {
            // Pre-fix this string-concatenated a `' u'` alias onto the
            // table name to satisfy `u.expire` qualified column references
            // and carried a phpstan-ignore comment to mask the type
            // complaint. That route bypasses DBAL's identifier-quoting
            // path, which is fine for the safe table names we ship but
            // breaks on reserved words, schema-qualified names, or any
            // identifier that needs quoting. DBAL handles unqualified
            // column names in `set()` and `where()` without the alias.
            $result = $this->connection->createQueryBuilder()
                ->update($this->config['storage_table'])
                ->set('expire', 'expire + :expire')
                ->where('remote_address = :remote_address')
                ->andWhere('expire > 0')
                ->setParameter('remote_address', $key)
                ->setParameter('expire', $amount)
                ->executeQuery()
                ->fetchAllAssociative();

            if ($result !== []) {
                $this->getLogger()->debug('Extended expiration time', [
                    'key' => $key,
                    'table' => $this->config['storage_table'],
                    'additional_seconds' => $amount,
                ]);
            }
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to extend expiration', [
                'key' => $key,
                'table' => $this->config['storage_table'],
                'error' => $exception->getMessage(),
            ]);
            return false;
        }

        return true;
    }

    /**
     * {@inheritdoc}
     */
    public function countOffenses(string $key, int $start = 0, int $end = PHP_INT_MAX): int
    {
        try {
            // Counted by the database. Pre-fix this selected every matching
            // row and counted them in PHP, and a client blocked for months can
            // have thousands -- `listOffenses()` right below already limits
            // and orders in SQL for exactly that reason.
            return $this->countRows(
                $this->connection->createQueryBuilder()
                    ->from($this->config['offenses_table'])
                    ->where('remote_address = :remote_address')
                    ->andWhere('timestamp >= :start AND timestamp <= :end')
                    ->setParameter('remote_address', $key)
                    ->setParameter('start', self::clampTimestampBound($start))
                    ->setParameter('end', self::clampTimestampBound($end))
            );
        } catch (\Exception $exception) {
            // Logged, not swallowed. Pre-fix this was a bare
            // `catch (\Exception) { return 0; }` -- the only method in this
            // class that reported nothing -- and it hid a PostgreSQL failure
            // that made every count zero. A count that cannot be taken is not
            // the same fact as a count of none.
            $this->getLogger()->error('Failed to count offenses', [
                'table' => $this->config['offenses_table'],
                'key' => $key,
                'error' => $exception->getMessage(),
            ]);

            return 0;
        }
    }

    /**
     * {@inheritdoc}
     */
    public function listOffenses(string $key, int $start = 0, int $end = PHP_INT_MAX, int $limit = 50): array
    {
        try {
            $builder = $this->connection->createQueryBuilder()
                ->select('timestamp')
                ->from($this->config['offenses_table'])
                ->where('remote_address = :remote_address')
                ->andWhere('timestamp >= :start AND timestamp <= :end')
                ->setParameter('remote_address', $key)
                ->setParameter('start', self::clampTimestampBound($start))
                ->setParameter('end', self::clampTimestampBound($end))
                // Ordered and limited by the database rather than in PHP: a client
                // that has been blocked for months can have thousands of rows, and
                // the caller only ever wants the recent end of that.
                ->orderBy('timestamp', 'DESC');

            if ($limit > 0) {
                $builder->setMaxResults($limit);
            }

            $results = $builder->executeQuery()->fetchFirstColumn();
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to list offenses from database storage', [
                'table' => $this->config['offenses_table'],
                'key' => $key,
                'error' => $exception->getMessage(),
            ]);

            return [];
        }

        return array_map(intval(...), $results);
    }

    /**
     * Return a stored row with the columns `set()` encoded decoded again.
     *
     * `set()` JSON-encodes `request` so the row can hold it in a text column.
     * Nothing decoded it on the way back, so what a caller stored as an array
     * came back as a string and every reader that (reasonably) tested
     * `is_array($value['request'])` silently saw nothing.
     *
     * That is not cosmetic: `request` is the whole record of *why* a client was
     * blocked -- the method, path, URI, query and headers of the request that
     * tripped the rule. Any UI built on it renders empty against database
     * storage while working perfectly against `FileStorage` and
     * `InMemoryStorage`, which keep the array as given. The admin block list
     * showing a blank path column is the visible half; a blocked-client detail
     * view is the half that shows nothing at all.
     *
     * Only `request` is decoded. `metadata` is a debug blob `set()` synthesises
     * from the row itself rather than anything a caller handed in, so it has no
     * round-trip to honour.
     *
     * @param array<string, mixed> $row
     *   A row as fetched from the storage table.
     *
     * @return array<string, mixed>
     *   The row, with `request` back in the shape it was stored in.
     */
    private function hydrateRow(array $row): array
    {
        // `enforceTableData()` drops every key that has no column, so a value a
        // caller passed to `set()` which the schema does not model is not stored as
        // a field at all -- it survives only inside `metadata`, which `set()`
        // encodes from the full array *before* the stripping happens.
        //
        // `reason` is the one that matters in practice: it is what an administrator
        // typed to explain a manual block, so it is the entire answer to "why is
        // this client blocked", and on database storage it was written and then
        // never readable again. Restoring only the keys the row is missing means
        // the columns stay authoritative and `request` is not overwritten with the
        // encoded copy that `metadata` holds.
        if (isset($row['metadata']) && is_string($row['metadata'])) {
            $metadata = json_decode($row['metadata'], true);

            if (is_array($metadata)) {
                foreach ($metadata as $key => $value) {
                    if (!array_key_exists($key, $row)) {
                        $row[$key] = $value;
                    }
                }
            }
        }

        if (!isset($row['request']) || !is_string($row['request'])) {
            return $row;
        }

        // A row written before this fix, or by hand, may hold something that is
        // not JSON. Leaving the raw string in place is what every reader already
        // copes with, so a decode failure is not worth failing the read over.
        $decoded = json_decode($row['request'], true);

        if (json_last_error() === JSON_ERROR_NONE) {
            $row['request'] = $decoded;
        }

        return $row;
    }

    /**
     * {@inheritdoc}
     */
    public function find(string $pattern): array
    {
        if (!$this->isValidPattern($pattern)) {
            $this->getLogger()->warning('Storage find skipped - not a valid address or CIDR range', [
                'pattern' => $pattern,
            ]);
            return [];
        }

        $now = time();

        try {
            $builder = $this->connection->createQueryBuilder()
                ->select('*')
                ->from($this->config['storage_table'])
                // Lapsed-but-uncollected rows are excluded here rather than in
                // PHP so the database does the filtering it is good at, and so
                // an operator is never shown a block that is no longer in force.
                ->where('expire = 0 OR expire >= :now')
                ->setParameter('now', $now);

            // A bare address is an indexed equality lookup — `remote_address`
            // carries a unique index, so this is a single row fetch rather
            // than a table scan. Only a CIDR range needs every candidate
            // pulled back for matching in PHP, because CIDR containment is not
            // portable SQL across MySQL, PostgreSQL and SQLite.
            if (!str_contains($pattern, '/')) {
                $builder->andWhere('remote_address = :remote_address')
                    ->setParameter('remote_address', $pattern);
            }

            $rows = $builder->executeQuery()->fetchAllAssociative();
        } catch (\Exception $exception) {
            $this->getLogger()->error('Failed to search database storage', [
                'table' => $this->config['storage_table'],
                'pattern' => $pattern,
                'error' => $exception->getMessage(),
            ]);
            return [];
        }

        $matches = [];

        foreach ($rows as $row) {
            $address = (string) ($row['remote_address'] ?? '');
            if ($address === '') {
                continue;
            }

            if (!$this->addressMatches($address, $pattern)) {
                continue;
            }

            $expire = (int) ($row['expire'] ?? 0);

            $matches[$address] = [
                'value' => $this->hydrateRow($row),
                'expire' => $expire,
                'expires_at' => $expire > 0 ? date('c', $expire) : null,
                'offenses' => $this->countOffenses($address),
            ];
        }

        $this->getLogger()->debug('Storage find completed', [
            'pattern' => $pattern,
            'candidates' => count($rows),
            'matches' => count($matches),
        ]);

        return $matches;
    }

    /**
     * {@inheritdoc}
     */
    public function deleteMatching(array $patterns): int
    {
        $patterns = $this->validPatterns($patterns);

        if ($patterns === []) {
            return 0;
        }

        // Resolve every pattern to concrete addresses first, then delete by
        // exact key. Two reasons: CIDR containment has no portable SQL form
        // across the supported drivers, and deleting by resolved address keeps
        // the offense cleanup below operating on the same set the storage
        // delete did.
        $addresses = [];

        foreach ($patterns as $pattern) {
            if (!str_contains($pattern, '/')) {
                // Exact addresses do not need resolving. Taking them straight
                // through also means an un-block still works for a row whose
                // expiry has already lapsed, which find() deliberately hides.
                $addresses[$pattern] = true;
                continue;
            }

            try {
                $rows = $this->connection->createQueryBuilder()
                    ->select('remote_address')
                    ->from($this->config['storage_table'])
                    ->executeQuery()
                    ->fetchAllAssociative();
            } catch (\Exception $exception) {
                $this->getLogger()->error('Failed to resolve pattern against database storage', [
                    'table' => $this->config['storage_table'],
                    'pattern' => $pattern,
                    'error' => $exception->getMessage(),
                ]);
                continue;
            }

            foreach ($rows as $row) {
                $address = (string) ($row['remote_address'] ?? '');

                if ($address !== '' && $this->addressMatches($address, $pattern)) {
                    $addresses[$address] = true;
                }
            }
        }

        $deleted = 0;

        foreach (array_keys($addresses) as $address) {
            try {
                $affected = $this->connection->delete($this->config['storage_table'], [
                    'remote_address' => $address,
                ]);
            } catch (\Exception $exception) {
                $this->getLogger()->error('Failed to delete matched record from database storage', [
                    'table' => $this->config['storage_table'],
                    'address' => $address,
                    'error' => $exception->getMessage(),
                ]);
                continue;
            }

            if ($affected > 0) {
                $deleted++;
            }

            // Offenses are cleared alongside the block. Left behind, an
            // address an operator just un-blocked would be escalated straight
            // back to a longer ban by `blocking_escalation` on its next
            // offence, and the un-block would appear not to have worked.
            try {
                $this->connection->delete($this->config['offenses_table'], [
                    'remote_address' => $address,
                ]);
            } catch (\Exception $exception) {
                $this->getLogger()->warning('Deleted the block but failed to clear its offense history', [
                    'table' => $this->config['offenses_table'],
                    'address' => $address,
                    'error' => $exception->getMessage(),
                ]);
            }
        }

        $this->getLogger()->info('Storage records deleted by pattern', [
            'patterns' => $patterns,
            'deleted' => $deleted,
        ]);

        return $deleted;
    }
}
