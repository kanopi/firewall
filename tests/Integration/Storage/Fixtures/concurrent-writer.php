<?php

/**
 * One writer for ConcurrentWritersTest (#515).
 *
 * Builds the storage, says "ready", waits for the go file, makes one write and
 * prints what it returned as JSON. Building the storage before the barrier
 * keeps connection setup out of the race, so the writes land together.
 *
 * Usage: php concurrent-writer.php <spec JSON>
 */

declare(strict_types=1);

$spec = json_decode($argv[1] ?? '', true, 512, JSON_THROW_ON_ERROR);

require $spec['autoload'];

$storage = new $spec['class']($spec['config']);

echo "ready\n";

$deadline = microtime(true) + 30;
while (!file_exists($spec['go'])) {
    if (microtime(true) > $deadline) {
        fwrite(STDERR, "No go signal within 30 seconds\n");
        exit(2);
    }
    usleep(100);
}

$result = match ($spec['op']) {
    'add' => $storage->add($spec['key'], $spec['value'], $spec['expire']),
    'set' => $storage->set($spec['key'], $spec['value'], $spec['expire']),
};

echo json_encode(['result' => $result]), "\n";
