<?php

declare(strict_types=1);

/*
 * This file is part of the Firewall package.
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Kanopi\Firewall\Storage;

/**
 * Write a key only if nobody has, in one step (#486).
 *
 * `StorageInterface::set()` overwrites by design, which is right for a block:
 * two requests blocking one address should both succeed. It is wrong for a
 * record whose whole meaning is "this happened once". The challenge replay
 * guard used `get()` and then `set()`, so two posts of one solved challenge
 * arriving together both read "not spent", both wrote, and both passed. One
 * ALTCHA solve could be turned into several passes by submitting it in
 * parallel, which is the thing `SingleUseSolutionInterface` exists to stop.
 *
 * This is optional, in the shape `ConcurrencyGaugeInterface` established: a
 * backend that can do it implements it, the caller checks `instanceof`, and
 * nothing about the existing contract moves. A storage written against
 * `StorageInterface` alone keeps working, with the read-then-write it always
 * had.
 *
 * ## Three answers, not two
 *
 * "Already there" and "could not tell" are different facts, and the replay
 * guard needs them apart. Treating a storage outage as "already spent" would
 * refuse every solved challenge for as long as the outage lasts -- nobody
 * could pass -- which is a worse failure than the race this closes.
 *
 * ## An expired entry is not there
 *
 * A key whose lifetime has passed but which the backend has not yet removed
 * counts as absent, and `add()` takes it over. Otherwise a row waiting for
 * `expire()` would refuse writes that every reader already treats as free.
 */
interface AtomicAddInterface
{
    /**
     * Store a value under a key, unless a live value is already there.
     *
     * The check and the write are one operation on the backend: of two
     * concurrent calls for one key, at most one returns TRUE.
     *
     * @param string $key
     *   The key.
     * @param array<string, mixed> $value
     *   What to store, as `set()` takes it.
     * @param int $expire
     *   Lifetime in seconds, as `set()` takes it. Zero is no expiry.
     *
     * @return bool|null
     *   TRUE when this call wrote the value. FALSE when a live value was
     *   already there, and nothing was written. NULL when the backend could
     *   not be asked -- an error, not an answer -- and nothing is known.
     */
    public function add(string $key, array $value, int $expire = 0): ?bool;
}
