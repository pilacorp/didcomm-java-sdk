package com.pila.credential.digitalcredential.internal;

import java.time.Instant;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Map;

/**
 * The cache of the retrievers: a byte budget, no eviction of live entries that expire, and a newer answer is
 * never replaced by an older one. An entry with no expiry (a document that matched its integrity) is evicted
 * oldest first when room is needed.
 * ponytail: a full cache is scanned on every store; keep a next-expiry hint if that ever shows in a profile.
 */
public final class BudgetCache<K, V> {
    /** @param order when the answer was made (request sent, or token iat); @param expires null = no expiry */
    public record Entry<V>(V value, Instant order, Instant expires, int size) {
        boolean live(Instant now) {
            return expires == null || now.isBefore(expires);
        }
    }

    private final int budget;
    private final Map<K, Entry<V>> map = new HashMap<>();
    private long used;

    public BudgetCache(int budget) {
        this.budget = budget;
    }

    public synchronized Entry<V> get(K key, Instant now) {
        Entry<V> e = map.get(key);
        return e != null && e.live(now) ? e : null;
    }

    public synchronized void put(K key, V value, Instant order, Instant expires, int size, Instant now) {
        Entry<V> entry = new Entry<>(value, order, expires, size);
        if (!entry.live(now)) {
            return;
        }
        Entry<V> old = map.get(key);
        if (old != null) {
            if (old.live(now) && old.order.isAfter(order)) {
                return;
            }
            remove(key);
        }
        if (used + size > budget) {
            map.entrySet().removeIf(e -> {
                boolean dead = !e.getValue().live(now);
                if (dead) {
                    used -= e.getValue().size;
                }
                return dead;
            });
        }
        if (used + size > budget) {
            long pinned = map.values().stream().filter(e -> e.expires == null).mapToLong(Entry::size).sum();
            if (budget - used + pinned < size) {
                return;
            }
            var oldest = map.entrySet().stream().filter(e -> e.getValue().expires == null)
                    .sorted(Map.Entry.comparingByValue(Comparator.comparing((Entry<V> e) -> e.order)))
                    .map(Map.Entry::getKey).toList();
            for (K k : oldest) {
                if (used + size <= budget) {
                    break;
                }
                remove(k);
            }
        }
        map.put(key, entry);
        used += size;
    }

    private void remove(K key) {
        used -= map.remove(key).size;
    }
}
