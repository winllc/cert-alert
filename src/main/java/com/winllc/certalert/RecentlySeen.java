package com.winllc.certalert;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.BiFunction;

/**
 * A count or a time kept per key - a name, an address - for a little while, in a map that
 * cannot grow without bound: past its capacity it forgets the key used least recently.
 *
 * <p>For counters that something outside may try to flood. Emptying the whole map once it was
 * full, as these counters did, let anybody reset everybody's count - the failures against an
 * account under attack, an address's acknowledgments - by sending enough other keys. Here a
 * flood pushes out only keys quieter than itself, and a key in use is kept.
 */
public final class RecentlySeen<K, V> {

    private final LinkedHashMap<K, V> entries;

    public RecentlySeen(int capacity) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be at least 1");
        }
        this.entries = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<K, V> eldest) {
                return size() > capacity;
            }
        };
    }

    /** As {@link Map#compute}: the key's new value, or none where {@code remapping} answers null. */
    public synchronized V compute(K key, BiFunction<? super K, ? super V, ? extends V> remapping) {
        return entries.compute(key, remapping);
    }

    public synchronized V get(K key) {
        return entries.get(key);
    }

    public synchronized V remove(K key) {
        return entries.remove(key);
    }

    public synchronized int size() {
        return entries.size();
    }

    /** Forgets every key. */
    public synchronized void clear() {
        entries.clear();
    }
}
