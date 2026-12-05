package com.winllc.certalert;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * A counter flooded with other keys forgets the quiet ones, not the one in use: emptying the
 * whole map when it was full let a flood reset the count for the key under attack.
 */
class RecentlySeenTest {

    @Test
    void aFloodOfOtherKeysPushesOutOnlyKeysQuieterThanTheOneInUse() {
        RecentlySeen<String, Integer> counts = new RecentlySeen<>(100);
        for (int attempt = 1; attempt <= 5; attempt++) {
            counts.compute("victim", (key, held) -> held == null ? 1 : held + 1);
            for (int i = 0; i < 99; i++) {
                counts.compute("spray-" + attempt + "-" + i, (key, held) -> 1);
            }
        }

        assertThat(counts.get("victim")).isEqualTo(5);
        assertThat(counts.size()).isEqualTo(100);
        assertThat(counts.get("spray-1-0")).isNull();
    }
}
