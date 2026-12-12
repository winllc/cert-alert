package com.winllc.certalert;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class LogSafeTest {

    @Test
    void everyLineBreakAndControlCharacterIsKeptOffTheLine() {
        assertThat(LogSafe.oneLine("a\r\nb\nc\rd\u0085e f g\th")).isEqualTo("a b c d e f g h");
        assertThat(LogSafe.oneLine("red\u001b[31m")).isEqualTo("red?[31m");
        assertThat(LogSafe.oneLine(List.of("uid=a\nforged", "b"))).isEqualTo("[uid=a forged, b]");
        assertThat(LogSafe.oneLine(null)).isNull();
        assertThat(LogSafe.oneLine("CN=Plain, O=Example")).isEqualTo("CN=Plain, O=Example");
    }

    /**
     * The C1 controls too: {@code \p{Cntrl}} is ASCII only in Java, and CSI (U+009B) is a
     * terminal escape in one character. NEL (U+0085) is a line break, so a space.
     */
    @Test
    void c1ControlCharactersAreKeptOffTheLineToo() {
        assertThat(LogSafe.oneLine("red\u009b31m")).isEqualTo("red?31m");
        assertThat(LogSafe.oneLine("a\u0080b\u009fc\u0085d")).isEqualTo("a?b?c d");
        // Letters just past the C1 block are text.
        assertThat(LogSafe.oneLine("caf\u00e9 \u00a0")).isEqualTo("caf\u00e9 \u00a0");
    }
}
