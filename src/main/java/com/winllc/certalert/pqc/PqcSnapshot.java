package com.winllc.certalert.pqc;

import com.winllc.certalert.domain.PqcReadiness;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.time.LocalDate;
import java.util.Objects;

/**
 * How many certificates stood in one class on one day, under one framework: the trend on the
 * Post-quantum page. Counts rather than rows, so a year of history is a few thousand rows
 * whatever the size of the directory.
 */
@Entity
@Table(name = "pqc_snapshot")
public class PqcSnapshot {

    @Embeddable
    public static class Key implements Serializable {

        @Column(name = "snapshot_day", nullable = false)
        private LocalDate day;

        @Column(nullable = false, length = 64)
        private String framework;

        @Enumerated(EnumType.STRING)
        @Column(nullable = false, length = 16)
        private PqcReadiness readiness;

        protected Key() {}

        Key(LocalDate day, String framework, PqcReadiness readiness) {
            this.day = day;
            this.framework = framework;
            this.readiness = readiness;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Key key && Objects.equals(day, key.day) && Objects.equals(framework, key.framework)
                    && readiness == key.readiness;
        }

        @Override
        public int hashCode() {
            return Objects.hash(day, framework, readiness);
        }
    }

    @EmbeddedId
    private Key id;

    @Column(nullable = false)
    private long total;

    protected PqcSnapshot() {}

    public PqcSnapshot(LocalDate day, String framework, PqcReadiness readiness, long total) {
        this.id = new Key(day, framework, readiness);
        this.total = total;
    }

    public LocalDate getDay() {
        return id.day;
    }

    public String getFramework() {
        return id.framework;
    }

    public PqcReadiness getReadiness() {
        return id.readiness;
    }

    public long getTotal() {
        return total;
    }
}
