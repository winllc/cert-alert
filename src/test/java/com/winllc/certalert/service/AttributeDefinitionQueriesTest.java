package com.winllc.certalert.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.winllc.certalert.domain.ServerAttributeDefinition;
import com.winllc.certalert.domain.ServerAttributeType;
import com.winllc.certalert.repository.ServerAttributeDefinitionRepository;
import com.winllc.certalert.support.RecordedStatements;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

/** Every attribute definition is read with its drop-down options in two queries, however many there are. */
@SpringBootTest(properties = RecordedStatements.PROPERTY)
@ActiveProfiles("test")
class AttributeDefinitionQueriesTest {

    @Autowired
    private ServerAttributeService attributes;

    @Autowired
    private ServerAttributeDefinitionRepository definitions;

    @BeforeEach
    void seed() {
        definitions.deleteAll();
        for (int i = 0; i < 6; i++) {
            attributes.create("choice" + i, "Choice " + i, null, ServerAttributeType.CHOICE, false,
                    List.of("a" + i, "b" + i), i, "alice");
        }
    }

    /** Nothing seeded here is left for the tests that share the database after this one. */
    @AfterEach
    void clearWhatWasSeeded() {
        definitions.deleteAll();
    }

    @Test
    void theOptionsAreReadInOneQuery() {
        RecordedStatements.clear();

        List<ServerAttributeDefinition> all = definitions.findAllByOrderByDisplayOrderAscNameAsc();

        assertThat(all).hasSize(6).allSatisfy(d -> assertThat(d.getOptions()).hasSize(2));
        assertThat(RecordedStatements.since()).filteredOn(sql -> sql.contains("server_attribute_option")).hasSize(1);
    }
}
