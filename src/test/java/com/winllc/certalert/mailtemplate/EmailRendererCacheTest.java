package com.winllc.certalert.mailtemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.winllc.certalert.domain.OwnerType;
import com.winllc.certalert.mailtemplate.EmailTemplate.Part;
import com.winllc.certalert.mailtemplate.EmailTemplateSources.Resolved;
import com.winllc.certalert.mailtemplate.EmailTemplateSources.Source;
import com.winllc.certalert.service.DigestPreviews;
import java.time.Clock;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/**
 * The rendering engine's cache, against an edit that lands while a template is being read.
 *
 * <p>The cache keeps a template for as long as the generation it was read at stands. Read
 * after the text, the generation could already be the edit's while the text was the one
 * before it: the old text was then kept under the new generation, and sent until the next
 * edit.
 */
class EmailRendererCacheTest {

    @Test
    void anEditThatLandsWhileATemplateIsReadIsPickedUpByTheNextRender() {
        AtomicLong generation = new AtomicLong(1);
        AtomicReference<String> saved = new AtomicReference<>("<p>before the edit</p>");
        AtomicBoolean editLandsNow = new AtomicBoolean(true);
        EmailTemplateSources sources = mock(EmailTemplateSources.class);
        when(sources.generation()).thenAnswer(invocation -> generation.get());
        when(sources.current(any(), any())).thenAnswer(invocation -> {
            String text = saved.get();
            // The edit's refresh, between this read of the text and the renderer's next step.
            if (editLandsNow.getAndSet(false)) {
                saved.set("<p>after the edit</p>");
                generation.incrementAndGet();
            }
            return new Resolved(text, Source.UI);
        });
        EmailRenderer renderer = new EmailRenderer(sources, Clock.systemUTC());

        assertThat(renderer.render(Part.HTML, digest())).contains("before the edit");
        assertThat(renderer.render(Part.HTML, digest())).contains("after the edit");
    }

    private static com.winllc.certalert.service.ExpiryDigest digest() {
        return DigestPreviews.sample(OwnerType.USER, "Alice Archer", Instant.now());
    }
}
