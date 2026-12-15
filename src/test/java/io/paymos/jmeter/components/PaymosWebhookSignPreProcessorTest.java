package io.paymos.jmeter.components;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosWebhookSigner;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.jmeter.protocol.http.control.Header;
import org.apache.jmeter.protocol.http.control.HeaderManager;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerProxy;
import org.apache.jmeter.threads.JMeterContext;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterVariables;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tests {@link PaymosWebhookSignPreProcessor} with UTF-8 multibyte payloads, dual-secret
 * rotation headers, timestamp offset replay tests, and fail-closed validation.
 */
class PaymosWebhookSignPreProcessorTest {

    private JMeterContext context;
    private JMeterVariables vars;

    @BeforeEach
    void setUp() {
        context = JMeterContextService.getContext();
        context.clear();
        vars = new JMeterVariables();
        context.setVariables(vars);
    }

    @AfterEach
    void tearDown() {
        context.clear();
    }

    @Test
    void signsUtf8MultibyteJsonPayloadAccurately() {
        String body = "{\"event_id\":\"evt_utf8\",\"event_type\":\"invoice.paid\",\"version\":1,"
                + "\"occurred_at\":1700000000,\"data\":{\"note\":\"Café €49.90 日本語\"}}";
        HTTPSamplerProxy sampler = postJsonSampler(body);
        context.setCurrentSampler(sampler);

        PaymosWebhookSignPreProcessor processor = new PaymosWebhookSignPreProcessor();
        processor.setWebhookSecret("whsec_utf8_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        String header = findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
        assertNotNull(header);
        assertTrue(header.startsWith("t=1700000000,v1="));

        PaymosWebhookSigner.VerificationResult verified = PaymosWebhookSigner.verify(
                "whsec_utf8_secret",
                header,
                body.getBytes(StandardCharsets.UTF_8),
                1700000000L,
                300L
        );
        assertTrue(verified.valid(), () -> "UTF-8 signature failed verification: " + verified.message());
        assertEquals("SIGNED", vars.get(PaymosWebhookSignPreProcessor.STATUS_VARIABLE));
    }

    @Test
    void supportsDualSecretRotationEmittingTwoV1Signatures() {
        String body = "{\"event_id\":\"evt_rot\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}";
        HTTPSamplerProxy sampler = postJsonSampler(body);
        context.setCurrentSampler(sampler);

        vars.put("PRIMARY_WH", "whsec_new_active_secret");
        vars.put("SECONDARY_WH", "whsec_old_previous_secret");

        PaymosWebhookSignPreProcessor processor = new PaymosWebhookSignPreProcessor();
        processor.setWebhookSecret("${PRIMARY_WH}");
        processor.setSecondaryWebhookSecret("${SECONDARY_WH}");
        processor.setClock(() -> 1700000000L);
        processor.process();

        String header = findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
        assertNotNull(header);
        String[] parts = header.split(",");
        assertEquals(3, parts.length, "Dual-secret rotation header must have t=, v1=, v1=");
        assertEquals("t=1700000000", parts[0]);
        assertTrue(parts[1].startsWith("v1="));
        assertTrue(parts[2].startsWith("v1="));

        // Must verify independently with either secret
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        assertTrue(PaymosWebhookSigner.verify("whsec_new_active_secret", header, bytes, 1700000000L, 300L).valid());
        assertTrue(PaymosWebhookSigner.verify("whsec_old_previous_secret", header, bytes, 1700000000L, 300L).valid());
        assertFalse(PaymosWebhookSigner.verify("whsec_unrelated", header, bytes, 1700000000L, 300L).valid());
    }

    @Test
    void supportsNegativeTimestampOffsetForReplayRejectionLoadTests() {
        String body = "{\"event_id\":\"evt_replay\",\"event_type\":\"invoice.expired\",\"version\":1,\"occurred_at\":1700000000,\"data\":{}}";
        HTTPSamplerProxy sampler = postJsonSampler(body);
        context.setCurrentSampler(sampler);

        PaymosWebhookSignPreProcessor processor = new PaymosWebhookSignPreProcessor();
        processor.setWebhookSecret("whsec_replay_test");
        processor.setTimestampOffsetSeconds("-600");
        processor.setClock(() -> 1700000000L);
        processor.process();

        String header = findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
        assertNotNull(header);
        assertTrue(header.startsWith("t=1699999400,v1="));

        // Rejected under default 300s tolerance window
        PaymosWebhookSigner.VerificationResult staleCheck = PaymosWebhookSigner.verify(
                List.of("whsec_replay_test"),
                header,
                body.getBytes(StandardCharsets.UTF_8),
                1700000000L,
                300L
        );
        assertFalse(staleCheck.valid());
        assertEquals(PaymosWebhookSigner.FailureReason.TIMESTAMP_SKEW, staleCheck.reason());

        // Signature itself is cryptographically valid at t=1699999400
        assertTrue(PaymosWebhookSigner.verify(
                "whsec_replay_test",
                header,
                body.getBytes(StandardCharsets.UTF_8),
                1699999400L,
                300L
        ).valid());
    }

    @Test
    void failsClosedOnEmptySecretAndRemovesStaleSignatureHeader() {
        HTTPSamplerProxy sampler = postJsonSampler("{\"event_id\":\"evt_1\"}");
        HeaderManager hm = new HeaderManager();
        hm.add(new Header(PaymosConstants.WEBHOOK_SIGNATURE_HEADER, "t=1700000000,v1=stale"));
        hm.add(new Header("Content-Type", "application/json"));
        sampler.setHeaderManager(hm);
        context.setCurrentSampler(sampler);

        PaymosWebhookSignPreProcessor processor = new PaymosWebhookSignPreProcessor();
        processor.setWebhookSecret("   ");
        processor.process();

        assertEquals("ERROR", vars.get(PaymosWebhookSignPreProcessor.STATUS_VARIABLE));
        HeaderManager after = sampler.getHeaderManager();
        assertNull(findHeader(after, PaymosConstants.WEBHOOK_SIGNATURE_HEADER));
        assertEquals("application/json", findHeader(after, "Content-Type"));
        // Clone-on-write: original HeaderManager reference was never mutated in place
        assertEquals("t=1700000000,v1=stale", findHeader(hm, PaymosConstants.WEBHOOK_SIGNATURE_HEADER));
    }

    @Test
    void replacesHeaderAcrossIterationsWithoutDuplicates() {
        HTTPSamplerProxy sampler = postJsonSampler("{\"event_id\":\"evt_loop\"}");
        HeaderManager hm = new HeaderManager();
        hm.add(new Header("Content-Type", "application/json"));
        sampler.setHeaderManager(hm);
        context.setCurrentSampler(sampler);

        AtomicLong now = new AtomicLong(1700000000L);
        PaymosWebhookSignPreProcessor processor = new PaymosWebhookSignPreProcessor();
        processor.setWebhookSecret("whsec_loop");
        processor.setClock(now::get);

        processor.process();
        now.set(1700000005L);
        processor.process();

        HeaderManager active = sampler.getHeaderManager();
        assertEquals(2, active.size());
        String sig = findHeader(active, PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
        assertNotNull(sig);
        assertTrue(sig.startsWith("t=1700000005,v1="));
        // Original shared HeaderManager untouched
        assertEquals(1, hm.size());
        assertNull(findHeader(hm, PaymosConstants.WEBHOOK_SIGNATURE_HEADER));
    }

    @Test
    void failsClosedOnUnresolvedJMeterExpressionAndAvoidsDoubleInterpolation() {
        HTTPSamplerProxy sampler = postJsonSampler("{\"event_id\":\"evt_unres\"}");
        context.setCurrentSampler(sampler);

        // Unresolved primary secret fails closed
        PaymosWebhookSignPreProcessor unresolvedPrimary = new PaymosWebhookSignPreProcessor();
        unresolvedPrimary.setWebhookSecret("${MISSING_WEBHOOK_SECRET}");
        unresolvedPrimary.setClock(() -> 1700000000L);
        unresolvedPrimary.process();
        assertEquals("ERROR", vars.get(PaymosWebhookSignPreProcessor.STATUS_VARIABLE));
        assertNull(findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER));

        // Unresolved secondary secret also fails closed
        PaymosWebhookSignPreProcessor unresolvedSecondary = new PaymosWebhookSignPreProcessor();
        unresolvedSecondary.setWebhookSecret("whsec_valid_primary");
        unresolvedSecondary.setSecondaryWebhookSecret("${MISSING_SECONDARY_SECRET}");
        unresolvedSecondary.setClock(() -> 1700000000L);
        unresolvedSecondary.process();
        assertEquals("ERROR", vars.get(PaymosWebhookSignPreProcessor.STATUS_VARIABLE));
        assertNull(findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER));

        // RunningVersion=true must not double-interpolate literal ${...} substring inside a real secret
        vars.put("INNER", "SHOULD_NOT_EXPAND");
        PaymosWebhookSignPreProcessor runningProc = new PaymosWebhookSignPreProcessor();
        runningProc.setWebhookSecret("whsec_prefix_${INNER}");
        runningProc.setClock(() -> 1700000000L);
        runningProc.setRunningVersion(true);
        runningProc.process();
        String sig = findHeader(sampler.getHeaderManager(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
        assertNotNull(sig);
        assertTrue(PaymosWebhookSigner.verify(
                "whsec_prefix_${INNER}",
                sig,
                "{\"event_id\":\"evt_unres\"}".getBytes(StandardCharsets.UTF_8),
                1700000000L,
                300L
        ).valid());
    }

    private static HTTPSamplerProxy postJsonSampler(String json) {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("http");
        sampler.setDomain("localhost");
        sampler.setPort(8080);
        sampler.setMethod("POST");
        sampler.setPath("/webhooks/paymos");
        sampler.setPostBodyRaw(true);
        sampler.addNonEncodedArgument("", json, "");
        return sampler;
    }

    private static String findHeader(HeaderManager hm, String name) {
        if (hm == null) {
            return null;
        }
        for (int i = 0; i < hm.size(); i++) {
            Header h = hm.get(i);
            if (h != null && name.equalsIgnoreCase(h.getName())) {
                return h.getValue();
            }
        }
        return null;
    }
}
