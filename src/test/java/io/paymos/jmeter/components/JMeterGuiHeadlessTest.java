package io.paymos.jmeter.components;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Locale;
import org.apache.jmeter.testelement.TestElement;
import org.apache.jmeter.util.JMeterUtils;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Verifies that all three Paymos JMeter Swing GUI editors instantiate, round-trip test elements,
 * and clear cleanly in {@code java.awt.headless=true} mode.
 */
class JMeterGuiHeadlessTest {

    @BeforeAll
    static void initJMeterLocale() {
        JMeterUtils.setLocale(Locale.ENGLISH);
    }

    @Test
    void apiAuthPreProcessorGuiRoundTripsCleanlyInHeadlessMode() {
        PaymosApiAuthPreProcessorGui gui = new PaymosApiAuthPreProcessorGui();
        assertEquals(PaymosApiAuthPreProcessorGui.STATIC_LABEL, gui.getStaticLabel());
        assertEquals("PaymosApiAuthPreProcessorGui", gui.getLabelResource());

        TestElement created = gui.createTestElement();
        PaymosApiAuthPreProcessor element = assertInstanceOf(PaymosApiAuthPreProcessor.class, created);
        assertFalse(element.isAllowCustomHost());
        assertTrue(element.isCanonicalizeQuery());

        element.setApiKey("${PAYMOS_API_KEY}");
        element.setApiSecret("${PAYMOS_API_SECRET}");
        element.setAllowCustomHost(true);
        element.setCanonicalizeQuery(false);

        gui.configure(element);

        PaymosApiAuthPreProcessor modified = new PaymosApiAuthPreProcessor();
        gui.modifyTestElement(modified);
        assertEquals("${PAYMOS_API_KEY}", modified.getApiKey());
        assertEquals("${PAYMOS_API_SECRET}", modified.getApiSecret());
        assertTrue(modified.isAllowCustomHost());
        assertFalse(modified.isCanonicalizeQuery());

        gui.clearGui();
        PaymosApiAuthPreProcessor cleared = new PaymosApiAuthPreProcessor();
        gui.modifyTestElement(cleared);
        assertEquals("", cleared.getApiKey());
        assertEquals("", cleared.getApiSecret());
        assertFalse(cleared.isAllowCustomHost());
        assertTrue(cleared.isCanonicalizeQuery());
    }

    @Test
    void webhookSignPreProcessorGuiRoundTripsCleanlyInHeadlessMode() {
        PaymosWebhookSignPreProcessorGui gui = new PaymosWebhookSignPreProcessorGui();
        assertEquals(PaymosWebhookSignPreProcessorGui.STATIC_LABEL, gui.getStaticLabel());
        assertEquals("PaymosWebhookSignPreProcessorGui", gui.getLabelResource());

        PaymosWebhookSignPreProcessor element = assertInstanceOf(
                PaymosWebhookSignPreProcessor.class, gui.createTestElement());
        element.setWebhookSecret("${PAYMOS_WEBHOOK_SECRET}");
        element.setSecondaryWebhookSecret("${PAYMOS_WEBHOOK_SECRET_PREV}");
        element.setTimestampOffsetSeconds("-600");

        gui.configure(element);

        PaymosWebhookSignPreProcessor modified = new PaymosWebhookSignPreProcessor();
        gui.modifyTestElement(modified);
        assertEquals("${PAYMOS_WEBHOOK_SECRET}", modified.getWebhookSecret());
        assertEquals("${PAYMOS_WEBHOOK_SECRET_PREV}", modified.getSecondaryWebhookSecret());
        assertEquals("-600", modified.getTimestampOffsetSeconds());

        gui.clearGui();
        PaymosWebhookSignPreProcessor cleared = new PaymosWebhookSignPreProcessor();
        gui.modifyTestElement(cleared);
        assertEquals("", cleared.getWebhookSecret());
        assertEquals("", cleared.getSecondaryWebhookSecret());
        assertEquals("0", cleared.getTimestampOffsetSeconds());
    }

    @Test
    void webhookSignatureAssertionGuiRoundTripsCleanlyInHeadlessMode() {
        PaymosWebhookSignatureAssertionGui gui = new PaymosWebhookSignatureAssertionGui();
        assertEquals(PaymosWebhookSignatureAssertionGui.STATIC_LABEL, gui.getStaticLabel());
        assertEquals("PaymosWebhookSignatureAssertionGui", gui.getLabelResource());
        assertNotNull(gui.getMenuCategories());

        PaymosWebhookSignatureAssertion element = assertInstanceOf(
                PaymosWebhookSignatureAssertion.class, gui.createTestElement());
        element.setWebhookSecret("${PAYMOS_WEBHOOK_SECRET}");
        element.setSecondaryWebhookSecret("${PAYMOS_WEBHOOK_SECRET_PREV}");
        element.setToleranceSeconds("120");
        element.setSignatureVariable("SIG_VAR");
        element.setPayloadVariable("BODY_VAR");

        gui.configure(element);

        PaymosWebhookSignatureAssertion modified = new PaymosWebhookSignatureAssertion();
        gui.modifyTestElement(modified);
        assertEquals("${PAYMOS_WEBHOOK_SECRET}", modified.getWebhookSecret());
        assertEquals("${PAYMOS_WEBHOOK_SECRET_PREV}", modified.getSecondaryWebhookSecret());
        assertEquals("120", modified.getToleranceSeconds());
        assertEquals("SIG_VAR", modified.getSignatureVariable());
        assertEquals("BODY_VAR", modified.getPayloadVariable());

        gui.clearGui();
        PaymosWebhookSignatureAssertion cleared = new PaymosWebhookSignatureAssertion();
        gui.modifyTestElement(cleared);
        assertEquals("", cleared.getWebhookSecret());
        assertEquals("300", cleared.getToleranceSeconds());
        assertEquals("", cleared.getSignatureVariable());
        assertEquals("", cleared.getPayloadVariable());
    }
}
