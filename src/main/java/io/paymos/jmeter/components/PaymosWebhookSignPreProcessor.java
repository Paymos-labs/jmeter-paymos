package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosWebhookSigner;
import io.paymos.jmeter.core.SecretRedactor;
import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.LongSupplier;
import org.apache.jmeter.processor.PreProcessor;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerBase;
import org.apache.jmeter.samplers.Sampler;
import org.apache.jmeter.testelement.AbstractTestElement;
import org.apache.jmeter.threads.JMeterContext;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterVariables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Apache JMeter {@link PreProcessor} that computes a canonical Paymos
 * {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}[,v1=...]})
 * over the exact UTF-8 raw HTTP request body of an {@link HTTPSamplerBase}.
 *
 * <p>Designed for load-testing merchant webhook receivers under realistic conditions, including:
 * <ul>
 *   <li>Single-secret webhook signing ({@code t={unix},v1={hex}})</li>
 *   <li>Zero-downtime secret rotation load tests via an optional secondary secret
 *       ({@code t={unix},v1={primary_hex},v1={secondary_hex}})</li>
 *   <li>Replay-protection rejection tests via configurable positive or negative timestamp offsets</li>
 *   <li>Fail-closed behavior when the primary webhook secret is missing or the computed timestamp is invalid</li>
 * </ul>
 */
public final class PaymosWebhookSignPreProcessor extends AbstractTestElement implements PreProcessor, Serializable {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(PaymosWebhookSignPreProcessor.class);

    /** JMeter property key for the primary webhook signing secret (e.g. {@code ${PAYMOS_WEBHOOK_SECRET}}). */
    public static final String PROP_WEBHOOK_SECRET = "PaymosWebhookSignPreProcessor.webhookSecret";

    /** JMeter property key for an optional secondary webhook signing secret for dual-{@code v1=} rotation testing. */
    public static final String PROP_SECONDARY_SECRET = "PaymosWebhookSignPreProcessor.secondaryWebhookSecret";

    /** JMeter property key for an optional signed timestamp offset in seconds (e.g. {@code -600} for replay tests). */
    public static final String PROP_TIMESTAMP_OFFSET_SECONDS = "PaymosWebhookSignPreProcessor.timestampOffsetSeconds";

    /** JMeter variable recording the signing outcome ({@code SIGNED} or {@code ERROR}). */
    public static final String STATUS_VARIABLE = "paymos.webhook_sign.status";

    private transient LongSupplier epochSecondClock = () -> Instant.now().getEpochSecond();

    /** Creates a new {@code PaymosWebhookSignPreProcessor} with zero timestamp offset. */
    public PaymosWebhookSignPreProcessor() {
        setProperty(PROP_TIMESTAMP_OFFSET_SECONDS, "0");
    }

    /**
     * Returns the primary webhook signing secret or JMeter variable expression.
     *
     * @return webhook secret property value
     */
    public String getWebhookSecret() {
        return getPropertyAsString(PROP_WEBHOOK_SECRET, "");
    }

    /**
     * Sets the primary webhook signing secret or JMeter variable expression.
     *
     * @param webhookSecret primary secret or {@code ${...}} expression
     */
    public void setWebhookSecret(String webhookSecret) {
        setProperty(PROP_WEBHOOK_SECRET, webhookSecret == null ? "" : webhookSecret);
    }

    /**
     * Returns the optional secondary webhook signing secret for dual-{@code v1=} rotation tests.
     *
     * @return secondary webhook secret property value (empty if unused)
     */
    public String getSecondaryWebhookSecret() {
        return getPropertyAsString(PROP_SECONDARY_SECRET, "");
    }

    /**
     * Sets an optional secondary webhook signing secret for dual-{@code v1=} rotation testing.
     *
     * @param secondarySecret secondary secret or {@code ${...}} expression (blank to disable)
     */
    public void setSecondaryWebhookSecret(String secondarySecret) {
        setProperty(PROP_SECONDARY_SECRET, secondarySecret == null ? "" : secondarySecret);
    }

    /**
     * Returns the configured timestamp offset in seconds as a string (supports {@code ${...}} expressions).
     *
     * @return timestamp offset string (defaults to {@code "0"})
     */
    public String getTimestampOffsetSeconds() {
        return getPropertyAsString(PROP_TIMESTAMP_OFFSET_SECONDS, "0");
    }

    /**
     * Sets a signed timestamp offset in seconds (for example {@code "-360"} to test replay rejection).
     *
     * @param offsetSeconds signed integer offset or JMeter variable expression
     */
    public void setTimestampOffsetSeconds(String offsetSeconds) {
        setProperty(PROP_TIMESTAMP_OFFSET_SECONDS, offsetSeconds == null ? "0" : offsetSeconds);
    }

    /** Package-private clock injection for deterministic unit testing. */
    void setClock(LongSupplier clock) {
        this.epochSecondClock = Objects.requireNonNull(clock, "clock");
    }

    private LongSupplier clock() {
        return epochSecondClock != null ? epochSecondClock : () -> Instant.now().getEpochSecond();
    }

    @Override
    public void process() {
        JMeterContext context = JMeterContextService.getContext();
        if (context == null) {
            return;
        }
        Sampler currentSampler = context.getCurrentSampler();
        if (!(currentSampler instanceof HTTPSamplerBase sampler)) {
            return;
        }

        JMeterVariables vars = context.getVariables();
        boolean running = isRunningVersion();
        String primarySecret = JMeterHttpSupport.resolveVariables(getWebhookSecret(), vars, running);
        String secondarySecret = JMeterHttpSupport.resolveVariables(getSecondaryWebhookSecret(), vars, running);
        String rawOffset = JMeterHttpSupport.resolveVariables(getTimestampOffsetSeconds(), vars, running).trim();

        try {
            if (primarySecret == null || primarySecret.isBlank()) {
                throw new IllegalArgumentException("Primary webhook signing secret is required.");
            }
            if (SecretRedactor.isUnresolvedJMeterExpression(primarySecret)
                    || (secondarySecret != null && !secondarySecret.isBlank()
                            && SecretRedactor.isUnresolvedJMeterExpression(secondarySecret))) {
                throw new IllegalArgumentException(
                        "Webhook signing secret appears to be an unresolved JMeter variable expression.");
            }

            long offset = rawOffset.isEmpty() ? 0L : Long.parseLong(rawOffset);
            long timestamp = Math.addExact(clock().getAsLong(), offset);
            if (timestamp < 0) {
                throw new IllegalArgumentException("Computed webhook timestamp must be non-negative.");
            }

            byte[] rawBody = JMeterHttpSupport.extractBodyBytes(sampler, vars);
            List<String> secrets = new ArrayList<>(2);
            secrets.add(primarySecret);
            if (secondarySecret != null && !secondarySecret.isBlank()) {
                secrets.add(secondarySecret);
            }

            String headerValue = PaymosWebhookSigner.generateHeader(secrets, rawBody, timestamp);
            JMeterHttpSupport.setSingleHeader(sampler, PaymosConstants.WEBHOOK_SIGNATURE_HEADER, headerValue);
            recordStatus(vars, "SIGNED");
        } catch (RuntimeException ex) {
            JMeterHttpSupport.purgeHeader(sampler, PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
            recordStatus(vars, "ERROR");
            LOG.error(
                    "PaymosWebhookSignPreProcessor failed to sign webhook request: {}",
                    SecretRedactor.redact(ex.getMessage(), primarySecret, secondarySecret)
            );
        }
    }

    private static void recordStatus(JMeterVariables vars, String status) {
        if (vars != null) {
            vars.put(STATUS_VARIABLE, status);
        }
    }
}
