package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosWebhookSigner;
import io.paymos.jmeter.core.SecretRedactor;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.LongSupplier;
import org.apache.jmeter.assertions.Assertion;
import org.apache.jmeter.assertions.AssertionResult;
import org.apache.jmeter.samplers.SampleResult;
import org.apache.jmeter.testelement.AbstractTestElement;
import org.apache.jmeter.threads.JMeterContext;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterVariables;

/**
 * Apache JMeter {@link Assertion} that verifies Paymos {@code X-Webhook-Signature} headers
 * using constant-time {@link java.security.MessageDigest#isEqual(byte[], byte[])} comparison,
 * dual-secret / dual-{@code v1=} rotation support, and replay window validation.
 *
 * <p>By default, reads {@code X-Webhook-Signature} from {@link SampleResult#getResponseHeaders()}
 * and the exact raw body bytes from {@link SampleResult#getResponseData()}. Optionally, either
 * or both inputs can be sourced from named JMeter variables so captured webhook payloads and
 * headers can be verified anywhere in a test plan.
 *
 * <p>Failure messages are always scrubbed via {@link SecretRedactor} so webhook secrets never
 * leak into JTL logs, View Results Tree, or CI reports.
 */
public final class PaymosWebhookSignatureAssertion extends AbstractTestElement implements Assertion, Serializable {

    private static final long serialVersionUID = 1L;

    /** JMeter property key for the primary webhook signing secret (e.g. {@code ${PAYMOS_WEBHOOK_SECRET}}). */
    public static final String PROP_WEBHOOK_SECRET = "PaymosWebhookSignatureAssertion.webhookSecret";

    /** JMeter property key for an optional secondary rotation secret. */
    public static final String PROP_SECONDARY_SECRET = "PaymosWebhookSignatureAssertion.secondaryWebhookSecret";

    /** JMeter property key for replay tolerance window in seconds (default {@code 300}). */
    public static final String PROP_TOLERANCE_SECONDS = "PaymosWebhookSignatureAssertion.toleranceSeconds";

    /** Optional JMeter variable name containing the {@code X-Webhook-Signature} header value. */
    public static final String PROP_SIGNATURE_VARIABLE = "PaymosWebhookSignatureAssertion.signatureVariable";

    /** Optional JMeter variable name containing the raw UTF-8 webhook payload string. */
    public static final String PROP_PAYLOAD_VARIABLE = "PaymosWebhookSignatureAssertion.payloadVariable";

    private transient LongSupplier epochSecondClock = () -> Instant.now().getEpochSecond();

    /** Creates a new {@code PaymosWebhookSignatureAssertion} with a 300-second tolerance window. */
    public PaymosWebhookSignatureAssertion() {
        setProperty(PROP_TOLERANCE_SECONDS, Long.toString(PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS));
    }

    /**
     * Returns the primary webhook signing secret or JMeter variable expression.
     *
     * @return primary webhook secret property value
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
     * Returns the optional secondary webhook signing secret for rotation testing.
     *
     * @return secondary webhook secret property value
     */
    public String getSecondaryWebhookSecret() {
        return getPropertyAsString(PROP_SECONDARY_SECRET, "");
    }

    /**
     * Sets an optional secondary webhook signing secret for rotation testing.
     *
     * @param secondarySecret secondary secret or {@code ${...}} expression
     */
    public void setSecondaryWebhookSecret(String secondarySecret) {
        setProperty(PROP_SECONDARY_SECRET, secondarySecret == null ? "" : secondarySecret);
    }

    /**
     * Returns the configured replay tolerance window in seconds as a string.
     *
     * @return tolerance seconds string (defaults to {@code "300"})
     */
    public String getToleranceSeconds() {
        return getPropertyAsString(
                PROP_TOLERANCE_SECONDS,
                Long.toString(PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
        );
    }

    /**
     * Sets the replay tolerance window in seconds (default {@code 300}).
     *
     * @param toleranceSeconds non-negative integer seconds or JMeter variable expression
     */
    public void setToleranceSeconds(String toleranceSeconds) {
        setProperty(
                PROP_TOLERANCE_SECONDS,
                toleranceSeconds == null
                        ? Long.toString(PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS)
                        : toleranceSeconds
        );
    }

    /**
     * Returns the optional JMeter variable name holding the {@code X-Webhook-Signature} header.
     * When blank, the header is read from {@link SampleResult#getResponseHeaders()}.
     *
     * @return signature variable name or empty string
     */
    public String getSignatureVariable() {
        return getPropertyAsString(PROP_SIGNATURE_VARIABLE, "");
    }

    /**
     * Sets an optional JMeter variable name from which to read the {@code X-Webhook-Signature} header.
     *
     * @param variableName variable name (blank to read from HTTP response headers)
     */
    public void setSignatureVariable(String variableName) {
        setProperty(PROP_SIGNATURE_VARIABLE, variableName == null ? "" : variableName);
    }

    /**
     * Returns the optional JMeter variable name holding the raw UTF-8 webhook payload.
     * When blank, raw bytes are read from {@link SampleResult#getResponseData()}.
     *
     * @return payload variable name or empty string
     */
    public String getPayloadVariable() {
        return getPropertyAsString(PROP_PAYLOAD_VARIABLE, "");
    }

    /**
     * Sets an optional JMeter variable name from which to read the raw UTF-8 webhook payload.
     *
     * @param variableName variable name (blank to read from HTTP response bytes)
     */
    public void setPayloadVariable(String variableName) {
        setProperty(PROP_PAYLOAD_VARIABLE, variableName == null ? "" : variableName);
    }

    /** Package-private clock injection for deterministic unit testing. */
    void setClock(LongSupplier clock) {
        this.epochSecondClock = Objects.requireNonNull(clock, "clock");
    }

    private LongSupplier clock() {
        return epochSecondClock != null ? epochSecondClock : () -> Instant.now().getEpochSecond();
    }

    @Override
    public AssertionResult getResult(SampleResult response) {
        String name = getName();
        AssertionResult assertionResult = new AssertionResult(
                (name == null || name.isBlank()) ? PaymosWebhookSignatureAssertionGui.STATIC_LABEL : name
        );

        JMeterContext context = JMeterContextService.getContext();
        JMeterVariables vars = context != null ? context.getVariables() : null;
        boolean running = isRunningVersion();

        String primarySecret = JMeterHttpSupport.resolveVariables(getWebhookSecret(), vars, running);
        String secondarySecret = JMeterHttpSupport.resolveVariables(getSecondaryWebhookSecret(), vars, running);
        String rawTolerance = JMeterHttpSupport.resolveVariables(getToleranceSeconds(), vars, running).trim();
        String sigVarName = getSignatureVariable().trim();
        String bodyVarName = getPayloadVariable().trim();

        long toleranceSeconds;
        try {
            toleranceSeconds = Long.parseLong(rawTolerance);
            if (toleranceSeconds < 0) {
                return fail(
                        assertionResult,
                        "Tolerance window must be a non-negative integer number of seconds.",
                        primarySecret,
                        secondarySecret
                );
            }
        } catch (NumberFormatException ex) {
            return fail(
                    assertionResult,
                    "Tolerance window must be a non-negative integer number of seconds.",
                    primarySecret,
                    secondarySecret
            );
        }

        if (SecretRedactor.isUnresolvedJMeterExpression(primarySecret)
                || (secondarySecret != null && !secondarySecret.isBlank()
                        && SecretRedactor.isUnresolvedJMeterExpression(secondarySecret))) {
            return fail(
                    assertionResult,
                    "Webhook signing secret appears to be an unresolved JMeter variable expression.",
                    primarySecret,
                    secondarySecret
            );
        }

        List<String> secrets = new ArrayList<>(2);
        if (primarySecret != null && !primarySecret.isBlank()) {
            secrets.add(primarySecret);
        }
        if (secondarySecret != null && !secondarySecret.isBlank()) {
            secrets.add(secondarySecret);
        }
        if (secrets.isEmpty()) {
            return fail(
                    assertionResult,
                    "At least one non-empty webhook signing secret is required.",
                    primarySecret,
                    secondarySecret
            );
        }

        final String signatureHeader;
        if (!sigVarName.isEmpty()) {
            signatureHeader = vars != null ? vars.get(sigVarName) : null;
            if (signatureHeader == null || signatureHeader.isBlank()) {
                return fail(
                        assertionResult,
                        "JMeter variable '" + sigVarName + "' is missing or blank for "
                                + PaymosConstants.WEBHOOK_SIGNATURE_HEADER + " verification.",
                        primarySecret,
                        secondarySecret
                );
            }
        } else {
            if (response == null) {
                return fail(
                        assertionResult,
                        "SampleResult was null; cannot read " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER + " header.",
                        primarySecret,
                        secondarySecret
                );
            }
            List<String> headerValues = JMeterHttpSupport.findHeaderValues(
                    response.getResponseHeaders(), PaymosConstants.WEBHOOK_SIGNATURE_HEADER);
            if (headerValues.isEmpty()) {
                return fail(
                        assertionResult,
                        "Missing " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER + " response header.",
                        primarySecret,
                        secondarySecret
                );
            }
            if (headerValues.size() > 1) {
                return fail(
                        assertionResult,
                        "Multiple " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                                + " response headers found; expected exactly one.",
                        primarySecret,
                        secondarySecret
                );
            }
            signatureHeader = headerValues.get(0);
        }

        final byte[] payloadBytes;
        if (!bodyVarName.isEmpty()) {
            String varPayload = vars != null ? vars.get(bodyVarName) : null;
            if (varPayload == null) {
                return fail(
                        assertionResult,
                        "JMeter variable '" + bodyVarName + "' is missing for webhook payload verification.",
                        primarySecret,
                        secondarySecret
                );
            }
            payloadBytes = varPayload.getBytes(StandardCharsets.UTF_8);
        } else {
            if (response == null) {
                return fail(
                        assertionResult,
                        "SampleResult was null; cannot read webhook response payload.",
                        primarySecret,
                        secondarySecret
                );
            }
            byte[] raw = response.getResponseData();
            payloadBytes = raw == null ? new byte[0] : raw;
        }

        PaymosWebhookSigner.VerificationResult verification = PaymosWebhookSigner.verify(
                secrets,
                signatureHeader,
                payloadBytes,
                clock().getAsLong(),
                toleranceSeconds
        );

        if (!verification.valid()) {
            return fail(
                    assertionResult,
                    "Paymos webhook signature verification failed (" + verification.reason() + "): "
                            + verification.message(),
                    primarySecret,
                    secondarySecret
            );
        }

        assertionResult.setFailure(false);
        assertionResult.setError(false);
        return assertionResult;
    }

    private static AssertionResult fail(
            AssertionResult result,
            String message,
            String... activeSecrets
    ) {
        result.setFailure(true);
        result.setFailureMessage(SecretRedactor.redact(message, activeSecrets));
        return result;
    }
}
