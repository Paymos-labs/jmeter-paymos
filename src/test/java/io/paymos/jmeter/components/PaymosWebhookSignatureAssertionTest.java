package io.paymos.jmeter.components;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.jmeter.core.PaymosWebhookSigner;
import java.nio.charset.StandardCharsets;
import org.apache.jmeter.assertions.AssertionResult;
import org.apache.jmeter.samplers.SampleResult;
import org.apache.jmeter.threads.JMeterContext;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterVariables;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tests {@link PaymosWebhookSignatureAssertion} across valid signatures, dual-secret rotation,
 * variable sources, tampered payloads, expired timestamps, missing headers, and zero secret leaks.
 */
class PaymosWebhookSignatureAssertionTest {

    private static final String CANONICAL_BODY =
            "{\"event_id\":\"evt_123\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"invoice_id\":\"inv_123\"}}";
    private static final String CANONICAL_DUAL_V1_HEADER =
            "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
                    + "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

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
    void passesOnValidCanonicalDualV1ResponseHeader() {
        SampleResult sample = responseSample(CANONICAL_DUAL_V1_HEADER, CANONICAL_BODY);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret("whsec_test_secret");
        assertion.setToleranceSeconds("300");
        assertion.setClock(() -> 1700000000L);

        AssertionResult result = assertion.getResult(sample);
        assertFalse(result.isFailure(), () -> "Expected pass, got: " + result.getFailureMessage());
        assertFalse(result.isError());
    }

    @Test
    void passesOnDualSecretRotationWhenSignedBySecondarySecret() {
        String primary = "whsec_primary_active_999";
        String secondary = "whsec_secondary_prev_888";
        String header = PaymosWebhookSigner.generateHeader(
                secondary, CANONICAL_BODY.getBytes(StandardCharsets.UTF_8), 1700000000L);

        SampleResult sample = responseSample(header, CANONICAL_BODY);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret(primary);
        assertion.setSecondaryWebhookSecret(secondary);
        assertion.setClock(() -> 1700000000L);

        AssertionResult result = assertion.getResult(sample);
        assertFalse(result.isFailure(), () -> "Secondary rotation secret should pass: " + result.getFailureMessage());
    }

    @Test
    void supportsJMeterVariablesForHeaderAndPayload() {
        String secret = "whsec_var_mode_secret";
        vars.put("CAPTURED_SIG", PaymosWebhookSigner.generateHeader(
                secret, CANONICAL_BODY.getBytes(StandardCharsets.UTF_8), 1700000000L));
        vars.put("CAPTURED_BODY", CANONICAL_BODY);
        vars.put("WH_SECRET", secret);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret("${WH_SECRET}");
        assertion.setSignatureVariable("CAPTURED_SIG");
        assertion.setPayloadVariable("CAPTURED_BODY");
        assertion.setClock(() -> 1700000000L);

        AssertionResult result = assertion.getResult(new SampleResult());
        assertFalse(result.isFailure(), () -> "Variable mode should pass: " + result.getFailureMessage());
    }

    @Test
    void failsOnTamperedBodyWithoutLeakingSecret() {
        String primarySecret = "whsec_top_secret_do_not_leak_primary";
        String secondarySecret = "whsec_top_secret_do_not_leak_secondary";
        String header = PaymosWebhookSigner.generateHeader(
                primarySecret, CANONICAL_BODY.getBytes(StandardCharsets.UTF_8), 1700000000L);
        String tampered = CANONICAL_BODY.replace("inv_123", "inv_999");

        SampleResult sample = responseSample(header, tampered);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret(primarySecret);
        assertion.setSecondaryWebhookSecret(secondarySecret);
        assertion.setClock(() -> 1700000000L);

        AssertionResult result = assertion.getResult(sample);
        assertTrue(result.isFailure());
        assertSecretFree(result.getFailureMessage(), primarySecret, secondarySecret);
        assertTrue(result.getFailureMessage().contains("SIGNATURE_MISMATCH"));
    }

    @Test
    void failsOnExpiredTimestampWithoutLeakingSecret() {
        String secret = "whsec_expired_secret_no_leak";
        String header = PaymosWebhookSigner.generateHeader(
                secret, CANONICAL_BODY.getBytes(StandardCharsets.UTF_8), 1700000000L);

        SampleResult sample = responseSample(header, CANONICAL_BODY);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret(secret);
        assertion.setToleranceSeconds("300");
        assertion.setClock(() -> 1700000301L);

        AssertionResult result = assertion.getResult(sample);
        assertTrue(result.isFailure());
        assertSecretFree(result.getFailureMessage(), secret);
        assertTrue(result.getFailureMessage().contains("TIMESTAMP_SKEW"));
    }

    @Test
    void failsOnMissingAndDuplicateHeadersWithoutLeakingSecret() {
        String secret = "whsec_missing_header_no_leak";

        SampleResult missingHeaderSample = new SampleResult();
        missingHeaderSample.setResponseHeaders("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n");
        missingHeaderSample.setResponseData(CANONICAL_BODY.getBytes(StandardCharsets.UTF_8));

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret(secret);
        assertion.setClock(() -> 1700000000L);

        AssertionResult missingResult = assertion.getResult(missingHeaderSample);
        assertTrue(missingResult.isFailure());
        assertSecretFree(missingResult.getFailureMessage(), secret);
        assertTrue(missingResult.getFailureMessage().contains("Missing X-Webhook-Signature"));

        SampleResult dupHeaderSample = new SampleResult();
        dupHeaderSample.setResponseHeaders(
                "HTTP/1.1 200 OK\r\n"
                        + "X-Webhook-Signature: " + CANONICAL_DUAL_V1_HEADER + "\r\n"
                        + "X-Webhook-Signature: " + CANONICAL_DUAL_V1_HEADER + "\r\n"
        );
        dupHeaderSample.setResponseData(CANONICAL_BODY.getBytes(StandardCharsets.UTF_8));

        AssertionResult dupResult = assertion.getResult(dupHeaderSample);
        assertTrue(dupResult.isFailure());
        assertSecretFree(dupResult.getFailureMessage(), secret);
        assertTrue(dupResult.getFailureMessage().contains("Multiple X-Webhook-Signature"));
    }

    @Test
    void failsOnNegativeToleranceOrBlankSecret() {
        SampleResult sample = responseSample(CANONICAL_DUAL_V1_HEADER, CANONICAL_BODY);

        PaymosWebhookSignatureAssertion badTolerance = new PaymosWebhookSignatureAssertion();
        badTolerance.setWebhookSecret("whsec_test_secret");
        badTolerance.setToleranceSeconds("-10");
        assertTrue(badTolerance.getResult(sample).isFailure());

        PaymosWebhookSignatureAssertion blankSecret = new PaymosWebhookSignatureAssertion();
        blankSecret.setWebhookSecret("");
        assertTrue(blankSecret.getResult(sample).isFailure());

        // MEDIUM-3: unresolved JMeter variable expressions fail closed
        PaymosWebhookSignatureAssertion unresolvedPrimary = new PaymosWebhookSignatureAssertion();
        unresolvedPrimary.setWebhookSecret("${UNRESOLVED_SECRET}");
        AssertionResult unresRes = unresolvedPrimary.getResult(sample);
        assertTrue(unresRes.isFailure());
        assertTrue(unresRes.getFailureMessage().contains("unresolved JMeter variable"));

        PaymosWebhookSignatureAssertion unresolvedSecondary = new PaymosWebhookSignatureAssertion();
        unresolvedSecondary.setWebhookSecret("whsec_test_secret");
        unresolvedSecondary.setSecondaryWebhookSecret("${UNRESOLVED_PREV}");
        assertTrue(unresolvedSecondary.getResult(sample).isFailure());
    }

    @Test
    void rejectsObsFoldSpoofingAndSpaceBeforeColonWhileUnfoldingLegitimateContinuations() {
        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret("whsec_test_secret");
        assertion.setClock(() -> 1700000000L);

        // 1. Spoofing via folded continuation of unrelated header MUST be rejected
        SampleResult spoofed = new SampleResult();
        spoofed.setResponseHeaders(
                "HTTP/1.1 200 OK\r\n"
                        + "X-Custom: benign\r\n"
                        + " X-Webhook-Signature: " + CANONICAL_DUAL_V1_HEADER + "\r\n"
        );
        spoofed.setResponseData(CANONICAL_BODY.getBytes(StandardCharsets.UTF_8));
        AssertionResult spoofedResult = assertion.getResult(spoofed);
        assertTrue(spoofedResult.isFailure());
        assertTrue(spoofedResult.getFailureMessage().contains("Missing X-Webhook-Signature"));

        // 2. RFC 7230 §3.2.4 space before colon MUST be rejected
        SampleResult spaceBeforeColon = new SampleResult();
        spaceBeforeColon.setResponseHeaders(
                "HTTP/1.1 200 OK\r\n"
                        + "X-Webhook-Signature : " + CANONICAL_DUAL_V1_HEADER + "\r\n"
        );
        spaceBeforeColon.setResponseData(CANONICAL_BODY.getBytes(StandardCharsets.UTF_8));
        assertTrue(assertion.getResult(spaceBeforeColon).isFailure());

        // 3. Legitimate obs-fold continuation of X-Webhook-Signature unfolds cleanly
        SampleResult foldedValid = new SampleResult();
        foldedValid.setResponseHeaders(
                "HTTP/1.1 200 OK\r\n"
                        + "X-Webhook-Signature: t=1700000000,\r\n"
                        + " v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b\r\n"
        );
        foldedValid.setResponseData(CANONICAL_BODY.getBytes(StandardCharsets.UTF_8));
        AssertionResult foldedResult = assertion.getResult(foldedValid);
        assertFalse(foldedResult.isFailure(), () -> "Legitimate obs-fold failed: " + foldedResult.getFailureMessage());
    }

    @Test
    void avoidsDoubleInterpolationWhenRunningVersionIsTrue() {
        vars.put("INNER", "EXPANDED_WRONG");
        String literalSecret = "whsec_prefix_${INNER}";
        String header = PaymosWebhookSigner.generateHeader(
                literalSecret, CANONICAL_BODY.getBytes(StandardCharsets.UTF_8), 1700000000L);
        SampleResult sample = responseSample(header, CANONICAL_BODY);

        PaymosWebhookSignatureAssertion assertion = new PaymosWebhookSignatureAssertion();
        assertion.setWebhookSecret(literalSecret);
        assertion.setClock(() -> 1700000000L);
        assertion.setRunningVersion(true);

        AssertionResult result = assertion.getResult(sample);
        assertFalse(result.isFailure(), () -> "Expected runningVersion literal secret to pass: " + result.getFailureMessage());
    }

    private static SampleResult responseSample(String signatureHeader, String body) {
        SampleResult sample = new SampleResult();
        sample.setResponseHeaders(
                "HTTP/1.1 200 OK\r\n"
                        + "Content-Type: application/json\r\n"
                        + "X-Webhook-Signature: " + signatureHeader + "\r\n"
        );
        sample.setResponseData(body.getBytes(StandardCharsets.UTF_8));
        return sample;
    }

    private static void assertSecretFree(String message, String... secrets) {
        assertNotNull(message);
        for (String s : secrets) {
            assertFalse(message.contains(s), "Failure message must never expose secret material");
        }
    }
}
