package io.paymos.jmeter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosSigner;
import io.paymos.jmeter.core.PaymosWebhookSigner;
import io.paymos.jmeter.core.SecretRedactor;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Self-contained Paymos conformance test suite loading {@code /contract.json} and verifying all
 * 20/20 canonical vectors (3 request-signing + 1 dual-v1 webhook + 16 TON webhooks), plus
 * canonical constants, checkout URL validation, and secret redaction.
 */
class ConformanceVectorsTest {

    private static Map<String, Object> contract;
    private static Map<String, Object> vectors;

    @BeforeAll
    static void loadContract() throws IOException {
        try (InputStream in = ConformanceVectorsTest.class.getResourceAsStream("/contract.json")) {
            assertNotNull(in, "src/test/resources/contract.json must be present on test classpath");
            String json = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            contract = TestJson.parseObject(json);
            vectors = TestJson.getObject(contract, "vectors");
            assertNotNull(vectors, "contract.json must contain vectors");
        }
    }

    @Test
    void baseUrlAndUserAgentMatchContract() {
        assertEquals("https://api.paymos.io", TestJson.getString(contract, "base_url"));
        assertEquals(PaymosConstants.API_BASE_URL, TestJson.getString(contract, "base_url"));
        assertTrue(PaymosConstants.USER_AGENT.startsWith(TestJson.getString(contract, "user_agent_prefix")));
    }

    @Test
    void vector01_postSigning() {
        Map<String, Object> v = TestJson.getObject(vectors, "post_signing");
        assertNotNull(v);

        String apiKey = TestJson.getString(v, "api_key");
        String apiSecret = TestJson.getString(v, "api_secret");
        String ts = TestJson.getString(v, "timestamp");
        String method = TestJson.getString(v, "method");
        String path = TestJson.getString(v, "path");
        String query = TestJson.getString(v, "query");
        String body = TestJson.getString(v, "body");

        assertEquals(
                TestJson.getString(v, "body_sha256"),
                PaymosSigner.bodyHash(body.getBytes(StandardCharsets.UTF_8))
        );

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig);
        assertEquals(TestJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(TestJson.getString(v, "authorization"), auth);
    }

    @Test
    void vector02_postEmptyBodySigning() {
        Map<String, Object> v = TestJson.getObject(vectors, "post_empty_body_signing");
        assertNotNull(v);

        assertEquals("", PaymosSigner.bodyHash(new byte[0]));
        assertEquals("", PaymosSigner.bodyHash(null));
        assertEquals(TestJson.getString(v, "body_sha256"), PaymosSigner.bodyHash(new byte[0]));

        String apiKey = TestJson.getString(v, "api_key");
        String apiSecret = TestJson.getString(v, "api_secret");
        String ts = TestJson.getString(v, "timestamp");
        String method = TestJson.getString(v, "method");
        String path = TestJson.getString(v, "path");
        String query = TestJson.getString(v, "query");
        String body = TestJson.getString(v, "body");

        String canonical = PaymosSigner.stringToSign(ts, method, path, query, body);
        assertTrue(canonical.endsWith("\n"), "Body-less canonical string must end with trailing newline");

        String sig = PaymosSigner.sign(apiSecret, canonical);
        assertEquals("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig);
        assertEquals(TestJson.getString(v, "signature"), sig);

        String auth = PaymosSigner.authorizationHeader(apiKey, apiSecret, ts, method, path, query, body);
        assertEquals(TestJson.getString(v, "authorization"), auth);
    }

    @Test
    void vector03_getQuerySigning() {
        Map<String, Object> v = TestJson.getObject(vectors, "get_query_signing");
        assertNotNull(v);

        Map<String, Object> filters = new LinkedHashMap<>();
        filters.put("status", List.of("paid_over", "paid"));
        filters.put("project_id", "prj/a");
        filters.put("limit", 50);

        String builtQuery = PaymosSigner.buildQuery(filters);
        assertEquals(TestJson.getString(v, "query"), builtQuery);

        String rawUnsorted = "status=paid_over&project_id=prj%2Fa&limit=50&status=paid";
        assertEquals(TestJson.getString(v, "query"), PaymosSigner.canonicalizeRawQuery(rawUnsorted));

        String canonical = PaymosSigner.stringToSign(
                TestJson.getString(v, "timestamp"),
                TestJson.getString(v, "method"),
                TestJson.getString(v, "path"),
                builtQuery,
                TestJson.getString(v, "body")
        );
        String sig = PaymosSigner.sign(TestJson.getString(v, "api_secret"), canonical);
        assertEquals("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig);
        assertEquals(TestJson.getString(v, "signature"), sig);
    }

    @Test
    void vector04_webhookDualV1Signature() {
        Map<String, Object> v = TestJson.getObject(vectors, "webhook");
        assertNotNull(v);

        String secret = TestJson.getString(v, "secret");
        long ts = TestJson.getLong(v, "timestamp");
        long now = TestJson.getLong(v, "now");
        long tol = TestJson.getLong(v, "tolerance_seconds");
        String rawBody = TestJson.getString(v, "raw_body");
        String expectedSig = TestJson.getString(v, "signature");
        String header = TestJson.getString(v, "header");

        assertEquals("8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", expectedSig);
        assertEquals(
                "t=" + ts + ",v1=" + expectedSig,
                PaymosWebhookSigner.generateHeader(secret, rawBody.getBytes(StandardCharsets.UTF_8), ts)
        );

        PaymosWebhookSigner.VerificationResult result = PaymosWebhookSigner.verify(
                List.of(secret),
                header,
                rawBody.getBytes(StandardCharsets.UTF_8),
                now,
                tol
        );
        assertTrue(result.valid(), () -> "Expected valid dual-v1 webhook: " + result.message());
        assertEquals(ts, result.timestamp());
        assertEquals(0, result.matchedSecretIndex());
        assertEquals(1, result.matchedSignatureIndex());
    }

    @Test
    @SuppressWarnings("unchecked")
    void vectors05to20_allSixteenTonWebhooks() {
        Map<String, Object> tonBlock = TestJson.getObject(vectors, "ton_webhooks");
        assertNotNull(tonBlock);
        String secret = TestJson.getString(tonBlock, "secret");
        long now = TestJson.getLong(tonBlock, "now");
        List<Object> tonVectors = TestJson.getArray(tonBlock, "vectors");
        assertNotNull(tonVectors);
        assertEquals(16, tonVectors.size(), "Expected all 16 TON webhook vectors (vectors 5..20)");

        for (Object item : tonVectors) {
            Map<String, Object> vec = (Map<String, Object>) item;
            String name = TestJson.getString(vec, "name");
            String header = TestJson.getString(vec, "header");
            String rawBody = TestJson.getString(vec, "raw_body");

            PaymosWebhookSigner.VerificationResult result = PaymosWebhookSigner.verify(
                    List.of(secret),
                    header,
                    rawBody.getBytes(StandardCharsets.UTF_8),
                    now,
                    PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
            );
            assertTrue(result.valid(), () -> "TON vector '" + name + "' failed: " + result.message());

            Map<String, Object> envelope = TestJson.parseObject(rawBody);
            assertEquals(TestJson.getString(vec, "event_id"), TestJson.getString(envelope, "event_id"), name);
            assertEquals(TestJson.getString(vec, "event_type"), TestJson.getString(envelope, "event_type"), name);
            assertTrue(PaymosConstants.isWebhookEventType(TestJson.getString(envelope, "event_type")), name);
            assertEquals(TestJson.getLong(vec, "version"), TestJson.getLong(envelope, "version"), name);
            assertEquals(now, TestJson.getLong(envelope, "occurred_at"), name);

            Map<String, Object> data = TestJson.getObject(envelope, "data");
            List<Object> expectations = TestJson.getArray(vec, "expect");
            assertNotNull(expectations, name);
            for (Object expObj : expectations) {
                Map<String, Object> exp = (Map<String, Object>) expObj;
                List<Object> rawPath = TestJson.getArray(exp, "path");
                String[] path = rawPath.stream().map(String::valueOf).toArray(String[]::new);
                assertEquals(exp.get("value"), TestJson.getPath(data, path),
                        () -> name + " mismatch at " + String.join(".", path));
            }
        }
    }

    @Test
    void canonicalProductConstantsAreExact() {
        // 5 assets: 4 stablecoins (2 decimals) + 1 gold-backed asset XAUT (6 decimals)
        assertEquals(4, PaymosConstants.STABLECOINS.size());
        assertEquals(1, PaymosConstants.GOLD_BACKED_ASSETS.size());
        assertEquals(5, PaymosConstants.SUPPORTED_ASSETS.size());
        assertTrue(PaymosConstants.isStablecoin("USDT"));
        assertTrue(PaymosConstants.isStablecoin("USDC"));
        assertTrue(PaymosConstants.isStablecoin("USD1"));
        assertTrue(PaymosConstants.isStablecoin("DAI"));
        assertFalse(PaymosConstants.isStablecoin("XAUT"));
        assertTrue(PaymosConstants.isGoldBackedAsset("XAUT"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("USDT"));
        assertEquals(6, PaymosConstants.getCurrencyDecimals("XAUT"));

        // 13 deposit networks / 11 withdrawal networks (NEAR & SUI deposit-only)
        assertEquals(13, PaymosConstants.DEPOSIT_NETWORKS.size());
        assertEquals(11, PaymosConstants.WITHDRAWAL_NETWORKS.size());
        assertEquals(2, PaymosConstants.DEPOSIT_ONLY_NETWORKS.size());
        assertTrue(PaymosConstants.isDepositNetwork("NEAR"));
        assertTrue(PaymosConstants.isDepositNetwork("SUI"));
        assertFalse(PaymosConstants.isWithdrawalNetwork("NEAR"));
        assertFalse(PaymosConstants.isWithdrawalNetwork("SUI"));
        assertTrue(PaymosConstants.isDepositOnlyNetwork("NEAR"));
        assertTrue(PaymosConstants.isDepositOnlyNetwork("SUI"));
        assertTrue(PaymosConstants.isWithdrawalNetwork("PLASMA"));

        // 45 ISO 4217 fiat currencies
        assertEquals(45, PaymosConstants.FIAT_CURRENCIES.size());
        assertEquals(0, PaymosConstants.getCurrencyDecimals("JPY"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("KRW"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("VND"));
        assertEquals(0, PaymosConstants.getCurrencyDecimals("CLP"));
        assertEquals(3, PaymosConstants.getCurrencyDecimals("BHD"));
        assertEquals(3, PaymosConstants.getCurrencyDecimals("KWD"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("USD"));
        assertEquals(2, PaymosConstants.getCurrencyDecimals("EUR"));

        // 18 canonical webhook events
        assertEquals(9, PaymosConstants.INVOICE_WEBHOOK_EVENTS.size());
        assertEquals(6, PaymosConstants.WITHDRAWAL_WEBHOOK_EVENTS.size());
        assertEquals(3, PaymosConstants.PAYMENT_CHANNEL_WEBHOOK_EVENTS.size());
        assertEquals(18, PaymosConstants.WEBHOOK_EVENTS.size());
        assertTrue(PaymosConstants.isWebhookEventType("invoice.paid_late"));
        assertTrue(PaymosConstants.isWebhookEventType("withdrawal.completion_rewound"));
        assertTrue(PaymosConstants.isWebhookEventType("payment_channel.deposit.confirmed"));

        // Checkout URL allowlist
        assertTrue(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/inv_123"));
        assertTrue(PaymosConstants.isAllowedCheckoutUrl("https://pay.paymos.io/i/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("http://checkout.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://evil.example/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io:8443/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://user@checkout.paymos.io/invoice/inv_123"));
        assertFalse(PaymosConstants.isAllowedCheckoutUrl("https://checkout.paymos.io/invoice/../admin"));
    }

    @Test
    void secretRedactorClassifiesKeysAndScrubsSecrets() {
        SecretRedactor.KeyMetadata livePay = SecretRedactor.classifyApiKey("pk_live_abc123456789");
        assertEquals(SecretRedactor.KeyRole.PAYMENT, livePay.role());
        assertEquals(SecretRedactor.KeyEnvironment.LIVE, livePay.environment());

        SecretRedactor.KeyMetadata testPayout = SecretRedactor.classifyApiKey("rk_test_xyz987654321");
        assertEquals(SecretRedactor.KeyRole.PAYOUT, testPayout.role());
        assertEquals(SecretRedactor.KeyEnvironment.SANDBOX, testPayout.environment());

        assertThrows(IllegalArgumentException.class, () -> SecretRedactor.classifyApiKey("wgt_public_key"));
        assertThrows(IllegalArgumentException.class, () -> SecretRedactor.classifyApiKey("pk_test_bad key"));
        assertThrows(IllegalArgumentException.class, () -> SecretRedactor.classifyApiKey("pk_test_key\n"));
        assertThrows(IllegalArgumentException.class, () -> SecretRedactor.validateApiSecret("  "));

        String secret = "super_sensitive_secret_987";
        String redacted = SecretRedactor.redact(
                "Error signing with " + secret
                        + " header Authorization: HMAC-SHA256 pk_test_key:SIG=="
                        + " tokens sk_live_abc+def/ghi=jkl.123 whsec_live_123/456+789= whsec_test_abc.def==",
                secret
        );
        assertFalse(redacted.contains(secret));
        assertFalse(redacted.contains("pk_test_key:SIG=="));
        assertFalse(redacted.contains("sk_live_"));
        assertFalse(redacted.contains("jkl.123"));
        assertFalse(redacted.contains("whsec_live_"));
        assertFalse(redacted.contains("789="));
        assertFalse(redacted.contains("whsec_test_"));
        assertFalse(redacted.contains("def=="));

        assertTrue(SecretRedactor.isUnresolvedJMeterExpression("${PAYMOS_WEBHOOK_SECRET}"));
        assertFalse(SecretRedactor.isUnresolvedJMeterExpression("whsec_real_secret"));
    }

    @Test
    void signerRejectsTrailingNewlineTimestampAndPreservesSurrogatePairEmoji() {
        assertThrows(
                IllegalArgumentException.class,
                () -> PaymosSigner.stringToSign("1700000000\n", "GET", "/v1/time", "", "")
        );

        String emoji = "\uD83D\uDE80";
        assertEquals("hi_" + emoji + "_end", PaymosSigner.percentDecodeUtf8("hi_" + emoji + "_end"));
        assertEquals("?a=1&emoji=%F0%9F%9A%80", PaymosSigner.canonicalizeRawQuery("emoji=" + emoji + "&a=1"));
    }
}
