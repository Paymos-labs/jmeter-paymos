package io.paymos.jmeter.core;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure JDK generator and constant-time verifier for Paymos {@code X-Webhook-Signature} headers.
 *
 * <p>Implements the exact Paymos webhook signature contract:
 * <ul>
 *   <li>Header: {@code X-Webhook-Signature} ({@code t={unix},v1={64-lower-hex}[,v1=...]})</li>
 *   <li>Signed payload: {@code HMAC-SHA256(secret, "{t}.{raw_utf8_body}")}</li>
 *   <li>Supports dual-{@code v1=} rotation headers and multi-secret rotation lists</li>
 *   <li>Constant-time digest comparison via {@link MessageDigest#isEqual(byte[], byte[])}</li>
 *   <li>Overflow-safe replay tolerance window check (default 300 seconds)</li>
 *   <li>Never echoes webhook secrets in results or exceptions</li>
 * </ul>
 */
public final class PaymosWebhookSigner {

    /** Maximum accepted {@code v1=} signature entries per header. */
    public static final int MAX_V1_SIGNATURES = 16;

    /** Maximum accepted candidate signing secrets per verification or generation call. */
    public static final int MAX_SECRETS = 16;

    private static final int MAX_HEADER_SEGMENTS = 32;
    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();

    private PaymosWebhookSigner() {
    }

    /** Specific reason a webhook signature verification failed. */
    public enum FailureReason {
        /** No non-blank webhook signing secret was provided. */
        EMPTY_SECRET,
        /** More than {@link #MAX_SECRETS} candidate secrets were provided. */
        TOO_MANY_SECRETS,
        /** Payload exceeded {@link PaymosConstants#MAX_WEBHOOK_PAYLOAD_BYTES}. */
        PAYLOAD_TOO_LARGE,
        /** Header was missing, overlong, or did not contain canonical {@code t=} and {@code v1=} parts. */
        MALFORMED_HEADER,
        /** Timestamp {@code t=} fell outside the configured replay tolerance window. */
        TIMESTAMP_SKEW,
        /** None of the {@code v1=} digests matched any configured secret over the exact raw body. */
        SIGNATURE_MISMATCH
    }

    /**
     * Outcome of verifying a Paymos {@code X-Webhook-Signature} header against raw UTF-8 body bytes.
     *
     * @param valid {@code true} if signature and timestamp passed verification
     * @param reason failure category when {@code valid} is {@code false}, otherwise {@code null}
     * @param message human-readable diagnostic summary (guaranteed free of secret values)
     * @param timestamp parsed Unix timestamp in seconds when header parsed, otherwise {@code null}
     * @param matchedSecretIndex 0-based index of matched candidate secret when valid, otherwise {@code null}
     * @param matchedSignatureIndex 0-based index of matched {@code v1=} entry when valid, otherwise {@code null}
     */
    public record VerificationResult(
            boolean valid,
            FailureReason reason,
            String message,
            Long timestamp,
            Integer matchedSecretIndex,
            Integer matchedSignatureIndex
    ) {
        /**
         * Creates a passing verification result.
         *
         * @param timestamp verified Unix timestamp in seconds
         * @param secretIndex 0-based index of matched secret
         * @param signatureIndex 0-based index of matched {@code v1=} digest
         * @param message safe diagnostic summary
         * @return valid {@link VerificationResult}
         */
        public static VerificationResult ok(long timestamp, int secretIndex, int signatureIndex, String message) {
            return new VerificationResult(true, null, message, timestamp, secretIndex, signatureIndex);
        }

        /**
         * Creates a failing verification result.
         *
         * @param reason failure category
         * @param message safe diagnostic summary without secrets
         * @param timestamp parsed timestamp if available, else {@code null}
         * @return failed {@link VerificationResult}
         */
        public static VerificationResult fail(FailureReason reason, String message, Long timestamp) {
            return new VerificationResult(false, reason, message, timestamp, null, null);
        }
    }

    private record ParsedHeader(long timestamp, List<byte[]> validDigests) {
    }

    /**
     * Computes the lowercase 64-hex HMAC-SHA256 digest for {@code "{timestamp}.{rawBody}"}.
     *
     * @param secret webhook signing secret (must be non-blank)
     * @param rawBody exact UTF-8 webhook payload bytes (nullable treated as empty)
     * @param timestampSeconds non-negative Unix timestamp in seconds
     * @return 64-character lowercase hex signature
     */
    public static String computeSignatureHex(String secret, byte[] rawBody, long timestampSeconds) {
        if (secret == null || secret.isBlank()) {
            throw new IllegalArgumentException("Webhook signing secret must be non-empty.");
        }
        if (timestampSeconds < 0) {
            throw new IllegalArgumentException("Timestamp must be non-negative.");
        }
        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Webhook payload exceeds maximum allowed size.");
        }
        return LOWER_HEX.formatHex(computeHmac(secret, timestampSeconds, payloadBytes));
    }

    /**
     * Generates a single-signature {@code X-Webhook-Signature} header ({@code t={unix},v1={64-lower-hex}}).
     *
     * @param secret webhook signing secret
     * @param rawBody exact UTF-8 payload bytes
     * @param timestampSeconds non-negative Unix timestamp in seconds
     * @return formatted {@code X-Webhook-Signature} header value
     */
    public static String generateHeader(String secret, byte[] rawBody, long timestampSeconds) {
        return "t=" + timestampSeconds + ",v1=" + computeSignatureHex(secret, rawBody, timestampSeconds);
    }

    /**
     * Generates a dual-{@code v1=} rotation {@code X-Webhook-Signature} header signed with
     * both primary and secondary secrets.
     *
     * @param primarySecret active primary webhook signing secret
     * @param secondarySecret secondary/previous webhook signing secret
     * @param rawBody exact UTF-8 payload bytes
     * @param timestampSeconds non-negative Unix timestamp in seconds
     * @return formatted {@code t={unix},v1={primary_hex},v1={secondary_hex}} header value
     */
    public static String generateRotatedHeader(
            String primarySecret,
            String secondarySecret,
            byte[] rawBody,
            long timestampSeconds
    ) {
        if (primarySecret == null || primarySecret.isBlank()
                || secondarySecret == null || secondarySecret.isBlank()) {
            throw new IllegalArgumentException("Both primary and secondary webhook secrets must be non-empty.");
        }
        String first = computeSignatureHex(primarySecret, rawBody, timestampSeconds);
        String second = computeSignatureHex(secondarySecret, rawBody, timestampSeconds);
        return "t=" + timestampSeconds + ",v1=" + first + ",v1=" + second;
    }

    /**
     * Generates an {@code X-Webhook-Signature} header signed with one or more non-blank secrets.
     *
     * @param secrets list of one or more signing secrets
     * @param rawBody exact UTF-8 payload bytes
     * @param timestampSeconds non-negative Unix timestamp in seconds
     * @return formatted {@code t={unix},v1=...[,v1=...]} header value
     */
    public static String generateHeader(List<String> secrets, byte[] rawBody, long timestampSeconds) {
        List<String> active = collectActiveSecrets(secrets);
        if (active.isEmpty()) {
            throw new IllegalArgumentException("At least one non-empty webhook signing secret is required.");
        }
        if (active.size() > MAX_SECRETS) {
            throw new IllegalArgumentException("Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").");
        }
        StringBuilder header = new StringBuilder("t=").append(timestampSeconds);
        for (String secret : active) {
            header.append(",v1=").append(computeSignatureHex(secret, rawBody, timestampSeconds));
        }
        return header.toString();
    }

    /**
     * Verifies a webhook header with one secret using the current UTC clock and default 300-second tolerance.
     *
     * @param secret webhook signing secret
     * @param signatureHeader value of {@code X-Webhook-Signature}
     * @param rawBody exact raw UTF-8 body bytes
     * @return verification outcome
     */
    public static VerificationResult verify(String secret, String signatureHeader, byte[] rawBody) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                Instant.now().getEpochSecond(),
                PaymosConstants.DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        );
    }

    /**
     * Verifies a webhook header with one secret using an explicit clock and replay tolerance window.
     *
     * @param secret webhook signing secret
     * @param signatureHeader value of {@code X-Webhook-Signature}
     * @param rawBody exact raw UTF-8 body bytes
     * @param nowSeconds current Unix timestamp in seconds
     * @param toleranceSeconds allowed replay/clock skew in seconds (must be {@code >= 0})
     * @return verification outcome
     */
    public static VerificationResult verify(
            String secret,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        return verify(
                secret == null ? List.of() : List.of(secret),
                signatureHeader,
                rawBody,
                nowSeconds,
                toleranceSeconds
        );
    }

    /**
     * Verifies a Paymos {@code X-Webhook-Signature} header and raw UTF-8 body against one or more candidate secrets.
     *
     * @param secrets candidate webhook signing secrets (e.g. primary and secondary rotation secret)
     * @param signatureHeader value of {@code X-Webhook-Signature}
     * @param rawBody exact raw UTF-8 body bytes
     * @param nowSeconds current Unix timestamp in seconds
     * @param toleranceSeconds allowed replay/clock skew in seconds (must be {@code >= 0})
     * @return verification outcome (guaranteed free of secret material)
     */
    public static VerificationResult verify(
            List<String> secrets,
            String signatureHeader,
            byte[] rawBody,
            long nowSeconds,
            long toleranceSeconds
    ) {
        List<String> activeSecrets = collectActiveSecrets(secrets);
        if (activeSecrets.isEmpty()) {
            return VerificationResult.fail(
                    FailureReason.EMPTY_SECRET,
                    "At least one non-empty webhook signing secret is required.",
                    null
            );
        }
        if (activeSecrets.size() > MAX_SECRETS) {
            return VerificationResult.fail(
                    FailureReason.TOO_MANY_SECRETS,
                    "Too many webhook signing secrets configured (maximum " + MAX_SECRETS + ").",
                    null
            );
        }

        byte[] payloadBytes = rawBody == null ? new byte[0] : rawBody;
        if (payloadBytes.length > PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES) {
            return VerificationResult.fail(
                    FailureReason.PAYLOAD_TOO_LARGE,
                    "Webhook payload exceeds maximum allowed size ("
                            + PaymosConstants.MAX_WEBHOOK_PAYLOAD_BYTES + " bytes).",
                    null
            );
        }

        ParsedHeader parsed = parseHeader(signatureHeader);
        if (parsed == null) {
            return VerificationResult.fail(
                    FailureReason.MALFORMED_HEADER,
                    "Header " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                            + " must contain exactly one t=<unix> timestamp and at least one v1=<64-lower-hex> signature.",
                    null
            );
        }

        if (toleranceSeconds < 0 || isOutsideTolerance(nowSeconds, parsed.timestamp(), toleranceSeconds)) {
            return VerificationResult.fail(
                    FailureReason.TIMESTAMP_SKEW,
                    "Webhook timestamp " + parsed.timestamp()
                            + " is outside the allowed tolerance window (" + toleranceSeconds + "s).",
                    parsed.timestamp()
            );
        }

        int matchedSecretIndex = -1;
        int matchedSignatureIndex = -1;
        List<byte[]> digests = parsed.validDigests();
        for (int sIdx = 0; sIdx < activeSecrets.size(); sIdx++) {
            byte[] expected = computeHmac(activeSecrets.get(sIdx), parsed.timestamp(), payloadBytes);
            for (int vIdx = 0; vIdx < digests.size(); vIdx++) {
                boolean equal = MessageDigest.isEqual(digests.get(vIdx), expected);
                if (equal && matchedSecretIndex < 0) {
                    matchedSecretIndex = sIdx;
                    matchedSignatureIndex = vIdx;
                }
            }
        }

        if (matchedSecretIndex < 0) {
            return VerificationResult.fail(
                    FailureReason.SIGNATURE_MISMATCH,
                    "None of the v1 signatures in " + PaymosConstants.WEBHOOK_SIGNATURE_HEADER
                            + " matched the raw payload.",
                    parsed.timestamp()
            );
        }

        String msg = "Signature valid (t=" + parsed.timestamp()
                + ", matched secret #" + (matchedSecretIndex + 1)
                + ", v1 #" + (matchedSignatureIndex + 1) + ").";
        return VerificationResult.ok(parsed.timestamp(), matchedSecretIndex, matchedSignatureIndex, msg);
    }

    private static List<String> collectActiveSecrets(List<String> secrets) {
        List<String> active = new ArrayList<>();
        if (secrets != null) {
            for (String s : secrets) {
                if (s != null && !s.isBlank()) {
                    active.add(s);
                }
            }
        }
        return active;
    }

    private static boolean isOutsideTolerance(long nowSeconds, long timestampSeconds, long toleranceSeconds) {
        BigInteger diff = BigInteger.valueOf(nowSeconds).subtract(BigInteger.valueOf(timestampSeconds)).abs();
        return diff.compareTo(BigInteger.valueOf(toleranceSeconds)) > 0;
    }

    private static byte[] computeHmac(String secret, long timestampSeconds, byte[] rawBody) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            mac.update((timestampSeconds + ".").getBytes(StandardCharsets.US_ASCII));
            mac.update(rawBody);
            return mac.doFinal();
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    private static ParsedHeader parseHeader(String header) {
        if (header == null || header.isEmpty() || header.length() > PaymosConstants.MAX_WEBHOOK_HEADER_LENGTH) {
            return null;
        }
        for (int i = 0; i < header.length(); i++) {
            char c = header.charAt(i);
            if (c < 0x20 || c >= 0x7F) {
                return null;
            }
        }

        String[] parts = header.split(",", -1);
        if (parts.length > MAX_HEADER_SEGMENTS) {
            return null;
        }

        Long timestamp = null;
        int timestampCount = 0;
        List<byte[]> validDigests = new ArrayList<>();

        for (String rawPart : parts) {
            String trimmed = trimAsciiSpaces(rawPart);
            if (trimmed.isEmpty()) {
                return null;
            }
            int eq = trimmed.indexOf('=');
            if (eq < 1 || eq == trimmed.length() - 1) {
                return null;
            }
            String key = trimmed.substring(0, eq);
            String value = trimmed.substring(eq + 1);
            if (key.indexOf(' ') >= 0 || value.indexOf(' ') >= 0) {
                return null;
            }

            if ("t".equals(key)) {
                timestampCount++;
                if (timestampCount > 1 || !isCanonicalAsciiTimestamp(value)) {
                    return null;
                }
                try {
                    timestamp = Long.parseLong(value);
                } catch (NumberFormatException ex) {
                    return null;
                }
            } else if ("v1".equals(key)) {
                if (validDigests.size() >= MAX_V1_SIGNATURES || !isSixtyFourLowerHex(value)) {
                    return null;
                }
                validDigests.add(LOWER_HEX.parseHex(value));
            } else if (!isFutureVersionKey(key) || !isEvenHex(value)) {
                return null;
            }
        }

        if (timestamp == null || timestampCount != 1 || validDigests.isEmpty()) {
            return null;
        }
        return new ParsedHeader(timestamp, List.copyOf(validDigests));
    }

    private static String trimAsciiSpaces(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && s.charAt(start) == ' ') {
            start++;
        }
        while (end > start && s.charAt(end - 1) == ' ') {
            end--;
        }
        return s.substring(start, end);
    }

    private static boolean isCanonicalAsciiTimestamp(String value) {
        if (value == null || value.isEmpty() || value.length() > 19) {
            return false;
        }
        if (value.length() > 1 && value.charAt(0) == '0') {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isFutureVersionKey(String key) {
        if (key.length() < 2 || key.charAt(0) != 'v' || key.charAt(1) == '0') {
            return false;
        }
        for (int i = 1; i < key.length(); i++) {
            char c = key.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isEvenHex(String value) {
        if (value.length() < 2 || (value.length() & 1) != 0) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSixtyFourLowerHex(String value) {
        if (value == null || value.length() != 64) {
            return false;
        }
        for (int i = 0; i < 64; i++) {
            char c = value.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
}
