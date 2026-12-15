package io.paymos.jmeter.core;

import java.util.regex.Pattern;

/**
 * API key validation, key masking, and secret redaction utilities ensuring that
 * {@code api_secret}, {@code webhook_secret}, and signed {@code Authorization}
 * headers never leak into JMeter logs or Assertion failure messages.
 */
public final class SecretRedactor {

    private static final int MAX_CREDENTIAL_LENGTH = 256;
    private static final Pattern API_KEY_PATTERN =
            Pattern.compile("\\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\\z");
    private static final Pattern AUTH_HEADER_REDACT =
            Pattern.compile("HMAC-SHA256\\s+[^\\s,;\"]+", Pattern.CASE_INSENSITIVE);
    private static final Pattern SECRET_TOKEN_REDACT =
            Pattern.compile("(?:sk_live_|sk_test_|whsec_live_|whsec_test_|whsec_)[A-Za-z0-9_\\-+/=.]{4,}");
    private static final Pattern UNRESOLVED_JMETER_EXPR =
            Pattern.compile("\\A\\$\\{[^}]+}\\z");

    private SecretRedactor() {
    }

    /** Paymos Merchant API key role determined by prefix. */
    public enum KeyRole {
        /** Payment API key ({@code pk_live_*} or {@code pk_test_*}). */
        PAYMENT,
        /** Payout API key ({@code rk_live_*} or {@code rk_test_*}). */
        PAYOUT
    }

    /** Paymos environment determined purely by API key prefix on {@code https://api.paymos.io}. */
    public enum KeyEnvironment {
        /** Production mainnet environment ({@code pk_live_*} or {@code rk_live_*}). */
        LIVE,
        /** Sandbox test environment ({@code pk_test_*} or {@code rk_test_*}). */
        SANDBOX
    }

    /**
     * Validated metadata parsed from a Paymos Merchant API key.
     *
     * @param role key role (payment or payout)
     * @param environment live or sandbox environment
     * @param maskedKey masked display value safe for logging
     */
    public record KeyMetadata(KeyRole role, KeyEnvironment environment, String maskedKey) {
    }

    /**
     * Validates and classifies a Paymos Merchant API key ({@code pk_live_*}, {@code pk_test_*},
     * {@code rk_live_*}, {@code rk_test_*}). Explicitly rejects widget public keys ({@code wgt_*})
     * and keys containing whitespace or control characters.
     *
     * @param apiKey Merchant API key
     * @return key role, environment, and masked display value
     * @throws IllegalArgumentException if invalid
     */
    public static KeyMetadata classifyApiKey(String apiKey) {
        if (apiKey == null || apiKey.isEmpty()) {
            throw new IllegalArgumentException("API key is required.");
        }
        if (apiKey.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API key exceeds maximum allowed length.");
        }
        if (containsWhitespaceOrControl(apiKey)) {
            throw new IllegalArgumentException("API key must not contain whitespace or control characters.");
        }
        if (apiKey.startsWith("wgt_")) {
            throw new IllegalArgumentException(
                    "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests. "
                            + "Use pk_live_*, pk_test_*, rk_live_*, or rk_test_*.");
        }
        if (!API_KEY_PATTERN.matcher(apiKey).matches()) {
            throw new IllegalArgumentException(
                    "API key must start with pk_live_, pk_test_, rk_live_, or rk_test_ followed by ASCII alphanumeric, underscore, or hyphen characters.");
        }
        if (apiKey.startsWith("pk_live_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        if (apiKey.startsWith("pk_test_")) {
            return new KeyMetadata(KeyRole.PAYMENT, KeyEnvironment.SANDBOX, maskKey(apiKey));
        }
        if (apiKey.startsWith("rk_live_")) {
            return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.LIVE, maskKey(apiKey));
        }
        return new KeyMetadata(KeyRole.PAYOUT, KeyEnvironment.SANDBOX, maskKey(apiKey));
    }

    /**
     * Validates a Paymos Merchant API signing secret without ever echoing its value.
     *
     * @param apiSecret Merchant API signing secret
     * @throws IllegalArgumentException if blank, overlong, or containing ASCII control characters
     */
    public static void validateApiSecret(String apiSecret) {
        if (apiSecret == null || apiSecret.isBlank()) {
            throw new IllegalArgumentException("API secret is required.");
        }
        if (apiSecret.length() > MAX_CREDENTIAL_LENGTH) {
            throw new IllegalArgumentException("API secret exceeds maximum allowed length.");
        }
        if (containsControlChar(apiSecret)) {
            throw new IllegalArgumentException("API secret must not contain control characters.");
        }
    }

    /**
     * Returns a masked display representation of an API key safe for JMeter logs.
     *
     * @param key API key value (nullable)
     * @return masked representation
     */
    public static String maskKey(String key) {
        if (key == null || key.isBlank()) {
            return "(empty)";
        }
        if (key.length() <= 12) {
            int prefixLen = Math.min(4, key.length());
            return key.substring(0, prefixLen) + "****";
        }
        return key.substring(0, 8) + "..." + key.substring(key.length() - 4);
    }

    /**
     * Scrubs active secrets, signed {@code HMAC-SHA256} headers, and known Paymos secret token
     * prefixes from arbitrary text before logging or reporting assertion failures.
     *
     * @param text text to sanitize
     * @param activeSecrets optional active secrets to redact verbatim
     * @return redacted string (or empty string when {@code text} is {@code null})
     */
    public static String redact(String text, String... activeSecrets) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String sanitized = text;
        if (activeSecrets != null) {
            for (String secret : activeSecrets) {
                if (secret != null && !secret.isEmpty()) {
                    sanitized = sanitized.replace(secret, "[REDACTED]");
                    String trimmed = secret.trim();
                    if (!trimmed.isEmpty() && !trimmed.equals(secret)) {
                        sanitized = sanitized.replace(trimmed, "[REDACTED]");
                    }
                }
            }
        }
        sanitized = AUTH_HEADER_REDACT.matcher(sanitized).replaceAll("HMAC-SHA256 [REDACTED]");
        sanitized = SECRET_TOKEN_REDACT.matcher(sanitized).replaceAll("[REDACTED]");
        return sanitized;
    }

    /**
     * Returns {@code true} if {@code value} is an unresolved JMeter variable expression such as
     * {@code ${PAYMOS_WEBHOOK_SECRET}}.
     *
     * @param value candidate secret or configuration string
     * @return {@code true} if the entire trimmed value matches {@code ${...}}
     */
    public static boolean isUnresolvedJMeterExpression(String value) {
        return value != null && UNRESOLVED_JMETER_EXPR.matcher(value.trim()).matches();
    }

    /**
     * Returns {@code true} if {@code value} contains any ASCII control character ({@code <= 0x1F} or {@code 0x7F}).
     *
     * @param value candidate string
     * @return {@code true} if any control character is present
     */
    public static boolean containsControlCharacters(String value) {
        return value != null && containsControlChar(value);
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x1F || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
