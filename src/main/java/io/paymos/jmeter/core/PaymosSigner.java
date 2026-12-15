package io.paymos.jmeter.core;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and RFC 3986 query encoder.
 *
 * <p>Implements the exact Paymos wire signing contract:
 * <ul>
 *   <li>{@code Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}}</li>
 *   <li>{@code X-Request-Timestamp: {unix_seconds}}</li>
 *   <li>Canonical string: {@code {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}}</li>
 *   <li>{@code body_hash}: lowercase hex SHA-256 of exact UTF-8 body bytes, or {@code ""} when there is no body</li>
 *   <li>Query parameters sorted lexicographically by key and by repeated value, RFC 3986 percent-encoded, with leading {@code ?} when non-empty</li>
 * </ul>
 */
public final class PaymosSigner {

    private static final String HMAC_ALGORITHM = "HmacSHA256";
    private static final HexFormat LOWER_HEX = HexFormat.of();
    private static final Pattern TIMESTAMP_PATTERN = Pattern.compile("\\A[0-9]{1,19}\\z");

    private PaymosSigner() {
    }

    /**
     * Decoded query parameter key-value pair used during RFC 3986 canonicalization.
     *
     * @param name decoded parameter key
     * @param value decoded parameter value (never {@code null}; empty string when valueless)
     * @param hasEquals whether the parameter was originally written with an {@code =} separator
     */
    public record QueryParam(String name, String value, boolean hasEquals) {
        /**
         * Validates non-null name and normalizes null value to empty string.
         *
         * @param name decoded parameter key
         * @param value decoded parameter value (never {@code null}; empty string when valueless)
         * @param hasEquals whether the parameter was originally written with an {@code =} separator
         */
        public QueryParam {
            Objects.requireNonNull(name, "name");
            if (value == null) {
                value = "";
            }
        }
    }

    /**
     * Computes the canonical Paymos body hash: lowercase hex SHA-256 of exact UTF-8 body bytes,
     * or the empty string {@code ""} when there is no body (never {@code sha256("")}).
     *
     * @param body exact UTF-8 request body bytes (nullable or empty)
     * @return lowercase hex SHA-256 or {@code ""}
     */
    public static String bodyHash(byte[] body) {
        if (body == null || body.length == 0) {
            return "";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            return LOWER_HEX.formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Builds the exact canonical string signed by Paymos Merchant API v1 requests.
     *
     * @param timestamp Unix timestamp in seconds (1-19 ASCII digits)
     * @param method HTTP method (converted to uppercase)
     * @param path request path starting with {@code /}
     * @param query canonical query string including leading {@code ?} when non-empty, or {@code ""}
     * @param body exact UTF-8 request body bytes (nullable or empty)
     * @return canonical string to sign
     */
    public static String stringToSign(String timestamp, String method, String path, String query, byte[] body) {
        if (timestamp == null || !TIMESTAMP_PATTERN.matcher(timestamp).matches()) {
            throw new IllegalArgumentException("Timestamp must be 1-19 ASCII digits.");
        }
        if (method == null || method.isBlank() || containsControlOrWhitespace(method)) {
            throw new IllegalArgumentException("HTTP method must be non-empty without control characters or whitespace.");
        }
        if (path == null || !path.startsWith("/") || containsControlOrWhitespace(path)
                || path.indexOf('?') >= 0 || path.indexOf('#') >= 0 || path.contains("//")) {
            throw new IllegalArgumentException(
                    "Path must start with '/' and must not contain query, fragment, empty segments, whitespace, or control characters.");
        }
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("Path must not contain dot traversal segments ('.' or '..').");
            }
        }
        String safeQuery = query == null ? "" : query;
        if (containsControlOrWhitespace(safeQuery)) {
            throw new IllegalArgumentException("Query string must not contain control characters or whitespace.");
        }
        if (!safeQuery.isEmpty() && (!safeQuery.startsWith("?") || safeQuery.indexOf('#') >= 0)) {
            throw new IllegalArgumentException("Non-empty query string must start with '?' and must not contain '#'.");
        }
        return timestamp
                + "\n"
                + method.toUpperCase(Locale.ROOT)
                + "\n"
                + path
                + "\n"
                + safeQuery
                + "\n"
                + bodyHash(body);
    }

    /**
     * Builds the exact canonical string signed by Paymos Merchant API v1 requests from a UTF-8 body string.
     *
     * @param timestamp Unix timestamp in seconds
     * @param method HTTP method
     * @param path request path starting with {@code /}
     * @param query canonical query string with optional leading {@code ?}
     * @param body UTF-8 request body string (nullable or empty)
     * @return canonical string to sign
     */
    public static String stringToSign(String timestamp, String method, String path, String query, String body) {
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return stringToSign(timestamp, method, path, query, bytes);
    }

    /**
     * Computes a Base64-encoded HMAC-SHA256 signature over a canonical request string.
     *
     * @param apiSecret Merchant API signing secret
     * @param canonicalString canonical payload from {@link #stringToSign(String, String, String, String, byte[])}
     * @return Base64-encoded HMAC-SHA256 signature
     */
    public static String sign(String apiSecret, String canonicalString) {
        SecretRedactor.validateApiSecret(apiSecret);
        try {
            Mac mac = Mac.getInstance(HMAC_ALGORITHM);
            mac.init(new SecretKeySpec(apiSecret.getBytes(StandardCharsets.UTF_8), HMAC_ALGORITHM));
            byte[] signature = mac.doFinal(canonicalString.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(signature);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA256 is unavailable in the JRE.", ex);
        }
    }

    /**
     * Builds the complete {@code Authorization} header value ({@code HMAC-SHA256 {api_key}:{base64}}).
     *
     * @param apiKey Merchant API key ({@code pk_live_*}, {@code pk_test_*}, {@code rk_live_*}, or {@code rk_test_*})
     * @param apiSecret Merchant API signing secret
     * @param timestamp Unix timestamp in seconds
     * @param method HTTP method
     * @param path request path starting with {@code /}
     * @param query canonical query string with optional leading {@code ?}
     * @param body exact UTF-8 request body bytes (nullable or empty)
     * @return complete {@code Authorization} header value
     */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            byte[] body
    ) {
        SecretRedactor.classifyApiKey(apiKey);
        String signature = sign(apiSecret, stringToSign(timestamp, method, path, query, body));
        return PaymosConstants.AUTHORIZATION_SCHEME_PREFIX + apiKey + ":" + signature;
    }

    /**
     * Builds the complete {@code Authorization} header value from a UTF-8 body string.
     *
     * @param apiKey Merchant API key
     * @param apiSecret Merchant API signing secret
     * @param timestamp Unix timestamp in seconds
     * @param method HTTP method
     * @param path request path starting with {@code /}
     * @param query canonical query string with optional leading {@code ?}
     * @param body UTF-8 request body string (nullable or empty)
     * @return complete {@code Authorization} header value
     */
    public static String authorizationHeader(
            String apiKey,
            String apiSecret,
            String timestamp,
            String method,
            String path,
            String query,
            String body
    ) {
        byte[] bytes = (body == null || body.isEmpty()) ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        return authorizationHeader(apiKey, apiSecret, timestamp, method, path, query, bytes);
    }

    /**
     * Builds a deterministic, lexicographically sorted RFC 3986 query string with a leading {@code ?}
     * when non-empty. Repeated values for the same key are also sorted lexicographically.
     *
     * @param params query parameter map (scalar or {@link Collection} values)
     * @return {@code ""} or {@code ?k1=v1&k2=v2...}
     */
    public static String buildQuery(Map<String, ?> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<QueryParam> pairs = new ArrayList<>();
        for (Map.Entry<String, ?> entry : params.entrySet()) {
            String key = entry.getKey();
            if (key == null || key.isBlank()) {
                throw new IllegalArgumentException("Query parameter key must not be null or blank.");
            }
            Object raw = entry.getValue();
            if (raw == null) {
                continue;
            }
            if (raw instanceof Collection<?> col) {
                for (Object item : col) {
                    if (item != null) {
                        String str = String.valueOf(item);
                        if (!str.isEmpty()) {
                            pairs.add(new QueryParam(key, str, true));
                        }
                    }
                }
            } else {
                String str = String.valueOf(raw);
                if (!str.isEmpty()) {
                    pairs.add(new QueryParam(key, str, true));
                }
            }
        }
        return canonicalizeQueryParams(pairs);
    }

    /**
     * Parses a raw URL query string (with or without leading {@code ?}) into decoded {@link QueryParam} entries.
     *
     * @param rawQuery raw query string (nullable or empty)
     * @return list of decoded query parameters
     */
    public static List<QueryParam> parseRawQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return List.of();
        }
        String trimmed = rawQuery.startsWith("?") ? rawQuery.substring(1) : rawQuery;
        if (trimmed.isEmpty()) {
            return List.of();
        }
        List<QueryParam> params = new ArrayList<>();
        for (String token : trimmed.split("&", -1)) {
            if (token.isEmpty()) {
                continue;
            }
            int eq = token.indexOf('=');
            if (eq < 0) {
                params.add(new QueryParam(percentDecodeUtf8(token), "", false));
            } else {
                String name = percentDecodeUtf8(token.substring(0, eq));
                String value = percentDecodeUtf8(token.substring(eq + 1));
                params.add(new QueryParam(name, value, true));
            }
        }
        return params;
    }

    /**
     * Parses and canonicalizes a raw URL query string into a sorted RFC 3986 query string
     * with a leading {@code ?} when non-empty.
     *
     * @param rawQuery raw query string (with or without leading {@code ?})
     * @return canonical query string ({@code ""} or {@code ?k1=v1&...})
     */
    public static String canonicalizeRawQuery(String rawQuery) {
        return canonicalizeQueryParams(parseRawQuery(rawQuery));
    }

    /**
     * Sorts and RFC 3986 percent-encodes a list of decoded query parameters.
     *
     * <p>Keys are sorted lexicographically, and repeated values for the same key are also
     * sorted lexicographically, matching the Paymos SDK conformance specification.
     *
     * @param params decoded query parameters
     * @return {@code ""} when empty, or {@code ?k1=v1&k2=v2...}
     */
    public static String canonicalizeQueryParams(List<QueryParam> params) {
        if (params == null || params.isEmpty()) {
            return "";
        }
        List<QueryParam> sorted = new ArrayList<>(params);
        sorted.sort(Comparator.comparing(QueryParam::name).thenComparing(QueryParam::value));
        List<String> encodedPairs = new ArrayList<>(sorted.size());
        for (QueryParam param : sorted) {
            if (param.name().isEmpty()) {
                continue;
            }
            String encodedKey = rfc3986Encode(param.name());
            if (param.hasEquals() || !param.value().isEmpty()) {
                encodedPairs.add(encodedKey + "=" + rfc3986Encode(param.value()));
            } else {
                encodedPairs.add(encodedKey);
            }
        }
        return encodedPairs.isEmpty() ? "" : "?" + String.join("&", encodedPairs);
    }

    /**
     * RFC 3986 percent-encodes a UTF-8 string using uppercase hex escapes.
     *
     * @param value raw string to encode
     * @return RFC 3986 encoded string
     */
    public static String rfc3986Encode(String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(bytes.length);
        for (byte raw : bytes) {
            int b = raw & 0xFF;
            boolean unreserved = (b >= 'a' && b <= 'z')
                    || (b >= 'A' && b <= 'Z')
                    || (b >= '0' && b <= '9')
                    || b == '-' || b == '.' || b == '_' || b == '~';
            if (unreserved) {
                out.append((char) b);
            } else {
                out.append('%');
                out.append(Character.toUpperCase(Character.forDigit(b >>> 4, 16)));
                out.append(Character.toUpperCase(Character.forDigit(b & 0x0F, 16)));
            }
        }
        return out.toString();
    }

    /**
     * Percent-decodes UTF-8 {@code %XX} sequences without altering literal {@code +} characters.
     *
     * @param encoded percent-encoded component
     * @return decoded UTF-8 string
     */
    public static String percentDecodeUtf8(String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(encoded.length());
        int i = 0;
        while (i < encoded.length()) {
            char c = encoded.charAt(i);
            if (c == '%' && i + 2 < encoded.length()) {
                int hi = hexValue(encoded.charAt(i + 1));
                int lo = hexValue(encoded.charAt(i + 2));
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            if (Character.isHighSurrogate(c)
                    && i + 1 < encoded.length()
                    && Character.isLowSurrogate(encoded.charAt(i + 1))) {
                byte[] utf8 = encoded.substring(i, i + 2).getBytes(StandardCharsets.UTF_8);
                out.writeBytes(utf8);
                i += 2;
                continue;
            }
            byte[] utf8 = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            out.writeBytes(utf8);
            i++;
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static int hexValue(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    private static boolean containsControlOrWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c <= 0x20 || c == 0x7F || Character.isWhitespace(c)) {
                return true;
            }
        }
        return false;
    }
}
