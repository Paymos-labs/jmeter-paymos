package io.paymos.jmeter.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Canonical Paymos Merchant API v1 constants, asset/network/fiat registries,
 * webhook event catalog, and strict host/checkout URL validators.
 *
 * <p>Paymos is a custodial crypto payment processor with unified double-entry
 * merchant balances per asset. It accepts 4 stablecoins ({@code USDT}, {@code USDC},
 * {@code USD1}, {@code DAI}) and 1 gold-backed asset ({@code XAUT}) across 13 mainnet
 * deposit networks (11 withdrawal networks; {@code NEAR} and {@code SUI} are deposit-only),
 * with invoicing in 45 ISO 4217 fiat currencies or crypto, 1.0% standard incoming processing
 * fee (down to 0.3% on request for high-volume merchants), and 0% Paymos withdrawal
 * commission (disclosed network fee only).
 */
public final class PaymosConstants {

    /** Single shared Merchant API origin for both Production and Sandbox (selected by API key prefix). */
    public static final String API_BASE_URL = "https://api.paymos.io";

    /** Canonical Merchant API hostname. */
    public static final String API_HOST = "api.paymos.io";

    /** Paymos Merchant Dashboard URL. */
    public static final String DASHBOARD_URL = "https://app.paymos.io";

    /** Canonical hosted checkout URL prefix ({@code https://checkout.paymos.io/invoice/{invoice_id}}). */
    public static final String CHECKOUT_BASE_URL = "https://checkout.paymos.io/invoice/";

    /** Canonical HTTP Authorization header name. */
    public static final String AUTHORIZATION_HEADER = "Authorization";

    /** Canonical Authorization scheme prefix ({@code HMAC-SHA256 {api_key}:{base64}}). */
    public static final String AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 ";

    /** Canonical request Unix timestamp HTTP header name. */
    public static final String REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp";

    /** Canonical webhook signature HTTP header name. */
    public static final String WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature";

    /** Default webhook replay protection tolerance window in seconds (5 minutes). */
    public static final long DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300L;

    /** Maximum accepted raw webhook payload size in bytes (1 MiB). */
    public static final int MAX_WEBHOOK_PAYLOAD_BYTES = 1024 * 1024;

    /** Maximum accepted {@code X-Webhook-Signature} header length in characters. */
    public static final int MAX_WEBHOOK_HEADER_LENGTH = 4096;

    /** Plugin version matching {@code pom.xml}. */
    public static final String PLUGIN_VERSION = "1.0.0";

    /** Canonical User-Agent string prefix for Paymos JMeter components. */
    public static final String USER_AGENT = "paymos-jmeter/" + PLUGIN_VERSION;

    /** Standard incoming processing fee percentage. */
    public static final String STANDARD_INCOMING_FEE_PERCENT = "1.0";

    /** High-volume incoming processing fee percentage available on request. */
    public static final String HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";

    /** Paymos withdrawal commission percentage (disclosed network fee only). */
    public static final String PAYMOS_WITHDRAWAL_COMMISSION_PERCENT = "0";

    private static final int MAX_URL_LENGTH = 2048;

    /**
     * Supported Paymos settlement crypto asset metadata.
     *
     * @param symbol uppercase asset ticker
     * @param category asset class ({@code Stablecoin} or {@code Gold-backed asset})
     * @param invoiceDecimals invoice decimal places (2 for stablecoins, 6 for {@code XAUT})
     * @param description human-readable asset description
     */
    public record SupportedAsset(String symbol, String category, int invoiceDecimals, String description) {
        /**
         * Validates non-null metadata fields.
         *
         * @param symbol uppercase asset ticker
         * @param category asset class ({@code Stablecoin} or {@code Gold-backed asset})
         * @param invoiceDecimals invoice decimal places (2 for stablecoins, 6 for {@code XAUT})
         * @param description human-readable asset description
         */
        public SupportedAsset {
            Objects.requireNonNull(symbol, "symbol");
            Objects.requireNonNull(category, "category");
            Objects.requireNonNull(description, "description");
        }
    }

    /**
     * Supported Paymos mainnet network metadata.
     *
     * @param code canonical Paymos API network wire code
     * @param displayName human-readable network name
     * @param depositsEnabled whether incoming deposits are supported
     * @param withdrawalsEnabled whether outgoing withdrawals are supported ({@code false} for NEAR and SUI)
     */
    public record SupportedNetwork(String code, String displayName, boolean depositsEnabled, boolean withdrawalsEnabled) {
        /**
         * Validates non-null network identifiers.
         *
         * @param code canonical Paymos API network wire code
         * @param displayName human-readable network name
         * @param depositsEnabled whether incoming deposits are supported
         * @param withdrawalsEnabled whether outgoing withdrawals are supported ({@code false} for NEAR and SUI)
         */
        public SupportedNetwork {
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(displayName, "displayName");
        }
    }

    /** The 4 supported stablecoins (2 invoice decimal places). */
    public static final List<String> STABLECOINS = List.of("USDT", "USDC", "USD1", "DAI");

    /** The 1 supported gold-backed asset (6 invoice decimal places; separate from stablecoins). */
    public static final List<String> GOLD_BACKED_ASSETS = List.of("XAUT");

    /**
     * All 5 supported settlement assets: 4 stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI})
     * and 1 gold-backed asset ({@code XAUT}).
     */
    public static final List<SupportedAsset> SUPPORTED_ASSETS = List.of(
            new SupportedAsset("USDT", "Stablecoin", 2, "Tether USD stablecoin"),
            new SupportedAsset("USDC", "Stablecoin", 2, "USD Coin stablecoin"),
            new SupportedAsset("USD1", "Stablecoin", 2, "USD1 stablecoin"),
            new SupportedAsset("DAI", "Stablecoin", 2, "DAI stablecoin"),
            new SupportedAsset("XAUT", "Gold-backed asset", 6, "Tether Gold (gold-backed asset)")
    );

    /** Invoice decimal precision for each of the 5 supported crypto assets. */
    public static final Map<String, Integer> CRYPTO_ASSET_DECIMALS = Map.of(
            "USDT", 2,
            "USDC", 2,
            "USD1", 2,
            "DAI", 2,
            "XAUT", 6
    );

    /**
     * All 13 supported mainnet deposit networks (11 withdrawal networks; {@code NEAR} and {@code SUI} are deposit-only).
     */
    public static final List<SupportedNetwork> SUPPORTED_NETWORKS = List.of(
            new SupportedNetwork("TRC20", "Tron", true, true),
            new SupportedNetwork("ERC20", "Ethereum", true, true),
            new SupportedNetwork("BEP20", "BNB Smart Chain", true, true),
            new SupportedNetwork("POLYGON", "Polygon", true, true),
            new SupportedNetwork("ARBITRUM", "Arbitrum", true, true),
            new SupportedNetwork("OPTIMISM", "Optimism", true, true),
            new SupportedNetwork("BASE", "Base", true, true),
            new SupportedNetwork("TON", "TON", true, true),
            new SupportedNetwork("AVAX", "Avalanche", true, true),
            new SupportedNetwork("SOL", "Solana", true, true),
            new SupportedNetwork("NEAR", "NEAR", true, false),
            new SupportedNetwork("SUI", "Sui", true, false),
            new SupportedNetwork("PLASMA", "Plasma", true, true)
    );

    /** Canonical wire codes of all 13 mainnet deposit networks. */
    public static final List<String> DEPOSIT_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
    );

    /** Canonical wire codes of all 11 mainnet withdrawal networks. */
    public static final List<String> WITHDRAWAL_NETWORKS = List.of(
            "TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
            "BASE", "TON", "AVAX", "SOL", "PLASMA"
    );

    /** Deposit-only networks that do not support withdrawals ({@code NEAR} and {@code SUI}). */
    public static final List<String> DEPOSIT_ONLY_NETWORKS = List.of("NEAR", "SUI");

    /**
     * All 45 supported ISO 4217 fiat invoicing currencies mapped to minor-unit decimal precision.
     *
     * <ul>
     *   <li>0 decimals (4): {@code JPY}, {@code KRW}, {@code VND}, {@code CLP}</li>
     *   <li>3 decimals (2): {@code BHD}, {@code KWD}</li>
     *   <li>2 decimals (39): remaining supported fiat currencies</li>
     * </ul>
     */
    public static final Map<String, Integer> FIAT_CURRENCIES;

    static {
        Map<String, Integer> fiats = new LinkedHashMap<>();
        String[] twoDecimal = {
                "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
                "PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
                "RUB", "UAH", "GEL",
                "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
                "BRL", "MXN", "ARS",
                "TRY", "AED", "ILS", "NGN", "ZAR",
                "BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
        };
        for (String code : twoDecimal) {
            fiats.put(code, 2);
        }
        for (String code : new String[]{"JPY", "KRW", "VND", "CLP"}) {
            fiats.put(code, 0);
        }
        for (String code : new String[]{"BHD", "KWD"}) {
            fiats.put(code, 3);
        }
        FIAT_CURRENCIES = Collections.unmodifiableMap(fiats);
    }

    /** Canonical invoice webhook event types (9). */
    public static final List<String> INVOICE_WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late"
    );

    /** Canonical withdrawal webhook event types (6). */
    public static final List<String> WITHDRAWAL_WEBHOOK_EVENTS = List.of(
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound"
    );

    /** Canonical payment channel deposit webhook event types (3). */
    public static final List<String> PAYMENT_CHANNEL_WEBHOOK_EVENTS = List.of(
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    /** All 18 canonical Paymos webhook event types. */
    public static final List<String> WEBHOOK_EVENTS = List.of(
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.reorged",
            "payment_channel.deposit.confirmed"
    );

    private static final Set<String> STABLECOIN_SET = Set.copyOf(STABLECOINS);
    private static final Set<String> GOLD_BACKED_SET = Set.copyOf(GOLD_BACKED_ASSETS);
    private static final Set<String> DEPOSIT_NETWORK_SET = Set.copyOf(DEPOSIT_NETWORKS);
    private static final Set<String> WITHDRAWAL_NETWORK_SET = Set.copyOf(WITHDRAWAL_NETWORKS);
    private static final Set<String> DEPOSIT_ONLY_NETWORK_SET = Set.copyOf(DEPOSIT_ONLY_NETWORKS);
    private static final Set<String> WEBHOOK_EVENT_SET = Set.copyOf(WEBHOOK_EVENTS);

    private PaymosConstants() {
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 4 Paymos stablecoins ({@code USDT}, {@code USDC}, {@code USD1}, {@code DAI}).
     *
     * @param symbol currency symbol to check
     * @return {@code true} if stablecoin
     */
    public static boolean isStablecoin(String symbol) {
        return symbol != null && STABLECOIN_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is the gold-backed asset ({@code XAUT}).
     *
     * @param symbol currency symbol to check
     * @return {@code true} if gold-backed asset
     */
    public static boolean isGoldBackedAsset(String symbol) {
        return symbol != null && GOLD_BACKED_SET.contains(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code symbol} is one of the 5 supported Paymos crypto assets.
     *
     * @param symbol currency symbol to check
     * @return {@code true} if supported crypto asset
     */
    public static boolean isCryptoAsset(String symbol) {
        return symbol != null && CRYPTO_ASSET_DECIMALS.containsKey(symbol.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code code} is one of the 45 supported ISO 4217 fiat currencies.
     *
     * @param code ISO 4217 currency code
     * @return {@code true} if supported fiat currency
     */
    public static boolean isFiatCurrency(String code) {
        return code != null && FIAT_CURRENCIES.containsKey(code.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns the exact invoice decimal precision for a supported Paymos crypto or fiat currency.
     *
     * @param currency currency code
     * @return decimal precision (0, 2, 3, or 6)
     * @throws IllegalArgumentException if currency is unsupported
     */
    public static int getCurrencyDecimals(String currency) {
        if (currency == null || currency.isBlank()) {
            throw new IllegalArgumentException("Currency code is required.");
        }
        String normalized = currency.trim().toUpperCase(Locale.ROOT);
        Integer crypto = CRYPTO_ASSET_DECIMALS.get(normalized);
        if (crypto != null) {
            return crypto;
        }
        Integer fiat = FIAT_CURRENCIES.get(normalized);
        if (fiat != null) {
            return fiat;
        }
        throw new IllegalArgumentException("Unsupported Paymos currency: " + normalized);
    }

    /**
     * Returns {@code true} if {@code network} is one of the 13 supported mainnet deposit networks.
     *
     * @param network network wire code
     * @return {@code true} if deposit network
     */
    public static boolean isDepositNetwork(String network) {
        return network != null && DEPOSIT_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is one of the 11 supported mainnet withdrawal networks.
     *
     * @param network network wire code
     * @return {@code true} if withdrawal network
     */
    public static boolean isWithdrawalNetwork(String network) {
        return network != null && WITHDRAWAL_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code network} is deposit-only ({@code NEAR} or {@code SUI}).
     *
     * @param network network wire code
     * @return {@code true} if deposit-only
     */
    public static boolean isDepositOnlyNetwork(String network) {
        return network != null && DEPOSIT_ONLY_NETWORK_SET.contains(network.trim().toUpperCase(Locale.ROOT));
    }

    /**
     * Returns {@code true} if {@code eventType} is one of the 18 canonical Paymos webhook event types.
     *
     * @param eventType webhook event type string
     * @return {@code true} if canonical webhook event type
     */
    public static boolean isWebhookEventType(String eventType) {
        return eventType != null && WEBHOOK_EVENT_SET.contains(eventType.trim());
    }

    /**
     * Returns {@code true} if {@code host} is the single canonical Paymos Merchant API host ({@code api.paymos.io}).
     *
     * @param host candidate hostname
     * @return {@code true} iff hostname matches {@code api.paymos.io} (case-insensitive)
     */
    public static boolean isOfficialApiHost(String host) {
        return host != null && API_HOST.equalsIgnoreCase(host.trim());
    }

    /**
     * Returns {@code true} if {@code host} is {@code paymos.io} or a valid {@code *.paymos.io} subdomain.
     *
     * @param host candidate hostname
     * @return {@code true} if allowed Paymos host
     */
    public static boolean isAllowedPaymosHost(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        if (lower.startsWith(".") || lower.endsWith(".") || lower.contains("..")) {
            return false;
        }
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!ok) {
                return false;
            }
        }
        for (String label : lower.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
                return false;
            }
        }
        return "paymos.io".equals(lower) || lower.endsWith(".paymos.io");
    }

    /**
     * Strictly validates a hosted checkout {@code payment_url} returned by the Paymos Merchant API.
     *
     * <p>Allows only {@code https://} URLs hosted on {@code paymos.io} or {@code *.paymos.io}
     * without embedded credentials, custom ports, control characters, or path traversal segments.
     *
     * @param url candidate checkout URL
     * @return validated {@link URI}
     * @throws IllegalArgumentException if unsafe or malformed
     */
    public static URI validateCheckoutUrl(String url) {
        if (url == null || url.isEmpty() || url.length() > MAX_URL_LENGTH) {
            throw new IllegalArgumentException("Checkout payment_url must be a non-empty URL up to 2048 characters.");
        }
        if (containsDisallowedAsciiUrlChar(url) || url.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Checkout payment_url contains disallowed characters.");
        }
        final URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout payment_url is not a valid URI.");
        }
        if (!uri.isAbsolute() || uri.getScheme() == null || !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalArgumentException("Checkout payment_url must use https://.");
        }
        if (uri.getRawUserInfo() != null) {
            throw new IllegalArgumentException("Checkout payment_url must not contain credentials.");
        }
        String rawAuthority = uri.getRawAuthority();
        if (uri.getPort() != -1 || (rawAuthority != null && rawAuthority.indexOf(':') >= 0)) {
            throw new IllegalArgumentException("Checkout payment_url must not specify an explicit port.");
        }
        String host = uri.getHost();
        if (host == null || !isAllowedPaymosHost(host)) {
            throw new IllegalArgumentException(
                    "Checkout payment_url host must be paymos.io or a *.paymos.io subdomain.");
        }
        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath)) {
            throw new IllegalArgumentException("Checkout payment_url must include a checkout path.");
        }
        checkNoPathTraversal(rawPath);
        if (uri.getRawQuery() != null && containsDisallowedPercentEncoding(uri.getRawQuery())) {
            throw new IllegalArgumentException("Checkout payment_url query contains disallowed characters.");
        }
        if (uri.getRawFragment() != null && containsDisallowedPercentEncoding(uri.getRawFragment())) {
            throw new IllegalArgumentException("Checkout payment_url fragment contains disallowed characters.");
        }
        return uri;
    }

    /**
     * Returns {@code true} if {@code url} passes {@link #validateCheckoutUrl(String)}.
     *
     * @param url candidate checkout URL
     * @return {@code true} if valid checkout URL
     */
    public static boolean isAllowedCheckoutUrl(String url) {
        try {
            validateCheckoutUrl(url);
            return true;
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }

    private static void checkNoPathTraversal(String rawPath) {
        if (rawPath.contains("//")) {
            throw new IllegalArgumentException("Checkout payment_url path must not contain empty segments.");
        }
        if (containsDisallowedPercentEncoding(rawPath)) {
            throw new IllegalArgumentException("Checkout payment_url path contains disallowed percent-encoding.");
        }
        String lowerRaw = rawPath.toLowerCase(Locale.ROOT);
        if (lowerRaw.contains("%2e") || lowerRaw.contains("%2f")) {
            throw new IllegalArgumentException("Checkout payment_url path contains encoded dots or slashes.");
        }
        validatePathSegments(rawPath);
        final String decoded;
        try {
            decoded = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Checkout payment_url path contains malformed percent-encoding.");
        }
        if (decoded.indexOf('\\') >= 0 || containsControlChar(decoded) || decoded.contains("//")) {
            throw new IllegalArgumentException("Checkout payment_url decoded path contains disallowed characters.");
        }
        validatePathSegments(decoded);
    }

    private static void validatePathSegments(String path) {
        for (String segment : path.split("/", -1)) {
            if (".".equals(segment) || "..".equals(segment)) {
                throw new IllegalArgumentException("Checkout payment_url path must not contain traversal segments.");
            }
        }
    }

    private static boolean containsDisallowedPercentEncoding(String raw) {
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) != '%') {
                continue;
            }
            if (i + 2 >= raw.length()) {
                return true;
            }
            int hi = asciiHexDigit(raw.charAt(i + 1));
            int lo = asciiHexDigit(raw.charAt(i + 2));
            if (hi < 0 || lo < 0) {
                return true;
            }
            int decodedByte = (hi << 4) | lo;
            if (decodedByte <= 0x1F || decodedByte == 0x7F || decodedByte == '%' || decodedByte == '\\') {
                return true;
            }
            i += 2;
        }
        return false;
    }

    private static int asciiHexDigit(char c) {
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

    private static boolean containsDisallowedAsciiUrlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x21 || c >= 0x7F) {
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
