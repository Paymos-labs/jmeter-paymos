package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosSigner;
import io.paymos.jmeter.core.SecretRedactor;
import java.io.Serializable;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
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
 * Apache JMeter {@link PreProcessor} that signs Paymos Merchant API v1 HTTP requests with
 * canonical {@code Authorization: HMAC-SHA256 {api_key}:{base64}} and
 * {@code X-Request-Timestamp} headers.
 *
 * <p>This class is also the {@code markerClass} registered in the JMeter Plugins Manager
 * catalog ({@code paymos-crypto-payments}).
 *
 * <p>Security guarantees:
 * <ul>
 *   <li>Refuses to attach {@code Authorization} to any host other than {@code https://api.paymos.io}
 *       unless {@link #isAllowCustomHost()} is explicitly enabled for local mock servers.</li>
 *   <li>Evaluates JMeter {@code ${...}} variables at runtime so credentials do not need to be
 *       hardcoded in {@code .jmx} test plans.</li>
 *   <li>Replaces stale {@code Authorization} and {@code X-Request-Timestamp} headers cleanly so
 *       repeated test iterations never accumulate duplicate headers.</li>
 *   <li>Never logs API secrets or signed authorization headers.</li>
 * </ul>
 */
public final class PaymosApiAuthPreProcessor extends AbstractTestElement implements PreProcessor, Serializable {

    private static final long serialVersionUID = 1L;
    private static final Logger LOG = LoggerFactory.getLogger(PaymosApiAuthPreProcessor.class);

    /** JMeter property key for the Merchant API key ({@code pk_live_*}, {@code pk_test_*}, {@code rk_live_*}, {@code rk_test_*}). */
    public static final String PROP_API_KEY = "PaymosApiAuthPreProcessor.apiKey";

    /** JMeter property key for the Merchant API signing secret (use {@code ${PAYMOS_API_SECRET}}). */
    public static final String PROP_API_SECRET = "PaymosApiAuthPreProcessor.apiSecret";

    /** JMeter property key enabling non-{@code api.paymos.io} target hosts for local mock servers. */
    public static final String PROP_ALLOW_CUSTOM_HOST = "PaymosApiAuthPreProcessor.allowCustomHost";

    /** JMeter property key enabling RFC 3986 query sorting and normalization on the sampler. */
    public static final String PROP_CANONICALIZE_QUERY = "PaymosApiAuthPreProcessor.canonicalizeQuery";

    /** JMeter variable recording the signing outcome ({@code SIGNED}, {@code REFUSED_HOST}, or {@code ERROR}). */
    public static final String STATUS_VARIABLE = "paymos.auth.status";

    private transient LongSupplier epochSecondClock = () -> Instant.now().getEpochSecond();

    /** Creates a new {@code PaymosApiAuthPreProcessor} with secure defaults. */
    public PaymosApiAuthPreProcessor() {
        setProperty(PROP_CANONICALIZE_QUERY, true);
    }

    /**
     * Returns the configured Merchant API key expression (e.g. {@code ${PAYMOS_API_KEY}}).
     *
     * @return API key property value
     */
    public String getApiKey() {
        return getPropertyAsString(PROP_API_KEY, "");
    }

    /**
     * Sets the Merchant API key or JMeter variable expression.
     *
     * @param apiKey API key or {@code ${...}} expression
     */
    public void setApiKey(String apiKey) {
        setProperty(PROP_API_KEY, apiKey == null ? "" : apiKey);
    }

    /**
     * Returns the configured Merchant API secret expression (e.g. {@code ${PAYMOS_API_SECRET}}).
     *
     * @return API secret property value
     */
    public String getApiSecret() {
        return getPropertyAsString(PROP_API_SECRET, "");
    }

    /**
     * Sets the Merchant API signing secret or JMeter variable expression.
     *
     * @param apiSecret API secret or {@code ${...}} expression
     */
    public void setApiSecret(String apiSecret) {
        setProperty(PROP_API_SECRET, apiSecret == null ? "" : apiSecret);
    }

    /**
     * Returns {@code true} if custom hosts (such as local mock servers) are explicitly allowed.
     * Defaults to {@code false}, locking signing strictly to {@code https://api.paymos.io}.
     *
     * @return {@code true} if custom hosts are permitted
     */
    public boolean isAllowCustomHost() {
        return getPropertyAsBoolean(PROP_ALLOW_CUSTOM_HOST, false);
    }

    /**
     * Enables or disables signing for non-{@code api.paymos.io} hosts.
     *
     * @param allowCustomHost {@code true} to allow custom hosts for mock/local servers
     */
    public void setAllowCustomHost(boolean allowCustomHost) {
        setProperty(PROP_ALLOW_CUSTOM_HOST, allowCustomHost);
    }

    /**
     * Returns {@code true} if query parameters are sorted and RFC 3986 encoded before signing.
     * Defaults to {@code true}.
     *
     * @return {@code true} if query canonicalization is enabled
     */
    public boolean isCanonicalizeQuery() {
        return getPropertyAsBoolean(PROP_CANONICALIZE_QUERY, true);
    }

    /**
     * Enables or disables RFC 3986 query canonicalization.
     *
     * @param canonicalizeQuery {@code true} to canonicalize query parameters
     */
    public void setCanonicalizeQuery(boolean canonicalizeQuery) {
        setProperty(PROP_CANONICALIZE_QUERY, canonicalizeQuery);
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
        String rawApiKey = JMeterHttpSupport.resolveVariables(getApiKey(), vars, running);
        String apiSecret = JMeterHttpSupport.resolveVariables(getApiSecret(), vars, running);

        try {
            JMeterHttpSupport.RequestTarget target = JMeterHttpSupport.inspectTarget(sampler, vars);

            if (!isTargetHostPermitted(target)) {
                JMeterHttpSupport.purgePaymosAuthHeaders(sampler, PaymosConstants.AUTHORIZATION_SCHEME_PREFIX);
                recordStatus(vars, "REFUSED_HOST");
                LOG.warn(
                        "PaymosApiAuthPreProcessor refused to attach Authorization header for host '{}' (scheme '{}'). "
                                + "Only https://{} is permitted unless allowCustomHost is enabled.",
                        target.host(),
                        target.scheme(),
                        PaymosConstants.API_HOST
                );
                return;
            }

            if (SecretRedactor.containsControlCharacters(rawApiKey)) {
                throw new IllegalArgumentException("API key must not contain control characters.");
            }
            String apiKey = rawApiKey.trim();

            SecretRedactor.KeyMetadata metadata = SecretRedactor.classifyApiKey(apiKey);
            SecretRedactor.validateApiSecret(apiSecret);

            String method = JMeterHttpSupport.resolveMethod(sampler, vars);
            String queryToSign;
            if (isCanonicalizeQuery()) {
                queryToSign = PaymosSigner.canonicalizeQueryParams(target.queryParams());
                JMeterHttpSupport.applyCanonicalQuery(sampler, target, queryToSign);
            } else {
                queryToSign = JMeterHttpSupport.exactWireQuery(sampler, target, vars);
            }

            byte[] bodyBytes = JMeterHttpSupport.extractBodyBytes(sampler, vars);
            String timestamp = Long.toString(clock().getAsLong());
            String authorization = PaymosSigner.authorizationHeader(
                    apiKey,
                    apiSecret,
                    timestamp,
                    method,
                    target.path(),
                    queryToSign,
                    bodyBytes
            );

            Map<String, String> authHeaders = new LinkedHashMap<>(2);
            authHeaders.put(PaymosConstants.AUTHORIZATION_HEADER, authorization);
            authHeaders.put(PaymosConstants.REQUEST_TIMESTAMP_HEADER, timestamp);
            JMeterHttpSupport.setHeaders(sampler, authHeaders);
            recordStatus(vars, "SIGNED");

            if (LOG.isDebugEnabled()) {
                LOG.debug(
                        "Signed Paymos {} {} request using key {} ({}/{})",
                        method,
                        target.path(),
                        metadata.maskedKey(),
                        metadata.role(),
                        metadata.environment()
                );
            }
        } catch (RuntimeException ex) {
            JMeterHttpSupport.purgePaymosAuthHeaders(sampler, PaymosConstants.AUTHORIZATION_SCHEME_PREFIX);
            recordStatus(vars, "ERROR");
            LOG.error(
                    "PaymosApiAuthPreProcessor failed to sign request: {}",
                    SecretRedactor.redact(ex.getMessage(), apiSecret)
            );
        }
    }

    private boolean isTargetHostPermitted(JMeterHttpSupport.RequestTarget target) {
        String scheme = target.scheme();
        String host = target.host();
        if (host == null || host.isBlank() || target.hasUserInfo()) {
            return false;
        }
        if (isAllowCustomHost()) {
            return "http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme);
        }
        int port = target.port();
        boolean defaultHttpsPort = port == -1 || port == 0 || port == 443;
        return "https".equalsIgnoreCase(scheme) && defaultHttpsPort && PaymosConstants.isOfficialApiHost(host);
    }

    private static void recordStatus(JMeterVariables vars, String status) {
        if (vars != null) {
            vars.put(STATUS_VARIABLE, status);
        }
    }
}
