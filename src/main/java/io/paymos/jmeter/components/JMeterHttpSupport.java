package io.paymos.jmeter.components;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosSigner;
import java.io.File;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.Charset;
import java.nio.charset.IllegalCharsetNameException;
import java.nio.charset.StandardCharsets;
import java.nio.charset.UnsupportedCharsetException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.jmeter.config.Argument;
import org.apache.jmeter.config.Arguments;
import org.apache.jmeter.protocol.http.control.Header;
import org.apache.jmeter.protocol.http.control.HeaderManager;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerBase;
import org.apache.jmeter.protocol.http.util.HTTPArgument;
import org.apache.jmeter.protocol.http.util.HTTPFileArg;
import org.apache.jmeter.services.FileServer;
import org.apache.jmeter.threads.JMeterVariables;

/**
 * Package-private helpers for safely inspecting and updating Apache JMeter
 * {@link HTTPSamplerBase} instances, clone-on-write {@link HeaderManager} headers,
 * RFC 7230 response headers, and {@code ${...}} JMeter variables with strict wire parity
 * against JMeter 5.6.3 {@code HTTPHC4Impl}.
 */
final class JMeterHttpSupport {

    /** Hard cap on raw file-as-body size read for HMAC signing (16 MiB). */
    static final long MAX_SIGNABLE_FILE_BYTES = 16L * 1024L * 1024L;

    private static final Pattern JMETER_VAR_PATTERN = Pattern.compile("\\$\\{([A-Za-z0-9_.-]+)}");

    /**
     * Methods for which JMeter {@link HTTPSamplerBase#getUrl()} appends {@code Arguments}
     * as URL query parameters (strictly {@code GET}, {@code DELETE}, {@code OPTIONS};
     * {@code HEAD} and {@code TRACE} do not append {@code Arguments} in JMeter 5.6.3).
     */
    private static final Set<String> URL_QUERY_ARG_METHODS = Set.of("GET", "DELETE", "OPTIONS");

    /**
     * Methods that do not send form-urlencoded request bodies when neither raw body mode
     * nor raw file-as-body mode is active.
     */
    private static final Set<String> BODYLESS_FORM_METHODS = Set.of("GET", "HEAD", "OPTIONS", "DELETE", "TRACE");

    private JMeterHttpSupport() {
    }

    /**
     * Resolved scheme, host, port, userinfo flag, clean path, and decoded query parameters
     * extracted from a JMeter {@link HTTPSamplerBase}.
     */
    record RequestTarget(
            String scheme,
            String host,
            int port,
            boolean hasUserInfo,
            String path,
            String rawQueryFromPath,
            List<PaymosSigner.QueryParam> queryParams,
            boolean hadInlinePathUrl,
            String inlineOriginPrefix,
            boolean argumentsWereQueryParams
    ) {
    }

    private record RawHeader(String name, String value) {
    }

    /**
     * Resolves simple {@code ${varName}} placeholders against the active {@link JMeterVariables}
     * ONLY when {@code runningVersion} is {@code false}.
     *
     * <p>During a real JMeter engine run ({@code runningVersion == true}), JMeter has already
     * evaluated {@code ${...}} expressions on test elements, so re-interpolating would risk
     * double-expanding values that legitimately contain literal {@code ${...}} text.
     */
    static String resolveVariables(String raw, JMeterVariables vars, boolean runningVersion) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        if (runningVersion || vars == null || !raw.contains("${")) {
            return raw;
        }
        Matcher matcher = JMETER_VAR_PATTERN.matcher(raw);
        StringBuilder out = new StringBuilder(raw.length());
        while (matcher.find()) {
            String key = matcher.group(1);
            String replacement = vars.get(key);
            if (replacement == null) {
                matcher.appendReplacement(out, Matcher.quoteReplacement(matcher.group(0)));
            } else {
                matcher.appendReplacement(out, Matcher.quoteReplacement(replacement));
            }
        }
        matcher.appendTail(out);
        return out.toString();
    }

    /**
     * Extracts scheme, host, port, clean path, and query parameters from an {@link HTTPSamplerBase}
     * matching Apache JMeter 5.6.3 {@link HTTPSamplerBase#getUrl()} semantics.
     */
    static RequestTarget inspectTarget(HTTPSamplerBase sampler, JMeterVariables vars) {
        boolean samplerRunning = sampler.isRunningVersion();
        String rawPathProp = resolveVariables(sampler.getPath(), vars, samplerRunning).trim();
        String method = resolveMethod(sampler, vars);

        String scheme;
        String host;
        int port = -1;
        boolean hasUserInfo = false;
        String pathAndQuery;
        boolean hadInlinePathUrl = false;
        String inlineOriginPrefix = "";

        if (rawPathProp.startsWith("http://") || rawPathProp.startsWith("https://")) {
            hadInlinePathUrl = true;
            URI uri = URI.create(rawPathProp);
            scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            host = uri.getHost() == null ? "" : uri.getHost();
            port = uri.getPort();
            hasUserInfo = uri.getRawUserInfo() != null;
            String authority = uri.getRawAuthority() == null ? host : uri.getRawAuthority();
            inlineOriginPrefix = scheme + "://" + authority;
            String rawPath = uri.getRawPath();
            String rawQuery = uri.getRawQuery();
            pathAndQuery = (rawPath == null || rawPath.isEmpty() ? "/" : rawPath)
                    + (rawQuery == null || rawQuery.isEmpty() ? "" : "?" + rawQuery);
        } else {
            String proto = resolveVariables(sampler.getProtocol(), vars, samplerRunning).trim();
            String domain = resolveVariables(sampler.getDomain(), vars, samplerRunning).trim();
            if (!domain.isEmpty()) {
                scheme = proto.isEmpty() ? "http" : proto.toLowerCase(Locale.ROOT);
                host = domain;
                port = sampler.getPortIfSpecified();
                hasUserInfo = domain.indexOf('@') >= 0;
                pathAndQuery = rawPathProp.isEmpty() ? "/" : rawPathProp;
            } else {
                try {
                    URL url = sampler.getUrl();
                    scheme = url.getProtocol() == null ? "" : url.getProtocol().toLowerCase(Locale.ROOT);
                    host = url.getHost() == null ? "" : url.getHost();
                    port = url.getPort();
                    hasUserInfo = url.getUserInfo() != null;
                    String file = url.getFile();
                    pathAndQuery = (file == null || file.isEmpty()) ? "/" : file;
                } catch (MalformedURLException ex) {
                    throw new IllegalArgumentException("Unable to determine HTTP sampler target URL.", ex);
                }
            }
        }

        int fragmentIdx = pathAndQuery.indexOf('#');
        if (fragmentIdx >= 0) {
            pathAndQuery = pathAndQuery.substring(0, fragmentIdx);
        }

        String cleanPath;
        String rawQueryFromPath = "";
        int queryIdx = pathAndQuery.indexOf('?');
        if (queryIdx >= 0) {
            cleanPath = pathAndQuery.substring(0, queryIdx);
            rawQueryFromPath = pathAndQuery.substring(queryIdx + 1);
        } else {
            cleanPath = pathAndQuery;
        }
        if (cleanPath.isEmpty()) {
            cleanPath = "/";
        } else if (!cleanPath.startsWith("/")) {
            cleanPath = "/" + cleanPath;
        }

        List<PaymosSigner.QueryParam> params = new ArrayList<>(PaymosSigner.parseRawQuery(rawQueryFromPath));

        // Match HTTPSamplerBase.getUrl(): inline URLs ignore Arguments; only GET/DELETE/OPTIONS
        // without raw body / unnamed post body append Arguments as URL query parameters.
        boolean rawBodyMode = sampler.getPostBodyRaw() || sampler.getSendParameterValuesAsPostBody();
        boolean argsAreQuery = !hadInlinePathUrl && !rawBodyMode && URL_QUERY_ARG_METHODS.contains(method);
        if (argsAreQuery) {
            Arguments arguments = sampler.getArguments();
            if (arguments != null && arguments.getArgumentCount() > 0) {
                for (int i = 0; i < arguments.getArgumentCount(); i++) {
                    Argument arg = arguments.getArgument(i);
                    if (arg == null) {
                        continue;
                    }
                    String rawName = resolveVariables(arg.getName(), vars, samplerRunning);
                    String rawValue = resolveVariables(arg.getValue(), vars, samplerRunning);
                    boolean alwaysEncoded = true;
                    boolean useEquals = true;
                    if (arg instanceof HTTPArgument httpArg) {
                        if (httpArg.isSkippable(rawName)) {
                            continue;
                        }
                        alwaysEncoded = httpArg.isAlwaysEncoded();
                        useEquals = httpArg.isUseEquals();
                    }
                    String decodedName = alwaysEncoded ? rawName : PaymosSigner.percentDecodeUtf8(rawName);
                    String decodedValue = alwaysEncoded ? rawValue : PaymosSigner.percentDecodeUtf8(rawValue);
                    if (!decodedName.isEmpty()) {
                        params.add(new PaymosSigner.QueryParam(decodedName, decodedValue, useEquals));
                    }
                }
            }
        }

        return new RequestTarget(
                scheme,
                host,
                port,
                hasUserInfo,
                cleanPath,
                rawQueryFromPath,
                List.copyOf(params),
                hadInlinePathUrl,
                inlineOriginPrefix,
                argsAreQuery
        );
    }

    /**
     * Returns the exact wire query string (including leading {@code ?} when non-empty) that
     * JMeter will transmit when query canonicalization is disabled.
     */
    static String exactWireQuery(HTTPSamplerBase sampler, RequestTarget target, JMeterVariables vars) {
        boolean samplerRunning = sampler.isRunningVersion();
        if (samplerRunning || !containsUnresolvedVarInSamplerUrl(sampler)) {
            try {
                URL url = sampler.getUrl();
                String rawQuery = url.getQuery();
                return (rawQuery == null || rawQuery.isEmpty()) ? "" : "?" + rawQuery;
            } catch (MalformedURLException ex) {
                throw new IllegalArgumentException("Unable to determine HTTP sampler wire query string.", ex);
            }
        }

        // Non-running fallback when path/args contained ${...} variables
        StringBuilder sb = new StringBuilder();
        if (!target.rawQueryFromPath().isEmpty()) {
            sb.append(target.rawQueryFromPath());
        }
        if (target.argumentsWereQueryParams()) {
            Charset charset = resolveCharset(resolveVariables(sampler.getContentEncoding(), vars, false));
            String argsQuery = buildEncodedArgumentsQuery(sampler.getArguments(), vars, false, charset);
            if (!argsQuery.isEmpty()) {
                if (!sb.isEmpty()) {
                    sb.append('&');
                }
                sb.append(argsQuery);
            }
        }
        return sb.isEmpty() ? "" : "?" + sb;
    }

    /**
     * Resolves the uppercase HTTP method configured on an {@link HTTPSamplerBase}.
     */
    static String resolveMethod(HTTPSamplerBase sampler, JMeterVariables vars) {
        String raw = resolveVariables(sampler.getMethod(), vars, sampler.isRunningVersion()).trim();
        return raw.isEmpty() ? "GET" : raw.toUpperCase(Locale.ROOT);
    }

    /**
     * Extracts exact request body bytes from an {@link HTTPSamplerBase} matching Apache JMeter
     * 5.6.3 {@code HTTPHC4Impl} serialization semantics.
     *
     * <p>Returns {@code new byte[0]} for body-less requests so Paymos canonical signing produces
     * {@code ""} rather than {@code sha256("")}. Fails closed for multipart requests because
     * JMeter generates multipart boundaries only after PreProcessors complete.
     */
    static byte[] extractBodyBytes(HTTPSamplerBase sampler, JMeterVariables vars) {
        boolean samplerRunning = sampler.isRunningVersion();
        String method = resolveMethod(sampler, vars);
        Charset charset = resolveCharset(resolveVariables(sampler.getContentEncoding(), vars, samplerRunning));

        // Multipart boundaries are generated dynamically by HttpClient at transmission time,
        // so exact wire bytes do not exist during PreProcessor execution. Fail closed cleanly.
        if (sampler.getUseMultipart() || ("POST".equals(method) && sampler.getUseMultipartForPost())) {
            throw new IllegalStateException(
                    "Multipart HTTP requests are not supported for Paymos HMAC signing because boundaries "
                            + "are generated at send time; send a raw UTF-8 JSON body instead.");
        }

        // Raw file-as-body mode (matches HTTPHC4Impl.sendEntityData when !hasArguments && getSendFileAsPostBody)
        if (!sampler.hasArguments() && sampler.getSendFileAsPostBody()) {
            return readSendFileAsBodyBytes(sampler, vars, samplerRunning);
        }

        Arguments arguments = sampler.getArguments();
        if (arguments == null || arguments.getArgumentCount() == 0) {
            return new byte[0];
        }

        // Raw body mode: explicit postBodyRaw=true OR unnamed parameter values (getSendParameterValuesAsPostBody)
        if (sampler.getPostBodyRaw() || sampler.getSendParameterValuesAsPostBody()) {
            StringBuilder body = new StringBuilder();
            for (int i = 0; i < arguments.getArgumentCount(); i++) {
                Argument arg = arguments.getArgument(i);
                if (arg == null) {
                    continue;
                }
                body.append(extractRawBodyArgumentValue(arg, vars, samplerRunning, charset));
            }
            if (body.isEmpty()) {
                return new byte[0];
            }
            return body.toString().getBytes(charset);
        }

        if (BODYLESS_FORM_METHODS.contains(method)) {
            return new byte[0];
        }

        String encodedForm = (samplerRunning || !argumentsContainVar(arguments))
                ? sampler.getQueryString(charset.name())
                : buildEncodedArgumentsQuery(arguments, vars, false, charset);
        if (encodedForm == null || encodedForm.isEmpty()) {
            return new byte[0];
        }
        return encodedForm.getBytes(charset);
    }

    /**
     * Clone-on-write header replacement: clones any existing {@link HeaderManager} so a shared
     * ThreadGroup {@code HeaderManager} is NEVER mutated in place, replaces every matching header
     * name (case-insensitive), clears the sampler's existing HeaderManager reference so
     * {@link HTTPSamplerBase#setHeaderManager(HeaderManager)} does not merge back onto the shared
     * instance, and attaches the isolated copy.
     */
    static void setHeaders(HTTPSamplerBase sampler, Map<String, String> headersToSet) {
        HeaderManager existing = sampler.getHeaderManager();
        HeaderManager copy = existing == null ? new HeaderManager() : (HeaderManager) existing.clone();
        for (String name : headersToSet.keySet()) {
            removeHeadersIgnoreCase(copy, name);
        }
        for (Map.Entry<String, String> entry : headersToSet.entrySet()) {
            copy.add(new Header(entry.getKey(), entry.getValue()));
        }
        sampler.clearTestElementChildren();
        sampler.setHeaderManager(copy);
    }

    /**
     * Clone-on-write single header replacement delegating to {@link #setHeaders(HTTPSamplerBase, Map)}.
     */
    static void setSingleHeader(HTTPSamplerBase sampler, String name, String value) {
        Map<String, String> map = new LinkedHashMap<>(1);
        map.put(name, value);
        setHeaders(sampler, map);
    }

    /**
     * Clone-on-write removal of stale Paymos {@code Authorization: HMAC-SHA256 ...} and
     * {@code X-Request-Timestamp} headers without mutating any shared {@link HeaderManager}.
     */
    static void purgePaymosAuthHeaders(HTTPSamplerBase sampler, String schemePrefix) {
        HeaderManager existing = sampler.getHeaderManager();
        if (existing == null) {
            return;
        }
        HeaderManager copy = (HeaderManager) existing.clone();
        removePaymosAuthorizationHeaders(copy, schemePrefix);
        removeHeadersIgnoreCase(copy, PaymosConstants.REQUEST_TIMESTAMP_HEADER);
        sampler.clearTestElementChildren();
        sampler.setHeaderManager(copy);
    }

    /**
     * Clone-on-write removal of a named header (case-insensitive) without mutating any shared
     * {@link HeaderManager}.
     */
    static void purgeHeader(HTTPSamplerBase sampler, String headerName) {
        HeaderManager existing = sampler.getHeaderManager();
        if (existing == null) {
            return;
        }
        HeaderManager copy = (HeaderManager) existing.clone();
        removeHeadersIgnoreCase(copy, headerName);
        sampler.clearTestElementChildren();
        sampler.setHeaderManager(copy);
    }

    /**
     * Parses an HTTP response header block (from {@code SampleResult.getResponseHeaders()})
     * in strict RFC 7230 / RFC 9110 fashion:
     * <ul>
     *   <li>Field names are matched without trimming leading/trailing whitespace so folded
     *       continuation lines (e.g. {@code " X-Webhook-Signature: ..."}) or invalid space-before-colon
     *       headers ({@code "X-Webhook-Signature : ..."}) cannot spoof a header.</li>
     *   <li>Deprecated {@code obs-fold} continuation lines starting with space or tab are unfolded
     *       onto the preceding header's value with a single space.</li>
     * </ul>
     */
    static List<String> findHeaderValues(String rawHeaders, String headerName) {
        if (rawHeaders == null || rawHeaders.isEmpty() || headerName == null || headerName.isEmpty()) {
            return List.of();
        }
        List<RawHeader> parsed = new ArrayList<>();
        String[] lines = rawHeaders.split("\\r?\\n");
        boolean lastWasHeader = false;
        for (String line : lines) {
            if (line.isEmpty()) {
                lastWasHeader = false;
                continue;
            }
            char first = line.charAt(0);
            if (first == ' ' || first == '\t') {
                // RFC 7230 obs-fold: belongs strictly to the preceding header field value
                if (lastWasHeader && !parsed.isEmpty()) {
                    int idx = parsed.size() - 1;
                    RawHeader prev = parsed.get(idx);
                    String continuation = trimAsciiOws(line);
                    String unfolded = prev.value().isEmpty()
                            ? continuation
                            : prev.value() + " " + continuation;
                    parsed.set(idx, new RawHeader(prev.name(), unfolded));
                }
                continue;
            }
            if (line.startsWith("HTTP/")) {
                lastWasHeader = false;
                continue;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                lastWasHeader = false;
                continue;
            }
            // Exact header field name with NO trimming (rejects leading/trailing spaces per RFC 7230 §3.2.4)
            String fieldName = line.substring(0, colon);
            String fieldValue = trimAsciiOws(line.substring(colon + 1));
            parsed.add(new RawHeader(fieldName, fieldValue));
            lastWasHeader = true;
        }

        List<String> matches = new ArrayList<>();
        for (RawHeader h : parsed) {
            if (headerName.equalsIgnoreCase(h.name())) {
                matches.add(h.value());
            }
        }
        return matches;
    }

    /**
     * Writes the canonicalized query string back onto the sampler so the wire request transmitted
     * by JMeter matches the exact canonical query signed by {@link PaymosSigner}, without calling
     * {@code arguments.clear()} (which would erase {@code savedValue} during {@code runningVersion})
     * and without calling {@link HTTPSamplerBase#setPath(String)} (which would invoke
     * {@code parseArguments()} and corrupt raw bodies on {@code GET}/{@code DELETE} requests).
     */
    static void applyCanonicalQuery(HTTPSamplerBase sampler, RequestTarget target, String canonicalQuery) {
        if (target.hadInlinePathUrl()) {
            sampler.setProperty(HTTPSamplerBase.PATH, target.inlineOriginPrefix() + target.path() + canonicalQuery);
            return;
        }
        if (target.argumentsWereQueryParams()) {
            sampler.setProperty(HTTPSamplerBase.PATH, target.path());
            Arguments fresh = new Arguments();
            if (canonicalQuery.startsWith("?") && canonicalQuery.length() > 1) {
                for (String token : canonicalQuery.substring(1).split("&", -1)) {
                    if (token.isEmpty()) {
                        continue;
                    }
                    int eq = token.indexOf('=');
                    HTTPArgument arg = new HTTPArgument();
                    arg.setAlwaysEncoded(false);
                    if (eq < 0) {
                        arg.setName(token);
                        arg.setValue("");
                        arg.setMetaData("");
                        arg.setUseEquals(false);
                    } else {
                        arg.setName(token.substring(0, eq));
                        arg.setValue(token.substring(eq + 1));
                        arg.setMetaData("=");
                        arg.setUseEquals(true);
                    }
                    fresh.addArgument(arg);
                }
            }
            sampler.setArguments(fresh);
        } else {
            sampler.setProperty(HTTPSamplerBase.PATH, target.path() + canonicalQuery);
        }
    }

    private static byte[] readSendFileAsBodyBytes(
            HTTPSamplerBase sampler,
            JMeterVariables vars,
            boolean samplerRunning
    ) {
        HTTPFileArg[] files = sampler.getHTTPFiles();
        if (files == null || files.length != 1) {
            throw new IllegalStateException("Expected a single file for send-file-as-post-body mode.");
        }
        String rawPath = resolveVariables(files[0].getPath(), vars, samplerRunning);
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalStateException("File path for raw body signing is empty.");
        }
        File resolved = FileServer.getFileServer().getResolvedFile(rawPath);
        Path filePath = resolved.toPath();
        try {
            if (!Files.isRegularFile(filePath)) {
                throw new IllegalStateException("Body file does not exist or is not a regular file.");
            }
            long size = Files.size(filePath);
            if (size > MAX_SIGNABLE_FILE_BYTES) {
                throw new IllegalStateException(
                        "Body file exceeds maximum signable size (" + MAX_SIGNABLE_FILE_BYTES + " bytes).");
            }
            return Files.readAllBytes(filePath);
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to read body file for Paymos HMAC signing.", ex);
        }
    }

    private static String extractRawBodyArgumentValue(
            Argument arg,
            JMeterVariables vars,
            boolean samplerRunning,
            Charset charset
    ) {
        if (arg instanceof HTTPArgument httpArg && httpArg.isAlwaysEncoded()) {
            try {
                if (!samplerRunning && vars != null && httpArg.getValue() != null && httpArg.getValue().contains("${")) {
                    String resolved = resolveVariables(httpArg.getValue(), vars, false);
                    HTTPArgument temp = new HTTPArgument("", resolved);
                    temp.setAlwaysEncoded(true);
                    return temp.getEncodedValue(charset.name());
                }
                String encoded = httpArg.getEncodedValue(charset.name());
                return encoded == null ? "" : encoded;
            } catch (UnsupportedEncodingException ex) {
                throw new IllegalStateException("Unsupported body encoding: " + charset.name(), ex);
            }
        }
        String raw = arg.getValue();
        return raw == null ? "" : resolveVariables(raw, vars, samplerRunning);
    }

    private static String buildEncodedArgumentsQuery(
            Arguments arguments,
            JMeterVariables vars,
            boolean runningVersion,
            Charset charset
    ) {
        if (arguments == null || arguments.getArgumentCount() == 0) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        boolean first = true;
        for (int i = 0; i < arguments.getArgumentCount(); i++) {
            Argument arg = arguments.getArgument(i);
            if (arg == null) {
                continue;
            }
            String resolvedName = resolveVariables(arg.getName(), vars, runningVersion);
            String resolvedValue = resolveVariables(arg.getValue(), vars, runningVersion);
            if (arg instanceof HTTPArgument httpArg) {
                if (httpArg.isSkippable(resolvedName)) {
                    continue;
                }
                HTTPArgument copy = new HTTPArgument();
                copy.setAlwaysEncoded(httpArg.isAlwaysEncoded());
                copy.setName(resolvedName);
                copy.setValue(resolvedValue);
                copy.setMetaData(httpArg.getMetaData());
                copy.setUseEquals(httpArg.isUseEquals());
                if (!first) {
                    out.append('&');
                }
                first = false;
                try {
                    out.append(copy.getEncodedName());
                    if (copy.isUseEquals() || !resolvedValue.isEmpty()) {
                        out.append(copy.getMetaData() == null || copy.getMetaData().isEmpty() ? "=" : copy.getMetaData());
                        out.append(copy.getEncodedValue(charset.name()));
                    }
                } catch (UnsupportedEncodingException ex) {
                    throw new IllegalStateException("Unsupported encoding: " + charset.name(), ex);
                }
            } else {
                if (resolvedName.isEmpty() && resolvedValue.isEmpty()) {
                    continue;
                }
                if (!first) {
                    out.append('&');
                }
                first = false;
                out.append(resolvedName).append('=').append(resolvedValue);
            }
        }
        return out.toString();
    }

    private static boolean containsUnresolvedVarInSamplerUrl(HTTPSamplerBase sampler) {
        String p = sampler.getPath();
        if (p != null && p.contains("${")) {
            return true;
        }
        String d = sampler.getDomain();
        if (d != null && d.contains("${")) {
            return true;
        }
        return argumentsContainVar(sampler.getArguments());
    }

    private static boolean argumentsContainVar(Arguments arguments) {
        if (arguments == null) {
            return false;
        }
        for (int i = 0; i < arguments.getArgumentCount(); i++) {
            Argument arg = arguments.getArgument(i);
            if (arg == null) {
                continue;
            }
            if ((arg.getName() != null && arg.getName().contains("${"))
                    || (arg.getValue() != null && arg.getValue().contains("${"))) {
                return true;
            }
        }
        return false;
    }

    private static void removeHeadersIgnoreCase(HeaderManager manager, String name) {
        if (manager == null || name == null) {
            return;
        }
        for (int i = manager.size() - 1; i >= 0; i--) {
            Header h = manager.get(i);
            if (h != null && name.equalsIgnoreCase(h.getName())) {
                manager.remove(i);
            }
        }
    }

    private static void removePaymosAuthorizationHeaders(HeaderManager manager, String schemePrefix) {
        if (manager == null) {
            return;
        }
        for (int i = manager.size() - 1; i >= 0; i--) {
            Header h = manager.get(i);
            if (h != null
                    && "Authorization".equalsIgnoreCase(h.getName())
                    && h.getValue() != null
                    && h.getValue().regionMatches(true, 0, schemePrefix, 0, schemePrefix.length())) {
                manager.remove(i);
            }
        }
    }

    private static String trimAsciiOws(String s) {
        int start = 0;
        int end = s.length();
        while (start < end && (s.charAt(start) == ' ' || s.charAt(start) == '\t')) {
            start++;
        }
        while (end > start && (s.charAt(end - 1) == ' ' || s.charAt(end - 1) == '\t')) {
            end--;
        }
        return s.substring(start, end);
    }

    private static Charset resolveCharset(String contentEncoding) {
        if (contentEncoding == null || contentEncoding.isBlank()) {
            return StandardCharsets.UTF_8;
        }
        try {
            return Charset.forName(contentEncoding.trim());
        } catch (IllegalCharsetNameException | UnsupportedCharsetException ex) {
            return StandardCharsets.UTF_8;
        }
    }
}
