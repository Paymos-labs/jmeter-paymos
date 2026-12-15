package io.paymos.jmeter.components;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.paymos.jmeter.core.PaymosConstants;
import io.paymos.jmeter.core.PaymosSigner;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.jmeter.protocol.http.control.Header;
import org.apache.jmeter.protocol.http.control.HeaderManager;
import org.apache.jmeter.protocol.http.sampler.HTTPSamplerProxy;
import org.apache.jmeter.protocol.http.util.HTTPArgument;
import org.apache.jmeter.protocol.http.util.HTTPFileArg;
import org.apache.jmeter.threads.JMeterContext;
import org.apache.jmeter.threads.JMeterContextService;
import org.apache.jmeter.threads.JMeterVariables;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Tests {@link PaymosApiAuthPreProcessor} with real Apache JMeter {@link HTTPSamplerProxy},
 * {@link HeaderManager}, {@link JMeterContextService}, and {@link JMeterVariables}.
 */
class PaymosApiAuthPreProcessorTest {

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
    void signsPostWithJsonBodyMatchingContractVector01() {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("POST");
        sampler.setPath("/v1/invoices");
        sampler.setPostBodyRaw(true);
        sampler.addNonEncodedArgument("", "{\"amount\":\"10.00\"}", "");

        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        HeaderManager hm = sampler.getHeaderManager();
        assertNotNull(hm);
        assertEquals(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                findHeader(hm, PaymosConstants.AUTHORIZATION_HEADER)
        );
        assertEquals("1700000000", findHeader(hm, PaymosConstants.REQUEST_TIMESTAMP_HEADER));
        assertEquals("SIGNED", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
    }

    @Test
    void signsPostWithEmptyBodyMatchingContractVector02() {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("POST");
        sampler.setPath("/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel");

        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        HeaderManager hm = sampler.getHeaderManager();
        assertNotNull(hm);
        assertEquals(
                "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
                findHeader(hm, PaymosConstants.AUTHORIZATION_HEADER)
        );
        assertEquals("1700000000", findHeader(hm, PaymosConstants.REQUEST_TIMESTAMP_HEADER));
    }

    @Test
    void signsGetWithUnsortedQueryParamsInPathMatchingContractVector03() throws Exception {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/invoices?status=paid_over&limit=50&project_id=prj%2Fa&status=paid");

        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        assertEquals(
                "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                sampler.getUrl().toExternalForm()
        );
        HeaderManager hm = sampler.getHeaderManager();
        assertNotNull(hm);
        assertEquals(
                "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
                findHeader(hm, PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void signsGetWithUnsortedSamplerArgumentsMatchingContractVector03() throws Exception {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/invoices");
        sampler.addArgument("status", "paid_over");
        sampler.addArgument("project_id", "prj/a");
        sampler.addArgument("limit", "50");
        sampler.addArgument("status", "paid");

        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        assertEquals(
                "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                sampler.getUrl().toExternalForm()
        );
        assertEquals(
                "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
                findHeader(sampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void resolvesJMeterVariablesSoSecretsAreNotHardcoded() {
        vars.put("PAYMOS_API_KEY", "pk_test_key");
        vars.put("PAYMOS_API_SECRET", "sk_test_secret");

        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("POST");
        sampler.setPath("/v1/invoices");
        sampler.setPostBodyRaw(true);
        sampler.addNonEncodedArgument("", "{\"amount\":\"10.00\"}", "");
        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("${PAYMOS_API_KEY}");
        processor.setApiSecret("${PAYMOS_API_SECRET}");
        processor.setClock(() -> 1700000000L);
        processor.process();

        assertEquals(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                findHeader(sampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void refusesNonPaymosHostAndPurgesStalePaymosHeaders() {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("attacker.example.com");
        sampler.setMethod("POST");
        sampler.setPath("/v1/invoices");

        HeaderManager hm = new HeaderManager();
        hm.add(new Header("Accept", "application/json"));
        hm.add(new Header(PaymosConstants.AUTHORIZATION_HEADER, "HMAC-SHA256 pk_test_stale:OLD=="));
        hm.add(new Header(PaymosConstants.REQUEST_TIMESTAMP_HEADER, "1699999999"));
        sampler.setHeaderManager(hm);
        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);
        processor.process();

        assertEquals("REFUSED_HOST", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        HeaderManager after = sampler.getHeaderManager();
        assertNull(findHeader(after, PaymosConstants.AUTHORIZATION_HEADER));
        assertNull(findHeader(after, PaymosConstants.REQUEST_TIMESTAMP_HEADER));
        assertEquals("application/json", findHeader(after, "Accept"));
    }

    @Test
    void refusesPlaintextHttpAndLookalikeHostsUnlessAllowCustomHostOptIn() {
        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);

        // Plaintext HTTP to api.paymos.io -> refused
        HTTPSamplerProxy plaintextSampler = new HTTPSamplerProxy();
        plaintextSampler.setProtocol("http");
        plaintextSampler.setDomain("api.paymos.io");
        plaintextSampler.setMethod("GET");
        plaintextSampler.setPath("/v1/time");
        context.setCurrentSampler(plaintextSampler);
        processor.process();
        assertEquals("REFUSED_HOST", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNull(plaintextSampler.getHeaderManager());

        // Lookalike suffix host -> refused
        HTTPSamplerProxy lookalike = new HTTPSamplerProxy();
        lookalike.setProtocol("https");
        lookalike.setDomain("api.paymos.io.evil.example");
        lookalike.setMethod("GET");
        lookalike.setPath("/v1/time");
        context.setCurrentSampler(lookalike);
        processor.process();
        assertEquals("REFUSED_HOST", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNull(lookalike.getHeaderManager());

        // Non-standard port on api.paymos.io -> refused by default
        HTTPSamplerProxy oddPort = new HTTPSamplerProxy();
        oddPort.setProtocol("https");
        oddPort.setDomain("api.paymos.io");
        oddPort.setPort(8443);
        oddPort.setMethod("GET");
        oddPort.setPath("/v1/time");
        context.setCurrentSampler(oddPort);
        processor.process();
        assertEquals("REFUSED_HOST", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));

        // Explicit opt-in for local mock server -> permitted
        processor.setAllowCustomHost(true);
        HTTPSamplerProxy localMock = new HTTPSamplerProxy();
        localMock.setProtocol("http");
        localMock.setDomain("127.0.0.1");
        localMock.setPort(18080);
        localMock.setMethod("POST");
        localMock.setPath("/v1/invoices");
        localMock.setPostBodyRaw(true);
        localMock.addNonEncodedArgument("", "{\"amount\":\"10.00\"}", "");
        context.setCurrentSampler(localMock);
        processor.process();

        assertEquals("SIGNED", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertEquals(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                findHeader(localMock.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void replacesHeadersAcrossIterationsWithoutDuplicates() {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/time");

        HeaderManager hm = new HeaderManager();
        hm.add(new Header("Accept", "application/json"));
        hm.add(new Header("authorization", "HMAC-SHA256 pk_test_old:STALE=="));
        hm.add(new Header("x-request-timestamp", "1600000000"));
        sampler.setHeaderManager(hm);
        context.setCurrentSampler(sampler);

        AtomicLong now = new AtomicLong(1700000000L);
        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(now::get);

        processor.process();
        now.set(1700000010L);
        processor.process();
        now.set(1700000020L);
        processor.process();

        HeaderManager active = sampler.getHeaderManager();
        assertEquals(3, active.size(), "Expected exactly Accept + Authorization + X-Request-Timestamp");
        assertEquals(1, countHeaders(active, PaymosConstants.AUTHORIZATION_HEADER));
        assertEquals(1, countHeaders(active, PaymosConstants.REQUEST_TIMESTAMP_HEADER));
        assertEquals("1700000020", findHeader(active, PaymosConstants.REQUEST_TIMESTAMP_HEADER));
        assertEquals("application/json", findHeader(active, "Accept"));
    }

    @Test
    void sharedThreadGroupHeaderManagerIsNeverMutatedAcrossSamplers() {
        HeaderManager sharedThreadGroupHm = new HeaderManager();
        sharedThreadGroupHm.add(new Header("Accept", "application/json"));
        sharedThreadGroupHm.setRunningVersion(true);

        HTTPSamplerProxy paymosSampler = new HTTPSamplerProxy();
        paymosSampler.setProtocol("https");
        paymosSampler.setDomain("api.paymos.io");
        paymosSampler.setMethod("GET");
        paymosSampler.setPath("/v1/time");
        paymosSampler.setHeaderManager(sharedThreadGroupHm);

        HTTPSamplerProxy otherSampler = new HTTPSamplerProxy();
        otherSampler.setProtocol("https");
        otherSampler.setDomain("third-party.example.com");
        otherSampler.setMethod("GET");
        otherSampler.setPath("/status");
        otherSampler.setHeaderManager(sharedThreadGroupHm);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);

        // 1. Sign Paymos sampler
        context.setCurrentSampler(paymosSampler);
        processor.process();
        assertEquals("SIGNED", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNotNull(findHeader(paymosSampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER));

        // Shared ThreadGroup HeaderManager MUST remain completely untouched
        assertEquals(1, sharedThreadGroupHm.size(), "Shared HeaderManager must not be mutated on sign");
        assertNull(findHeader(sharedThreadGroupHm, PaymosConstants.AUTHORIZATION_HEADER));
        assertNull(findHeader(sharedThreadGroupHm, PaymosConstants.REQUEST_TIMESTAMP_HEADER));

        // 2. Host-refused sampler using same shared HeaderManager must remain unsigned and shared HM untouched
        context.setCurrentSampler(otherSampler);
        processor.process();
        assertEquals("REFUSED_HOST", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNull(findHeader(otherSampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER));
        assertEquals(1, sharedThreadGroupHm.size(), "Shared HeaderManager must not be mutated on host refusal");
        assertEquals("application/json", findHeader(sharedThreadGroupHm, "Accept"));
    }

    @Test
    void multiIterationRunningVersionPreservesQueryArgumentsAcrossLoops() throws Exception {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/invoices");
        sampler.addArgument("status", "paid_over");
        sampler.addArgument("project_id", "prj/a");
        sampler.addArgument("limit", "50");
        sampler.addArgument("status", "paid");
        sampler.setRunningVersion(true);

        AtomicLong now = new AtomicLong(1700000000L);
        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(now::get);
        processor.setRunningVersion(true);

        for (int iteration = 1; iteration <= 3; iteration++) {
            now.set(1700000000L + iteration - 1);
            context.setCurrentSampler(sampler);
            processor.process();

            assertEquals(
                    "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                    sampler.getUrl().toExternalForm(),
                    "Query parameters must survive iteration " + iteration
            );
            String expectedAuth = PaymosSigner.authorizationHeader(
                    "pk_test_key",
                    "sk_test_secret",
                    Long.toString(now.get()),
                    "GET",
                    "/v1/invoices",
                    "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                    ""
            );
            assertEquals(
                    expectedAuth,
                    findHeader(sampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER),
                    "Signature mismatch on iteration " + iteration
            );

            sampler.recoverRunningVersion();
        }
        assertEquals(4, sampler.getArguments().getArgumentCount(), "Original saved Arguments must survive recovery");
    }

    @Test
    void wireParityForHeadTraceDeleteRawBodyUnnamedRawBodyInlineUrlAndRawQuery() throws Exception {
        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);

        // 1. HEAD keeps canonical query on PATH (JMeter getUrl() ignores Arguments on HEAD)
        HTTPSamplerProxy head = new HTTPSamplerProxy();
        head.setProtocol("https");
        head.setDomain("api.paymos.io");
        head.setMethod("HEAD");
        head.setPath("/v1/invoices?z=2&a=1");
        context.setCurrentSampler(head);
        processor.process();
        assertEquals("https://api.paymos.io/v1/invoices?a=1&z=2", head.getUrl().toExternalForm());
        assertEquals(
                PaymosSigner.authorizationHeader("pk_test_key", "sk_test_secret", "1700000000", "HEAD", "/v1/invoices", "?a=1&z=2", ""),
                findHeader(head.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // 2. TRACE keeps canonical query on PATH
        HTTPSamplerProxy trace = new HTTPSamplerProxy();
        trace.setProtocol("https");
        trace.setDomain("api.paymos.io");
        trace.setMethod("TRACE");
        trace.setPath("/v1/time?b=2&a=1");
        context.setCurrentSampler(trace);
        processor.process();
        assertEquals("https://api.paymos.io/v1/time?a=1&b=2", trace.getUrl().toExternalForm());

        // 3. DELETE with postBodyRaw=true and query in path MUST preserve raw body without parseArguments corruption
        HTTPSamplerProxy deleteRaw = new HTTPSamplerProxy();
        deleteRaw.setProtocol("https");
        deleteRaw.setDomain("api.paymos.io");
        deleteRaw.setMethod("DELETE");
        deleteRaw.setProperty(HTTPSamplerProxy.PATH, "/v1/invoices/inv_1?b=2&a=1");
        deleteRaw.setPostBodyRaw(true);
        deleteRaw.addNonEncodedArgument("", "{\"reason\":\"dup\"}", "");
        context.setCurrentSampler(deleteRaw);
        processor.process();
        assertEquals("https://api.paymos.io/v1/invoices/inv_1?a=1&b=2", deleteRaw.getUrl().toExternalForm());
        assertEquals("{\"reason\":\"dup\"}", deleteRaw.getArguments().getArgument(0).getValue());
        assertEquals(
                PaymosSigner.authorizationHeader(
                        "pk_test_key", "sk_test_secret", "1700000000",
                        "DELETE", "/v1/invoices/inv_1", "?a=1&b=2", "{\"reason\":\"dup\"}"),
                findHeader(deleteRaw.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // 4. Unnamed raw body with postBodyRaw=false (JMeter getSendParameterValuesAsPostBody() == true)
        HTTPSamplerProxy unnamedBody = new HTTPSamplerProxy();
        unnamedBody.setProtocol("https");
        unnamedBody.setDomain("api.paymos.io");
        unnamedBody.setMethod("POST");
        unnamedBody.setPath("/v1/invoices");
        unnamedBody.setPostBodyRaw(false);
        unnamedBody.addNonEncodedArgument("", "{\"amount\":\"10.00\"}", "");
        context.setCurrentSampler(unnamedBody);
        processor.process();
        assertEquals(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                findHeader(unnamedBody.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // 5. Inline full URL ignores leftover Arguments (matching HTTPSamplerBase.getUrl())
        HTTPSamplerProxy inlineUrl = new HTTPSamplerProxy();
        inlineUrl.setMethod("GET");
        inlineUrl.setPath("https://api.paymos.io/v1/invoices?status=paid_over&limit=50&project_id=prj%2Fa&status=paid");
        inlineUrl.addArgument("ignored_extra", "should_not_be_merged");
        context.setCurrentSampler(inlineUrl);
        processor.process();
        assertEquals(
                "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
                inlineUrl.getUrl().toExternalForm()
        );
        assertEquals(
                "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=",
                findHeader(inlineUrl.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // 6. canonicalizeQuery=false signs exact JMeter wire query without re-sorting or re-encoding
        PaymosApiAuthPreProcessor rawQueryProc = new PaymosApiAuthPreProcessor();
        rawQueryProc.setApiKey("pk_test_key");
        rawQueryProc.setApiSecret("sk_test_secret");
        rawQueryProc.setCanonicalizeQuery(false);
        rawQueryProc.setClock(() -> 1700000000L);

        HTTPSamplerProxy unsortedWire = new HTTPSamplerProxy();
        unsortedWire.setProtocol("https");
        unsortedWire.setDomain("api.paymos.io");
        unsortedWire.setMethod("GET");
        unsortedWire.setProperty(HTTPSamplerProxy.PATH, "/v1/invoices?z=2&a=1+2");
        context.setCurrentSampler(unsortedWire);
        rawQueryProc.process();
        assertEquals("https://api.paymos.io/v1/invoices?z=2&a=1+2", unsortedWire.getUrl().toExternalForm());
        assertEquals(
                PaymosSigner.authorizationHeader(
                        "pk_test_key", "sk_test_secret", "1700000000", "GET", "/v1/invoices", "?z=2&a=1+2", ""),
                findHeader(unsortedWire.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void handlesRawFileAsPostBodyAndFailsClosedOnMultipart(@TempDir Path tempDir) throws Exception {
        Path payloadFile = tempDir.resolve("invoice.json");
        Files.writeString(payloadFile, "{\"amount\":\"10.00\"}", StandardCharsets.UTF_8);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);

        // Send single file as raw POST body -> hashes exact file bytes matching contract vector 01
        HTTPSamplerProxy fileSampler = new HTTPSamplerProxy();
        fileSampler.setProtocol("https");
        fileSampler.setDomain("api.paymos.io");
        fileSampler.setMethod("POST");
        fileSampler.setPath("/v1/invoices");
        fileSampler.setHTTPFiles(new HTTPFileArg[]{new HTTPFileArg(payloadFile.toString(), "", "application/json")});
        context.setCurrentSampler(fileSampler);
        processor.process();
        assertEquals("SIGNED", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertEquals(
                "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
                findHeader(fileSampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // Multipart request -> must fail closed and refuse to attach invalid signature
        HTTPSamplerProxy multipartSampler = new HTTPSamplerProxy();
        multipartSampler.setProtocol("https");
        multipartSampler.setDomain("api.paymos.io");
        multipartSampler.setMethod("POST");
        multipartSampler.setPath("/v1/invoices");
        multipartSampler.setDoMultipart(true);
        multipartSampler.addArgument("field", "value");
        context.setCurrentSampler(multipartSampler);
        processor.process();
        assertEquals("ERROR", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNull(findHeader(multipartSampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER));
    }

    @Test
    void avoidsDoubleInterpolationInRunningVersionAndHandlesFormSkippableAndEncodedRawBody() {
        // MEDIUM-1: runningVersion=true must NOT re-expand literal ${...} inside secrets
        vars.put("LITERAL", "WRONG_EXPANDED");
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/time");
        sampler.setRunningVersion(true);
        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("pk_test_key");
        processor.setApiSecret("sec_${LITERAL}");
        processor.setClock(() -> 1700000000L);
        processor.setRunningVersion(true);
        processor.process();

        assertEquals(
                PaymosSigner.authorizationHeader("pk_test_key", "sec_${LITERAL}", "1700000000", "GET", "/v1/time", "", ""),
                findHeader(sampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        // LOW-1: form-urlencoded POST respects isSkippable and raw body respects isAlwaysEncoded
        HTTPSamplerProxy formSampler = new HTTPSamplerProxy();
        formSampler.setProtocol("https");
        formSampler.setDomain("api.paymos.io");
        formSampler.setMethod("POST");
        formSampler.setPath("/v1/invoices");
        formSampler.setPostBodyRaw(false);
        HTTPArgument skipped = new HTTPArgument("", "");
        skipped.setUseEquals(false);
        formSampler.getArguments().addArgument(skipped);
        formSampler.addArgument("amount", "10.00");
        context.setCurrentSampler(formSampler);

        PaymosApiAuthPreProcessor nonRunning = new PaymosApiAuthPreProcessor();
        nonRunning.setApiKey("pk_test_key");
        nonRunning.setApiSecret("sk_test_secret");
        nonRunning.setClock(() -> 1700000000L);
        nonRunning.process();
        assertEquals(
                PaymosSigner.authorizationHeader(
                        "pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", "amount=10.00"),
                findHeader(formSampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );

        HTTPSamplerProxy encodedRaw = new HTTPSamplerProxy();
        encodedRaw.setProtocol("https");
        encodedRaw.setDomain("api.paymos.io");
        encodedRaw.setMethod("POST");
        encodedRaw.setPath("/v1/invoices");
        encodedRaw.setPostBodyRaw(true);
        HTTPArgument rawArg = new HTTPArgument("", "a b", false);
        rawArg.setAlwaysEncoded(true);
        encodedRaw.getArguments().addArgument(rawArg);
        context.setCurrentSampler(encodedRaw);
        nonRunning.process();
        assertEquals(
                PaymosSigner.authorizationHeader(
                        "pk_test_key", "sk_test_secret", "1700000000", "POST", "/v1/invoices", "", "a+b"),
                findHeader(encodedRaw.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER)
        );
    }

    @Test
    void rejectsControlCharactersInApiKeyBeforeTrimming() {
        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiSecret("sk_test_secret");
        processor.setClock(() -> 1700000000L);

        for (String badKey : new String[]{"pk_test_key\n", "\tpk_test_key", "pk_test_key\r\n", "pk_test_key\0"}) {
            HTTPSamplerProxy sampler = new HTTPSamplerProxy();
            sampler.setProtocol("https");
            sampler.setDomain("api.paymos.io");
            sampler.setMethod("GET");
            sampler.setPath("/v1/time");
            context.setCurrentSampler(sampler);

            processor.setApiKey(badKey);
            processor.process();

            assertEquals("ERROR", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
            assertNull(findHeader(sampler.getHeaderManager(), PaymosConstants.AUTHORIZATION_HEADER));
        }
    }

    @Test
    void failsClosedOnWidgetKeyOrBlankSecret() {
        HTTPSamplerProxy sampler = new HTTPSamplerProxy();
        sampler.setProtocol("https");
        sampler.setDomain("api.paymos.io");
        sampler.setMethod("GET");
        sampler.setPath("/v1/time");
        context.setCurrentSampler(sampler);

        PaymosApiAuthPreProcessor processor = new PaymosApiAuthPreProcessor();
        processor.setApiKey("wgt_public_12345");
        processor.setApiSecret("sk_test_secret");
        processor.process();

        assertEquals("ERROR", vars.get(PaymosApiAuthPreProcessor.STATUS_VARIABLE));
        assertNull(sampler.getHeaderManager());
    }

    private static String findHeader(HeaderManager hm, String name) {
        if (hm == null) {
            return null;
        }
        for (int i = 0; i < hm.size(); i++) {
            Header h = hm.get(i);
            if (h != null && name.equalsIgnoreCase(h.getName())) {
                return h.getValue();
            }
        }
        return null;
    }

    private static int countHeaders(HeaderManager hm, String name) {
        int count = 0;
        for (int i = 0; i < hm.size(); i++) {
            Header h = hm.get(i);
            if (h != null && name.equalsIgnoreCase(h.getName())) {
                count++;
            }
        }
        return count;
    }
}
