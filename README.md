# Paymos Crypto Payments Plugin for Apache JMeter

![JMeter-Paymos overview](docs/screenshot.png)

Official **Apache JMeter 5.6+** plugin for load testing [Paymos](https://paymos.io) Merchant API v1 integrations and merchant webhook receivers — built for **Java 17+** with **zero third-party runtime dependencies**.

Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset. It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) and **1 gold-backed asset** (`XAUT`; 6 invoice decimals) across **13 mainnet deposit networks** (**11 withdrawal networks** — `NEAR` and `SUI` are deposit-only), with invoicing in **45 ISO 4217 fiat currencies** or crypto, a **1.0%** standard incoming processing fee (down to **0.3%** on request for high-volume merchants), and **0% Paymos withdrawal commission** (disclosed network fee only).

---

## Included JMeter Components

### 1. `Paymos - API Auth PreProcessor` (`PaymosApiAuthPreProcessor`)
Automatically computes canonical Paymos Merchant API v1 HMAC-SHA256 request headers for any JMeter `HTTP Request` (`HTTPSamplerBase`) targeting `https://api.paymos.io`:

- Sets `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}`.
- Canonical string signed: `{timestamp}\n{UPPERCASE_METHOD}\n{path}\n{canonical_query}\n{body_hash}` where `body_hash` is the lowercase hex SHA-256 of the exact UTF-8 request body bytes, or the empty string `""` for body-less requests (including empty-body `POST` endpoints such as `POST /v1/invoices/{id}/cancel`).
- Canonicalizes and RFC 3986 sorts query parameters (keys and repeated values) and normalizes the sampler wire URL so signature and transmitted query string always match.
- **Single shared API host:** Both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`) use `https://api.paymos.io` — the API key prefix selects the environment.
- **Host-locked by default:** Refuses to attach `Authorization` to plaintext `http://` or any non-`api.paymos.io` host unless `Allow custom host` (`allowCustomHost`) is explicitly enabled for local mock servers.
- Replaces stale `Authorization` and `X-Request-Timestamp` headers cleanly on every iteration using clone-on-write `HeaderManager` isolation (never mutating shared Thread Group `HeaderManager` instances or losing query parameters across `runningVersion` loops).
- Supports raw JSON bodies, unnamed raw post bodies, form-urlencoded bodies, and single-file raw body uploads (`sendFileAsPostBody`, up to 16 MiB); fails closed on multipart uploads because Apache HttpClient generates multipart boundaries only after PreProcessors complete.
- Evaluates JMeter `${...}` variables (such as `${PAYMOS_API_KEY}` and `${PAYMOS_API_SECRET}`) so credentials are never hardcoded in `.jmx` test plans.

### 2. `Paymos - Webhook Sign PreProcessor` (`PaymosWebhookSignPreProcessor`)
Generates canonical Paymos `X-Webhook-Signature` headers over the exact UTF-8 raw HTTP request body so you can load-test your own webhook receiver endpoints:

- Emits `X-Webhook-Signature: t={unix},v1={64-lower-hex}` over `{t}.{raw_utf8_body}`.
- **Dual-secret rotation testing:** Provide an optional secondary secret to emit `t={unix},v1={primary_hex},v1={secondary_hex}` headers matching Paymos's zero-downtime secret rotation window.
- **Replay-protection load testing:** Configure a positive or negative `Timestamp Offset (seconds)` (for example `-600`) to verify that your endpoint rejects stale or future-skewed deliveries under load.
- Fails closed (removes any stale `X-Webhook-Signature` header) if the primary secret is blank or the computed timestamp is invalid.

### 3. `Paymos - Webhook Signature Assertion` (`PaymosWebhookSignatureAssertion`)
Verifies `X-Webhook-Signature` headers using constant-time `MessageDigest.isEqual`:

- Supports dual-`v1=` headers, primary + optional secondary rotation secrets, and configurable replay tolerance (default `300` seconds).
- Reads `X-Webhook-Signature` and raw payload bytes from the HTTP `SampleResult` by default, or from named JMeter variables when verifying captured webhook events.
- Scrubs secrets and signed authorization tokens via `SecretRedactor` so failure messages in JTL logs and CI reports never expose credentials.

---

## Installation

### Option 1: JMeter Plugins Manager
Search for **Paymos Crypto Payments** (`paymos-crypto-payments`) in the Apache JMeter Plugins Manager and click **Apply Changes and Restart JMeter**.

### Option 2: Manual Installation
1. Download `jmeter-paymos-1.0.0.jar` from [GitHub Releases](https://github.com/Paymos-labs/jmeter-paymos/releases).
2. Copy the JAR into `$JMETER_HOME/lib/ext/`.
3. Restart Apache JMeter (`5.6+` on Java `17+`).

No additional JARs are required — `jmeter-paymos` bundles zero third-party runtime dependencies.

---

## Quick Start

### Load-Testing Paymos Sandbox API (`https://api.paymos.io`)
1. Pass credentials via JMeter properties at launch rather than hardcoding them in your `.jmx` file:
   ```bash
   jmeter -n -t paymos-sandbox-plan.jmx \
     -JPAYMOS_API_KEY=pk_test_your_key \
     -JPAYMOS_API_SECRET=your_sandbox_secret \
     -l results.jtl
   ```
2. Add a **User Defined Variables** element mapping `PAYMOS_API_KEY` -> `${__P(PAYMOS_API_KEY)}` and `PAYMOS_API_SECRET` -> `${__P(PAYMOS_API_SECRET)}`.
3. Add an **HTTP Request** sampler targeting `https://api.paymos.io` (for example `POST /v1/invoices` with a JSON body, `GET /v1/invoices?limit=50&status=paid`, or `POST /v1/sandbox/invoices/${invoice_id}/simulate-payment`).
4. Attach **Pre Processors -> Paymos - API Auth PreProcessor** and enter `${PAYMOS_API_KEY}` and `${PAYMOS_API_SECRET}`.

### Load-Testing Your Webhook Endpoint
1. Add an **HTTP Request** (`POST`) targeting your application's webhook handler with a raw UTF-8 JSON body for any of the 18 canonical Paymos webhook event types (for example `invoice.paid`, `withdrawal.completed`, or `payment_channel.deposit.confirmed`).
2. Attach **Pre Processors -> Paymos - Webhook Sign PreProcessor** with `${PAYMOS_WEBHOOK_SECRET}` (and optionally `${PAYMOS_WEBHOOK_SECRET_PREV}` for rotation load tests or `-600` offset for replay rejection tests).

---

## Building & Testing From Source

Requires **JDK 17+** and **Apache Maven 3.9+**:

```bash
mvn -B -ntp verify
```

The build enforces `-Xlint:all,-processing -Werror` (zero compiler warnings), strict Javadoc (`doclint=all`, zero warnings), all **20/20** Paymos SDK conformance vectors from `contract.json`, component unit tests against real Apache JMeter 5.6.3 classes, and a post-package JAR verification check confirming zero bundled third-party runtime dependencies.

---

## Documentation & Links

- [Paymos Home](https://paymos.io)
- [Sandbox & Integration Testing Guide](https://paymos.io/docs/testing)
- [Merchant API Overview](https://paymos.io/docs/overview)
- [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [RFC 9457 Error Codes](https://paymos.io/docs/errors/codes)
- [Pricing](https://paymos.io/pricing)

## Security & Support

- Security reports: **security@paymos.io** (see [SECURITY.md](SECURITY.md))
- Support: **support@paymos.io**
- License: [MIT](LICENSE) — Copyright (c) 2026 Paymos Labs
