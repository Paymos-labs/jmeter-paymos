# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `jmeter-paymos`, please email **security@paymos.io** with reproduction details. Please do not open a public GitHub issue for undisclosed security vulnerabilities.

## Security Architecture

- **Host-Locked API Signing:** `PaymosApiAuthPreProcessor` refuses to attach signed `Authorization: HMAC-SHA256` headers to any host other than `https://api.paymos.io` by default. Plaintext HTTP and non-Paymos hosts are rejected unless the test author explicitly enables the `allowCustomHost` opt-in toggle for local mock servers.
- **No Hardcoded Secrets in Test Plans:** All credential fields evaluate JMeter `${...}` variables and `__P(...)` properties at runtime so API keys, API secrets, and webhook signing secrets can be supplied via environment variables or `-J` CLI properties instead of committing secrets to `.jmx` files.
- **Strict API Key Validation & Secret Redaction:** API keys are validated against canonical Merchant API prefixes (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`). Public widget keys (`wgt_*`) and control characters are rejected. `SecretRedactor` ensures API secrets, webhook secrets, and signed `HMAC-SHA256` authorization headers never appear in JMeter logs or `AssertionResult` failure messages.
- **Constant-Time Webhook Verification:** `PaymosWebhookSignatureAssertion` and `PaymosWebhookSigner` verify `X-Webhook-Signature` over exact raw UTF-8 payload bytes using constant-time `MessageDigest.isEqual`, enforce bounded header/payload sizes and overflow-safe replay tolerance windows (default 300 seconds), and fail closed on empty or malformed inputs.
- **Zero Bundled Third-Party Runtime Dependencies:** The release JAR contains only `io.paymos.jmeter.*` classes plus `META-INF/LICENSE` and `META-INF/NOTICE`, relying solely on JDK 17 standard libraries and the provided Apache JMeter 5.6+ runtime APIs.
