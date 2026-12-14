# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Controls

The `paymoslabs-paymos` Puppet module is designed to fail closed across configuration management, cryptographic signing, webhook verification, and Bolt task execution:

- **Zero secret leakage in Puppet reports or diffs:** `class paymos` and `paymos::webhook_health` require `Sensitive[String[1]]` credential parameters, wrap rendered EPP content in `Sensitive(...)`, set `show_diff => false`, and enforce `0600` permissions on `/etc/paymos/paymos.env` inside a `0750` configuration directory.
- **Environment file injection protection:** `paymos::format_env_value` enforces a strict single-line character allowlist (`^[A-Za-z0-9._:/+=-]+$`), rejecting control characters, whitespace, quotes, backticks, globs, and shell metacharacters, while rejecting `:` in `api_key` and API key prefixes (`pk_*`, `rk_*`, `sk_*`) in `webhook_secret`.
- **Path & privilege guardrails:** Both `class paymos` and `paymos::webhook_health` refuse trailing slashes, consecutive slashes (`//`), `.`/`..` dot segments, equal directory/file paths, and protected system directories (`/`, `/etc`, `/usr`, `/var`, `/opt`, `/tmp`, `/root`, etc.). `paymos::webhook_health` additionally enforces non-root ownership, loopback-only bind addresses (`127.0.0.1`, `::1`, `localhost`), and non-privileged ports (`1024..65535`).
- **HTTPS-only API client with zero redirects and bounded responses:** `Paymos::Client` refuses non-HTTPS `base_url` values, enforces strict DNS hostnames and valid ports (`1..65535`), sets `OpenSSL::SSL::VERIFY_PEER` with `TLS 1.2+`, `max_retries = 0`, `Accept-Encoding: identity`, and a 4 MiB streaming response limit, disables all HTTP 3xx redirects so signed `Authorization` headers are never forwarded to another host, and redacts credentials in `inspect` and error messages.
- **Fail-closed offline webhook verification:** `Paymos::Webhook` strictly validates `t=<unix>,v1=<64-lower-hex>` headers, checks replay skew before secret verification, compares all `(secret, v1)` pairs using `OpenSSL.fixed_length_secure_compare` (with constant-time byte-XOR fallback) without early exit, and rejects API keys (`pk_*`, `rk_*`, `sk_*`) passed as webhook secrets.
- **Bolt task secret protection:** Every credential parameter in `tasks/*.json` (`api_key`, `api_secret`, `secret`) is annotated with `"sensitive": true`.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to `security@paymos.io` instead of opening a public GitHub issue. Include the module version, Puppet version, Ruby version, operating system, and minimal reproduction details.

For Paymos webhook verification best practices, see https://paymos.io/docs/webhooks/verify.
