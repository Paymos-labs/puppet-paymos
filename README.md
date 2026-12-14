# `paymoslabs-paymos` Puppet Module

Official Puppet 7/8 module for managing [Paymos](https://paymos.io) crypto payment gateway configuration, canonical `HMAC-SHA256` request signing, offline `X-Webhook-Signature` verification, hosted checkout URL generation, and Puppet Bolt operational tasks — built with **zero external Puppet module dependencies** and pure Ruby stdlib.

- **Paymos Platform:** [https://paymos.io](https://paymos.io)
- **Developer Overview:** [https://paymos.io/docs/overview](https://paymos.io/docs/overview)
- **Webhook Signature Verification:** [https://paymos.io/docs/webhooks/verify](https://paymos.io/docs/webhooks/verify)
- **Supported Assets, Networks & Currencies:** [https://paymos.io/docs/supported-currencies](https://paymos.io/docs/supported-currencies)
- **Sandbox Testing Guide:** [https://paymos.io/docs/testing](https://paymos.io/docs/testing)
- **Pricing:** [https://paymos.io/pricing](https://paymos.io/pricing)
- **Source Repository:** [https://github.com/Paymos-labs/puppet-paymos](https://github.com/Paymos-labs/puppet-paymos)

## About Paymos

[Paymos](https://paymos.io) is a custodial crypto payment processor with unified double-entry merchant balances per asset. It accepts **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimal places) and **1 gold-backed asset** (`XAUT`, 6 invoice decimal places) across **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), with invoice pricing in **45 ISO 4217 fiat currencies**.

Standard incoming processing is **1.0%** per settled incoming transfer (with configurable `0–100%` payer pass-through; high-volume merchants may qualify for a reduced rate down to **0.3%** on request), and withdrawals carry **0% Paymos withdrawal commission** (disclosed subsidised network fees only). See [Paymos Pricing](https://paymos.io/pricing) and [Supported Currencies](https://paymos.io/docs/supported-currencies) for complete details.

Production and Sandbox share a **single API host** (`https://api.paymos.io`), separated strictly by credential prefix (`pk_live_*`/`sk_live_*` vs `pk_test_*`/`sk_test_*`, plus dedicated `rk_live_*`/`rk_test_*` payout keys and `whsec_*` webhook signing secrets). Self-serve onboarding starts without KYC or KYB documents gating Sandbox or Production at sign-up; see the [Paymos Sandbox Testing Guide](https://paymos.io/docs/testing).

## Requirements

- **Puppet:** `>= 7.0.0 < 9.0.0`
- **External Puppet module dependencies:** **None** (`dependencies: []`)
- **Ruby dependencies:** **None** (pure Ruby stdlib: `openssl`, `base64`, `net/http`, `json`, `uri`)
- **Supported Operating Systems:**
  - Debian `11`, `12`
  - Ubuntu `22.04`, `24.04`
  - RedHat Enterprise Linux `8`, `9`
  - Rocky Linux `8`, `9`

## Installation

### Puppet Forge CLI

```bash
puppet module install paymoslabs-paymos
```

### Puppetfile (r10k / Code Manager)

```ruby
mod 'paymoslabs-paymos', '1.0.0'
```

## Quick Start

### Managing Paymos Environment Configuration (`class paymos`)

Pass all credentials wrapped in Puppet `Sensitive(...)` (for example via Hiera `eyaml` or a secrets backend). The module creates `/etc/paymos` (`0750`) and renders `/etc/paymos/paymos.env` (`0600`, `show_diff => false`) with the rendered EPP template wrapped in `Sensitive(...)` so secret values never appear in Puppet reports or catalog diffs.

```puppet
class { 'paymos':
  base_url                  => 'https://api.paymos.io',
  api_key                   => Sensitive(lookup('paymos::api_key')),
  api_secret                => Sensitive(lookup('paymos::api_secret')),
  webhook_secret            => Sensitive(lookup('paymos::webhook_secret')),
  webhook_tolerance_seconds => 300,
  config_dir                => '/etc/paymos',
  env_file                  => '/etc/paymos/paymos.env',
  owner                     => 'root',
  group                     => 'root',
  manage_env_file           => true,
}
```

### Local Non-Privileged Webhook Health Config (`paymos::webhook_health`)

Deploy an isolated, loopback-bound configuration file for a local non-privileged webhook signature verification helper (`root` ownership and non-loopback bind addresses are rejected fail-closed):

```puppet
paymos::webhook_health { 'payments':
  ensure            => 'present',
  owner             => 'paymos',
  group             => 'paymos',
  mode              => '0600',
  bind_address      => '127.0.0.1',
  listen_port       => 8080,
  webhook_path      => '/webhooks/paymos',
  tolerance_seconds => 300,
  max_body_bytes    => 1048576,
  webhook_secret    => Sensitive(lookup('paymos::webhook_secret')),
}
```

## Parameters (`class paymos`)

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `base_url` | `Pattern[...]` (strict HTTPS DNS host + port `1..65535`) | `'https://api.paymos.io'` | HTTPS-only Paymos Merchant API origin shared by Production and Sandbox. |
| `api_key` | `Optional[Sensitive[String[1]]]` | `undef` | Paymos API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, or `rk_test_*`). |
| `api_secret` | `Optional[Sensitive[String[1]]]` | `undef` | Paymos API secret (`sk_live_*` or `sk_test_*`), paired with `api_key`. |
| `webhook_secret` | `Optional[Sensitive[String[1]]]` | `undef` | Paymos webhook signing secret (`whsec_*`). |
| `webhook_tolerance_seconds` | `Integer[1, 3600]` | `300` | Replay tolerance window for `X-Webhook-Signature` verification. |
| `config_dir` | `String[1]` | `'/etc/paymos'` | Dedicated configuration directory (`0750`). Protected system dirs are rejected. |
| `env_file` | `String[1]` | `'/etc/paymos/paymos.env'` | Managed environment file (`0600`, `show_diff => false`). |
| `owner` | `String[1]` | `'root'` | POSIX owner for `$config_dir` and `$env_file`. |
| `group` | `String[1]` | `'root'` | POSIX group for `$config_dir` and `$env_file`. |
| `manage_env_file` | `Boolean` | `true` | Whether to render `$env_file`. |

## Puppet 4.x Functions

All functions live under `lib/puppet/functions/paymos/` and run strictly on Ruby stdlib:

| Function | Signature | Description |
| --- | --- | --- |
| `paymos::sign_request` | `(api_key, api_secret, timestamp, method, path, [query], [body])` | Computes canonical `Authorization: HMAC-SHA256 {key}:{base64}` and `X-Request-Timestamp` headers. Empty bodies hash to `""` (never `sha256("")`). |
| `paymos::verify_webhook` | `(signature_header, raw_body, secret_or_secrets, [tolerance_seconds], [now])` | Verifies `X-Webhook-Signature` (`t=...,v1=...`) offline with multi-`v1=` and multi-secret rotation, replay checks, and constant-time comparison. |
| `paymos::checkout_url` | `(invoice_id)` | Validates `^[A-Za-z0-9_-]{1,128}$` and builds `https://checkout.paymos.io/invoice/{invoice_id}`. |
| `paymos::fiat_decimals` | `(currency)` | Returns exact ISO 4217 minor units for the 45 Paymos fiat currencies (`0`: `JPY`/`KRW`/`VND`/`CLP`, `3`: `BHD`/`KWD`, `2`: remaining 39). |
| `paymos::asset_info` | `(asset)` | Returns metadata (`symbol`, `name`, `category`, `decimals`) for the 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`. |
| `paymos::network_info` | `(network)` | Returns metadata (`code`, `name`, `deposits`, `withdrawals`, `address_family`) for all 13 mainnet networks (`NEAR` and `SUI` report `withdrawals => false`). |
| `paymos::format_env_value` | `(value)` | Unwraps `Sensitive` values and fails closed on `\r`, `\n`, `\0`, whitespace, quotes, backticks, and shell metacharacters before EPP rendering. |

### Function Usage Example

```puppet
$checkout = paymos::checkout_url('inv_74BPZFhr9qy9Uz2fbRkdJX')
$jpy_dec  = paymos::fiat_decimals('JPY')   # 0
$kwd_dec  = paymos::fiat_decimals('KWD')   # 3
$usd_dec  = paymos::fiat_decimals('USD')   # 2
$xaut     = paymos::asset_info('XAUT')     # { 'category' => 'gold_backed', 'decimals' => 6, ... }
$near     = paymos::network_info('NEAR')   # { 'deposits' => true, 'withdrawals' => false, ... }
```

## Puppet Bolt Tasks

Three Bolt tasks are bundled under `tasks/` with `"sensitive": true` on every credential parameter:

- **`paymos::system_time`** — Queries `GET /v1/time` over HTTPS (TLS 1.2+, `VERIFY_PEER`, zero redirects) and reports server time and local clock skew.
- **`paymos::verify_webhook`** — Verifies an `X-Webhook-Signature` header offline against exact raw UTF-8 bytes and optional event schema validation (`secret` marked `sensitive: true`).
- **`paymos::create_invoice`** — Creates a Paymos invoice via `POST /v1/invoices` and returns the API payload plus validated `checkout_url` (`api_key` and `api_secret` marked `sensitive: true`).

```bash
bolt task run paymos::system_time --targets localhost

bolt task run paymos::verify_webhook --targets localhost \
  signature_header='t=1700000000,v1=...' \
  raw_body='{"event_id":"evt_123",...}' \
  secret='whsec_...'
```

## Pure Ruby Library (`lib/paymos/`)

The underlying Ruby library (`Paymos::Constants`, `Paymos::Signer`, `Paymos::Webhook`, `Paymos::Checkout`, `Paymos::Client`) has zero third-party gem dependencies and can also be used directly in custom Puppet providers or operational scripts:

- **`Paymos::Signer`**: Canonical `HMAC-SHA256` request signing with RFC 3986 sorted query encoding and strict CRLF/NUL/path/timestamp rejection.
- **`Paymos::Webhook`**: Offline `X-Webhook-Signature` verification supporting dual-`v1=` rotation, up to 8 secrets, `OpenSSL.fixed_length_secure_compare`, and validation of all 18 canonical Paymos webhook event types. See [Verify Paymos Webhooks](https://paymos.io/docs/webhooks/verify).
- **`Paymos::Client`**: HTTPS-only `Net::HTTP` client enforcing `OpenSSL::SSL::VERIFY_PEER`, `TLS 1.2+`, and zero redirects (preventing credential leaks across HTTP 3xx hops), exposing `system_time`, `create_invoice`, `get_invoice`, `list_invoices`, `cancel_invoice`, and `get_balances`.

## Testing & Validation

```bash
bundle install
bundle exec rspec
bundle exec metadata-json-lint --strict-dependencies --strict-license metadata.json
bundle exec puppet parser validate manifests/*.pp
bundle exec puppet epp validate templates/*.epp
bundle exec puppet-lint --fail-on-warnings --relative manifests/
python3 scripts/build_forge_tarball.py
```

The test suite pins all **20/20 canonical conformance vectors** (request signing with JSON body, POST with empty body, RFC 3986 GET query signing, dual-`v1=` webhook rotation, and all 16 TON raw/friendly/v1/v2 webhook vectors) alongside adversarial security tests.

## Security

See [SECURITY.md](SECURITY.md) for the security model and private vulnerability reporting (`security@paymos.io`).

## License

Apache-2.0 — Copyright 2026 Paymos Labs. See [LICENSE](LICENSE).
