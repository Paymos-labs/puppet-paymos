# Changelog

All notable changes to `paymoslabs-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and Semantic Versioning.

## [1.0.0] - 2026-12-13

### Added

- `class paymos` managing dedicated configuration directory (`0750`) and `Sensitive(...)`-wrapped `0600` environment file (`templates/paymos.env.epp`) with `show_diff => false` and zero external Puppet module dependencies.
- `define paymos::webhook_health` deploying loopback-only, non-privileged local webhook verification helper configs (`templates/webhook_health.conf.epp`) with strict path and user validation.
- Pure Ruby stdlib library under `lib/paymos/` (`constants.rb`, `errors.rb`, `signer.rb`, `webhook.rb`, `checkout.rb`, `client.rb`) implementing:
  - Canonical `Authorization: HMAC-SHA256 {api_key}:{base64}` + `X-Request-Timestamp` signing (empty body hashes to `""`).
  - Fail-closed offline `X-Webhook-Signature` verification with multi-`v1=` rotation, replay tolerance, constant-time comparison, and 18 canonical event types.
  - HTTPS-only `Net::HTTP` client enforcing `OpenSSL::SSL::VERIFY_PEER`, TLS 1.2+, and zero redirects.
  - Exact Paymos catalog: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 decimals) + 1 gold-backed asset (`XAUT`, 6 decimals), 13 mainnet deposit / 11 withdrawal networks (`NEAR` and `SUI` deposit-only), and 45 ISO 4217 fiat currencies.
- Seven Puppet 4.x functions: `paymos::sign_request`, `paymos::verify_webhook`, `paymos::checkout_url`, `paymos::fiat_decimals`, `paymos::asset_info`, `paymos::network_info`, and `paymos::format_env_value`.
- Three Puppet Bolt tasks with `sensitive: true` credential metadata: `paymos::system_time`, `paymos::verify_webhook`, and `paymos::create_invoice`.
- Full RSpec unit test suite pinning all 20/20 canonical Paymos SDK conformance vectors plus adversarial security tests, Puppet Forge tarball builder (`scripts/build_forge_tarball.py`), and GitHub Actions CI.
