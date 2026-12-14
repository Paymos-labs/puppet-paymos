# frozen_string_literal: true

module Paymos
  # Canonical Paymos platform constants for the Puppet module.
  module Constants
    VERSION = '1.0.0'

    # Production and Sandbox share a single API origin isolated by credential prefix.
    API_BASE_URL = 'https://api.paymos.io'
    CHECKOUT_BASE_URL = 'https://checkout.paymos.io/invoice/'
    DASHBOARD_URL = 'https://app.paymos.io'

    AUTHORIZATION_SCHEME = 'HMAC-SHA256'
    REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp'
    WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature'

    DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
    MIN_WEBHOOK_TOLERANCE_SECONDS = 0
    MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400

    # Supported assets: 4 stablecoins (2 invoice decimals) and 1 gold-backed asset (6 invoice decimals).
    STABLECOIN_ASSETS = %w[USDT USDC USD1 DAI].map(&:freeze).freeze
    GOLD_BACKED_ASSETS = %w[XAUT].map(&:freeze).freeze

    ASSETS = {
      'USDT' => {
        'symbol' => 'USDT',
        'name' => 'Tether USD',
        'category' => 'stablecoin',
        'decimals' => 2
      }.freeze,
      'USDC' => {
        'symbol' => 'USDC',
        'name' => 'USD Coin',
        'category' => 'stablecoin',
        'decimals' => 2
      }.freeze,
      'USD1' => {
        'symbol' => 'USD1',
        'name' => 'World Liberty USD',
        'category' => 'stablecoin',
        'decimals' => 2
      }.freeze,
      'DAI' => {
        'symbol' => 'DAI',
        'name' => 'Dai',
        'category' => 'stablecoin',
        'decimals' => 2
      }.freeze,
      'XAUT' => {
        'symbol' => 'XAUT',
        'name' => 'Tether Gold',
        'category' => 'gold_backed',
        'decimals' => 6
      }.freeze
    }.freeze

    SUPPORTED_ASSETS = ASSETS.keys.freeze

    # 13 mainnet deposit networks; 11 withdrawal networks (NEAR and SUI are deposit-only).
    NETWORKS = {
      'TRC20' => {
        'code' => 'TRC20',
        'name' => 'Tron',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'tron'
      }.freeze,
      'ERC20' => {
        'code' => 'ERC20',
        'name' => 'Ethereum',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'BEP20' => {
        'code' => 'BEP20',
        'name' => 'BNB Smart Chain',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'POLYGON' => {
        'code' => 'POLYGON',
        'name' => 'Polygon',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'ARBITRUM' => {
        'code' => 'ARBITRUM',
        'name' => 'Arbitrum',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'OPTIMISM' => {
        'code' => 'OPTIMISM',
        'name' => 'Optimism',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'BASE' => {
        'code' => 'BASE',
        'name' => 'Base',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'TON' => {
        'code' => 'TON',
        'name' => 'TON',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'ton'
      }.freeze,
      'AVAX' => {
        'code' => 'AVAX',
        'name' => 'Avalanche',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze,
      'SOL' => {
        'code' => 'SOL',
        'name' => 'Solana',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'solana'
      }.freeze,
      'NEAR' => {
        'code' => 'NEAR',
        'name' => 'NEAR',
        'deposits' => true,
        'withdrawals' => false,
        'address_family' => 'near'
      }.freeze,
      'SUI' => {
        'code' => 'SUI',
        'name' => 'Sui',
        'deposits' => true,
        'withdrawals' => false,
        'address_family' => 'sui'
      }.freeze,
      'PLASMA' => {
        'code' => 'PLASMA',
        'name' => 'Plasma',
        'deposits' => true,
        'withdrawals' => true,
        'address_family' => 'evm'
      }.freeze
    }.freeze

    DEPOSIT_NETWORKS = NETWORKS.select { |_code, info| info['deposits'] }.keys.freeze
    WITHDRAWAL_NETWORKS = NETWORKS.select { |_code, info| info['withdrawals'] }.keys.freeze

    # Exact 45 ISO 4217 fiat currencies supported by Paymos mapped to minor-unit decimals.
    FIAT_MINOR_UNITS = {
      # Zero-decimal currencies (4)
      'JPY' => 0,
      'KRW' => 0,
      'VND' => 0,
      'CLP' => 0,
      # Three-decimal currencies (2)
      'BHD' => 3,
      'KWD' => 3,
      # Two-decimal currencies (39)
      'USD' => 2,
      'EUR' => 2,
      'GBP' => 2,
      'CHF' => 2,
      'CAD' => 2,
      'AUD' => 2,
      'NZD' => 2,
      'PLN' => 2,
      'CZK' => 2,
      'DKK' => 2,
      'SEK' => 2,
      'NOK' => 2,
      'HUF' => 2,
      'RUB' => 2,
      'UAH' => 2,
      'GEL' => 2,
      'CNY' => 2,
      'HKD' => 2,
      'INR' => 2,
      'IDR' => 2,
      'MYR' => 2,
      'PHP' => 2,
      'THB' => 2,
      'PKR' => 2,
      'SGD' => 2,
      'BRL' => 2,
      'MXN' => 2,
      'ARS' => 2,
      'TRY' => 2,
      'AED' => 2,
      'ILS' => 2,
      'NGN' => 2,
      'ZAR' => 2,
      'BDT' => 2,
      'BMD' => 2,
      'LKR' => 2,
      'MMK' => 2,
      'SAR' => 2,
      'TWD' => 2
    }.freeze

    SUPPORTED_FIAT_CURRENCIES = FIAT_MINOR_UNITS.keys.freeze

    # Canonical 18 Paymos webhook event types.
    CANONICAL_EVENT_TYPES = [
      # Invoice events (9)
      'invoice.awaiting_payment',
      'invoice.confirming',
      'invoice.underpaid_waiting',
      'invoice.paid',
      'invoice.paid_over',
      'invoice.underpaid',
      'invoice.expired',
      'invoice.cancelled',
      'invoice.paid_late',
      # Withdrawal events (6)
      'withdrawal.created',
      'withdrawal.processing',
      'withdrawal.completed',
      'withdrawal.failed',
      'withdrawal.cancelled',
      'withdrawal.completion_rewound',
      # Payment channel events (3)
      'payment_channel.deposit.confirming',
      'payment_channel.deposit.confirmed',
      'payment_channel.deposit.reorged'
    ].map(&:freeze).freeze

    CONTROL_OR_LINE_SEP_RE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/
    # Strict allowlist for rendered single-line environment values (URLs, keys, secrets, paths, IPs).
    SAFE_ENV_VALUE_RE = /\A[A-Za-z0-9._:\/+=-]+\z/
    DISALLOWED_WEBHOOK_PREFIXES = %w[pk_live_ pk_test_ rk_live_ rk_test_ sk_live_ sk_test_ rs_live_ rs_test_ rs_].map(&:freeze).freeze
    BARE_WEBHOOK_PREFIXES = %w[whsec_ whsec_live_ whsec_test_].map(&:freeze).freeze
    ALLOWED_ENV_KINDS = %w[generic api_key api_secret webhook_secret].map(&:freeze).freeze

    module_function

    def asset_info(symbol)
      raise ValidationError, 'Asset symbol must be a non-empty String' unless symbol.is_a?(String) && !symbol.empty?
      raise ValidationError, 'Asset symbol must be valid UTF-8' unless symbol.valid_encoding?

      normalized = symbol.upcase(:ascii)
      info = ASSETS[normalized]
      raise ValidationError, "Unsupported Paymos asset: #{symbol}" unless info

      info.dup
    end

    def network_info(code)
      raise ValidationError, 'Network code must be a non-empty String' unless code.is_a?(String) && !code.empty?
      raise ValidationError, 'Network code must be valid UTF-8' unless code.valid_encoding?

      normalized = code.upcase(:ascii)
      info = NETWORKS[normalized]
      raise ValidationError, "Unsupported Paymos network: #{code}" unless info

      info.dup
    end

    def fiat_decimals(currency)
      raise ValidationError, 'Currency code must be a non-empty String' unless currency.is_a?(String) && !currency.empty?
      raise ValidationError, 'Currency code must be valid UTF-8' unless currency.valid_encoding?

      normalized = currency.upcase(:ascii)
      decimals = FIAT_MINOR_UNITS[normalized]
      raise ValidationError, "Unsupported Paymos ISO 4217 fiat currency: #{currency}" if decimals.nil?

      decimals
    end

    def format_env_value(value, kind = 'generic')
      unless ALLOWED_ENV_KINDS.include?(kind)
        raise ValidationError, 'Unsupported environment value kind'
      end

      unwrapped = value.respond_to?(:unwrap) ? value.unwrap : value
      raise ValidationError, 'Environment value must be a non-empty String' unless unwrapped.is_a?(String) && !unwrapped.empty?
      unless [Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT].include?(unwrapped.encoding)
        raise ValidationError, 'Environment value must be UTF-8 encoded'
      end

      utf8 = unwrapped.encoding == Encoding::UTF_8 ? unwrapped : unwrapped.dup.force_encoding(Encoding::UTF_8)
      raise ValidationError, 'Environment value must be valid UTF-8' unless utf8.valid_encoding?

      if utf8.bytesize > 4_096
        raise ValidationError, 'Environment value exceeds maximum length of 4096 bytes'
      end

      unless SAFE_ENV_VALUE_RE.match?(utf8)
        raise ValidationError, 'Environment value contains disallowed characters'
      end

      case kind
      when 'api_key'
        if utf8.include?(':')
          raise ValidationError, 'API key must not contain colon characters'
        end
      when 'webhook_secret'
        lower = utf8.downcase(:ascii)
        if BARE_WEBHOOK_PREFIXES.include?(lower)
          raise ValidationError, 'Webhook secret must include secret material after prefix'
        end
        if DISALLOWED_WEBHOOK_PREFIXES.any? { |prefix| lower.start_with?(prefix) }
          raise ValidationError, 'Webhook secret must not be a Paymos API key or API secret'
        end
      end

      utf8
    end
  end
end
