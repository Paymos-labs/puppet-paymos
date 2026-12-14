# frozen_string_literal: true

require 'json'
require 'openssl'
require 'set'

module Paymos
  # Fail-closed offline X-Webhook-Signature verifier and Paymos webhook event validator.
  #
  # Header format:
  #   X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}...]
  #
  # Signed message:
  #   {t}.{raw_utf8_body}
  module Webhook
    MAX_SECRETS = 8
    MAX_HEADER_BYTES = 4_096
    MAX_V1_SIGNATURES = 16
    MAX_JSON_DEPTH = 64
    MAX_EVENT_ID_BYTES = 256
    MAX_EVENT_TYPE_BYTES = 128
    MAX_OCCURRED_AT = 4_294_967_295

    CANONICAL_TIMESTAMP_RE = /\A(?:0|[1-9]\d{0,18})\z/
    LOWERCASE_HEX_64_RE = /\A[0-9a-f]{64}\z/
    SAFE_EVENT_TYPE_RE = /\A[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\z/
    ANY_WHITESPACE_RE = /[[:space:]\u200B\uFEFF]/
    ALLOWED_UTF8_ENCODINGS = [Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT].freeze

    DANGEROUS_JSON_KEYS = Set.new(%w[__proto__ constructor prototype].map(&:freeze)).freeze
    CANONICAL_EVENT_SET = Set.new(Constants::CANONICAL_EVENT_TYPES).freeze
    DISALLOWED_SECRET_PREFIXES = %w[pk_live_ pk_test_ rk_live_ rk_test_ sk_live_ sk_test_ rs_live_ rs_test_ rs_].map(&:freeze).freeze
    BARE_SECRET_PREFIXES = %w[whsec_ whsec_live_ whsec_test_].map(&:freeze).freeze
    DUMMY_HMAC_KEY = OpenSSL::Random.random_bytes(32).freeze

    ParsedSignature = Struct.new(:timestamp, :timestamp_raw, :signatures, keyword_init: true)
    VerificationResult = Struct.new(:valid, :error_code, :timestamp, :event, keyword_init: true) do
      def valid?
        valid == true
      end
    end
    ParsedEvent = Struct.new(:event_id, :event_type, :version, :occurred_at, :data, :raw_payload, keyword_init: true)
    EventResult = Struct.new(:valid, :error_code, :event, keyword_init: true) do
      def valid?
        valid == true
      end
    end

    module_function

    def secure_compare(a, b)
      return false unless a.is_a?(String) && b.is_a?(String)

      ab = a.b
      bb = b.b
      return false unless ab.bytesize == bb.bytesize && !ab.empty?

      if OpenSSL.respond_to?(:fixed_length_secure_compare)
        OpenSSL.fixed_length_secure_compare(ab, bb)
      else
        fallback_secure_compare(ab, bb)
      end
    end

    def fallback_secure_compare(ab, bb)
      return false unless ab.is_a?(String) && bb.is_a?(String)

      a_bytes = ab.b
      b_bytes = bb.b
      return false unless a_bytes.bytesize == b_bytes.bytesize && !a_bytes.empty?

      diff = 0
      a_bytes.bytesize.times do |idx|
        diff |= a_bytes.getbyte(idx) ^ b_bytes.getbyte(idx)
      end
      diff.zero?
    end

    def validate_secrets!(secret: nil, secrets: nil)
      raw_list = []
      raw_list << secret unless secret.nil?
      if !secrets.nil?
        raise ConfigurationError, 'Webhook secrets must be an Array' unless secrets.is_a?(Array)

        raw_list.concat(secrets)
      end

      if raw_list.length > MAX_SECRETS
        raise ConfigurationError, "At most #{MAX_SECRETS} webhook signing secrets may be configured"
      end

      seen = {}
      validated = []
      raw_list.each do |entry|
        unwrapped = entry.respond_to?(:unwrap) ? entry.unwrap : entry
        normalized = validate_single_secret!(unwrapped)
        next if seen.key?(normalized)

        seen[normalized] = true
        validated << normalized.dup.freeze
      end

      validated.freeze
    end

    def validate_single_secret!(secret)
      raise ConfigurationError, 'Webhook secret must be a non-empty String' unless secret.is_a?(String) && !secret.empty?
      unless ALLOWED_UTF8_ENCODINGS.include?(secret.encoding)
        raise ConfigurationError, 'Webhook secret must be UTF-8 encoded'
      end

      utf8 = secret.encoding == Encoding::UTF_8 ? secret : secret.dup.force_encoding(Encoding::UTF_8)
      raise ConfigurationError, 'Webhook secret must be valid UTF-8' unless utf8.valid_encoding?
      raise ConfigurationError, 'Webhook secret exceeds maximum length of 4096 bytes' if utf8.bytesize > 4_096
      raise ConfigurationError, 'Webhook secret must not contain whitespace' if utf8.match?(ANY_WHITESPACE_RE)
      raise ConfigurationError, 'Webhook secret must not contain control characters' if utf8.match?(Constants::CONTROL_OR_LINE_SEP_RE)

      lower = utf8.downcase(:ascii)
      if BARE_SECRET_PREFIXES.include?(lower)
        raise ConfigurationError, 'Webhook secret must include secret material after prefix'
      end

      DISALLOWED_SECRET_PREFIXES.each do |prefix|
        if lower.start_with?(prefix)
          raise ConfigurationError, 'Webhook secret must not be a Paymos API key or API secret'
        end
      end

      utf8
    end

    def parse_signature_header(header)
      return nil unless header.is_a?(String)

      raw = header.b
      return nil if raw.empty? || raw.bytesize > MAX_HEADER_BYTES

      raw.each_byte do |byte|
        return nil if byte < 0x21 || byte >= 0x7F
      end

      ascii = raw.dup.force_encoding(Encoding::US_ASCII)
      parts = ascii.split(',', -1)
      return nil if parts.empty? || parts.length > MAX_V1_SIGNATURES + 1

      timestamp = nil
      timestamp_raw = nil
      signatures = []

      parts.each do |part|
        return nil if part.empty?
        return nil unless part.count('=') == 1

        key, value = part.split('=', 2)
        case key
        when 't'
          return nil unless timestamp.nil?
          return nil unless CANONICAL_TIMESTAMP_RE.match?(value)

          timestamp = value.to_i
          timestamp_raw = value
        when 'v1'
          return nil if signatures.length >= MAX_V1_SIGNATURES
          return nil unless LOWERCASE_HEX_64_RE.match?(value)

          signatures << value
        else
          return nil
        end
      end

      return nil if timestamp.nil? || signatures.empty?

      ParsedSignature.new(timestamp: timestamp, timestamp_raw: timestamp_raw, signatures: signatures.freeze)
    end

    def verify(signature_header, raw_body, secret: nil, secrets: nil,
               tolerance_seconds: Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS, now: nil)
      unless tolerance_seconds.is_a?(Integer) &&
             tolerance_seconds >= Constants::MIN_WEBHOOK_TOLERANCE_SECONDS &&
             tolerance_seconds <= Constants::MAX_WEBHOOK_TOLERANCE_SECONDS
        raise ConfigurationError,
              "tolerance_seconds must be an integer between #{Constants::MIN_WEBHOOK_TOLERANCE_SECONDS} and #{Constants::MAX_WEBHOOK_TOLERANCE_SECONDS}"
      end

      validated_secrets = validate_secrets!(secret: secret, secrets: secrets)
      return VerificationResult.new(valid: false, error_code: :invalid_signature) unless raw_body.is_a?(String)

      parsed = parse_signature_header(signature_header)
      return VerificationResult.new(valid: false, error_code: :invalid_signature) if parsed.nil?

      current_time = now.nil? ? Time.now.to_i : now
      unless current_time.is_a?(Integer) && current_time >= 0
        return VerificationResult.new(valid: false, error_code: :invalid_signature)
      end

      if (current_time - parsed.timestamp).abs > tolerance_seconds
        return VerificationResult.new(valid: false, error_code: :timestamp_skew, timestamp: parsed.timestamp)
      end

      signed_payload = +"#{parsed.timestamp_raw}.".b
      signed_payload << raw_body.b

      if validated_secrets.empty?
        dummy = OpenSSL::HMAC.hexdigest('SHA256', DUMMY_HMAC_KEY, signed_payload)
        parsed.signatures.each { |candidate| secure_compare(dummy, candidate) }
        return VerificationResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
      end

      matched = 0
      validated_secrets.each do |candidate_secret|
        expected = OpenSSL::HMAC.hexdigest('SHA256', candidate_secret, signed_payload)
        parsed.signatures.each do |candidate_sig|
          matched |= secure_compare(expected, candidate_sig) ? 1 : 0
        end
      end

      if matched == 1
        VerificationResult.new(valid: true, error_code: nil, timestamp: parsed.timestamp)
      else
        VerificationResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
      end
    end

    def verify!(signature_header, raw_body, secret: nil, secrets: nil,
                tolerance_seconds: Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS, now: nil)
      result = verify(
        signature_header,
        raw_body,
        secret: secret,
        secrets: secrets,
        tolerance_seconds: tolerance_seconds,
        now: now
      )
      return result if result.valid?

      if result.error_code == :timestamp_skew
        raise TimestampSkewError, 'Webhook signature timestamp is outside the allowed replay tolerance'
      end

      raise SignatureError, 'Invalid Paymos webhook signature'
    end

    def parse_event(raw_body, allow_unknown_event_types: false, max_json_depth: MAX_JSON_DEPTH)
      return EventResult.new(valid: false, error_code: :invalid_json) unless raw_body.is_a?(String)

      utf8_body = raw_body.b.force_encoding(Encoding::UTF_8)
      return EventResult.new(valid: false, error_code: :invalid_utf8) unless utf8_body.valid_encoding?
      return EventResult.new(valid: false, error_code: :invalid_json) if utf8_body.empty?

      depth_state = check_json_depth(utf8_body, max_json_depth)
      return EventResult.new(valid: false, error_code: :invalid_payload) if depth_state == :too_deep
      return EventResult.new(valid: false, error_code: :invalid_json) if depth_state == :unbalanced

      parsed = begin
        JSON.parse(utf8_body, max_nesting: max_json_depth, allow_nan: false)
      rescue JSON::NestingError
        return EventResult.new(valid: false, error_code: :invalid_payload)
      rescue JSON::ParserError
        return EventResult.new(valid: false, error_code: :invalid_json)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless parsed.is_a?(Hash)

      tree_error = validate_tree(parsed)
      return EventResult.new(valid: false, error_code: tree_error) if tree_error

      validate_envelope(parsed, utf8_body, allow_unknown_event_types: allow_unknown_event_types)
    end

    def verify_and_parse(signature_header, raw_body, secret: nil, secrets: nil,
                         tolerance_seconds: Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                         now: nil, allow_unknown_event_types: false)
      sig_res = verify(
        signature_header,
        raw_body,
        secret: secret,
        secrets: secrets,
        tolerance_seconds: tolerance_seconds,
        now: now
      )
      return sig_res unless sig_res.valid?

      evt_res = parse_event(raw_body, allow_unknown_event_types: allow_unknown_event_types)
      return VerificationResult.new(valid: false, error_code: evt_res.error_code, timestamp: sig_res.timestamp) unless evt_res.valid?

      VerificationResult.new(valid: true, error_code: nil, timestamp: sig_res.timestamp, event: evt_res.event)
    end

    def check_json_depth(utf8_body, max_depth)
      in_string = false
      escaped = false
      depth = 0

      utf8_body.each_byte do |byte|
        if in_string
          if escaped
            escaped = false
          elsif byte == 0x5C
            escaped = true
          elsif byte == 0x22
            in_string = false
          end
        else
          case byte
          when 0x22
            in_string = true
          when 0x7B, 0x5B
            depth += 1
            return :too_deep if depth > max_depth
          when 0x7D, 0x5D
            depth -= 1
            return :unbalanced if depth.negative?
          end
        end
      end

      :ok
    end

    def validate_tree(root)
      stack = [root]
      until stack.empty?
        node = stack.pop
        case node
        when Hash
          node.each do |key, val|
            return :invalid_payload unless key.is_a?(String)
            return :invalid_utf8 unless key.valid_encoding?
            return :invalid_payload if DANGEROUS_JSON_KEYS.include?(key) || key.include?("\x00")

            if val.is_a?(String)
              return :invalid_utf8 unless val.valid_encoding?
            elsif val.is_a?(Hash) || val.is_a?(Array)
              stack << val
            end
          end
        when Array
          node.each do |item|
            if item.is_a?(String)
              return :invalid_utf8 unless item.valid_encoding?
            elsif item.is_a?(Hash) || item.is_a?(Array)
              stack << item
            end
          end
        end
      end
      nil
    end

    def validate_envelope(parsed, utf8_body, allow_unknown_event_types: false)
      event_id = parsed['event_id']
      event_type = parsed['event_type']
      version = parsed['version']
      occurred_at = parsed['occurred_at']
      data = parsed['data']

      valid_id = event_id.is_a?(String) &&
                 event_id.valid_encoding? &&
                 !event_id.empty? &&
                 event_id.bytesize <= MAX_EVENT_ID_BYTES &&
                 !event_id.match?(ANY_WHITESPACE_RE) &&
                 !event_id.match?(Constants::CONTROL_OR_LINE_SEP_RE)
      return EventResult.new(valid: false, error_code: :invalid_payload) unless valid_id

      valid_type = event_type.is_a?(String) &&
                   event_type.valid_encoding? &&
                   !event_type.empty? &&
                   event_type.bytesize <= MAX_EVENT_TYPE_BYTES &&
                   SAFE_EVENT_TYPE_RE.match?(event_type)
      return EventResult.new(valid: false, error_code: :invalid_payload) unless valid_type

      if !allow_unknown_event_types && !CANONICAL_EVENT_SET.include?(event_type)
        return EventResult.new(valid: false, error_code: :unsupported_event_type)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless version.is_a?(Integer) && version.positive?

      unless occurred_at.is_a?(Integer) && occurred_at >= 0 && occurred_at <= MAX_OCCURRED_AT
        return EventResult.new(valid: false, error_code: :invalid_payload)
      end

      return EventResult.new(valid: false, error_code: :invalid_payload) unless data.is_a?(Hash)

      EventResult.new(
        valid: true,
        error_code: nil,
        event: ParsedEvent.new(
          event_id: event_id,
          event_type: event_type,
          version: version,
          occurred_at: occurred_at,
          data: data,
          raw_payload: utf8_body
        )
      )
    end
  end
end
