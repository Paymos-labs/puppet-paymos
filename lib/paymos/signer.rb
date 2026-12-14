# frozen_string_literal: true

require 'base64'
require 'openssl'

module Paymos
  # Canonical Paymos Merchant API HMAC-SHA256 request signer (pure Ruby stdlib).
  #
  # Wire format:
  #   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
  #   X-Request-Timestamp: {unix_seconds}
  #
  # Canonical string:
  #   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
  #
  # Empty bodies hash to the empty string "" (never sha256("")).
  module Signer
    CANONICAL_TIMESTAMP_RE = /\A(?:0|[1-9]\d{0,18})\z/
    HTTP_METHOD_RE = /\A[A-Za-z]{3,16}\z/
    DISALLOWED_TOKEN_RE = /[\u0000-\u0020\u007F-\u009F\u2028\u2029]/
    ALLOWED_UTF8_ENCODINGS = [Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT].freeze

    module_function

    def ensure_utf8!(value, label, error_class: ValidationError)
      raise error_class, "#{label} must be a String" unless value.is_a?(String)
      unless ALLOWED_UTF8_ENCODINGS.include?(value.encoding)
        raise error_class, "#{label} must be UTF-8 encoded"
      end

      utf8 = value.encoding == Encoding::UTF_8 ? value : value.dup.force_encoding(Encoding::UTF_8)
      raise error_class, "#{label} must be valid UTF-8" unless utf8.valid_encoding?

      utf8
    end

    def validate_timestamp!(timestamp)
      ts = if timestamp.is_a?(Integer)
             raise ValidationError, 'Timestamp must be a non-negative integer' if timestamp.negative?

             timestamp.to_s
           elsif timestamp.is_a?(String)
             ensure_utf8!(timestamp, 'Timestamp')
           else
             raise ValidationError, 'Timestamp must be an Integer or canonical decimal String'
           end

      unless CANONICAL_TIMESTAMP_RE.match?(ts)
        raise ValidationError, 'Timestamp must be canonical Unix seconds digits without sign, whitespace, or control characters'
      end

      ts
    end

    def validate_method!(method)
      raise ValidationError, 'HTTP method must be a non-empty String' unless method.is_a?(String) && !method.empty?

      utf8 = ensure_utf8!(method, 'HTTP method')
      raise ValidationError, 'HTTP method must contain only ASCII letters' unless HTTP_METHOD_RE.match?(utf8)

      utf8.upcase(:ascii)
    end

    def validate_path!(path)
      raise ValidationError, 'Request path must be a non-empty String' unless path.is_a?(String) && !path.empty?

      utf8 = ensure_utf8!(path, 'Request path')
      unless utf8.start_with?('/')
        raise ValidationError, 'Request path must start with /'
      end
      if utf8.match?(DISALLOWED_TOKEN_RE) || utf8.include?('?') || utf8.include?('#')
        raise ValidationError, 'Request path must not contain whitespace, control characters, query, or fragment'
      end

      utf8
    end

    def normalize_query!(query)
      return '' if query.nil? || query == ''
      return encode_query(query) if query.is_a?(Hash)

      raise ValidationError, 'Request query must be a String or Hash' unless query.is_a?(String)

      utf8 = ensure_utf8!(query, 'Request query')
      unless utf8.start_with?('?')
        raise ValidationError, 'Non-empty request query string must start with ?'
      end
      if utf8.match?(DISALLOWED_TOKEN_RE) || utf8.include?('#')
        raise ValidationError, 'Request query must not contain whitespace, control characters, or fragment'
      end

      utf8
    end

    def validate_api_key!(api_key)
      unwrapped = api_key.respond_to?(:unwrap) ? api_key.unwrap : api_key
      raise ConfigurationError, 'API key must be a non-empty String' unless unwrapped.is_a?(String) && !unwrapped.empty?

      utf8 = ensure_utf8!(unwrapped, 'API key', error_class: ConfigurationError)
      if utf8.match?(DISALLOWED_TOKEN_RE) || utf8.include?(':')
        raise ConfigurationError, 'API key contains disallowed whitespace, colon, or control characters'
      end

      utf8
    end

    def validate_api_secret!(api_secret)
      unwrapped = api_secret.respond_to?(:unwrap) ? api_secret.unwrap : api_secret
      raise ConfigurationError, 'API secret must be a non-empty String' unless unwrapped.is_a?(String) && !unwrapped.empty?

      utf8 = ensure_utf8!(unwrapped, 'API secret', error_class: ConfigurationError)
      if utf8.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ConfigurationError, 'API secret must not contain control characters or line separators'
      end

      utf8
    end

    def body_sha256(body)
      return '' if body.nil?
      raise ValidationError, 'Request body must be a String or nil' unless body.is_a?(String)

      utf8 = ensure_utf8!(body, 'Request body')
      raw = utf8.b
      return '' if raw.empty?

      OpenSSL::Digest::SHA256.hexdigest(raw)
    end

    def string_to_sign(timestamp, method, path, query = '', body = '')
      ts = validate_timestamp!(timestamp)
      upper_method = validate_method!(method)
      clean_path = validate_path!(path)
      clean_query = normalize_query!(query)
      digest = body_sha256(body)

      "#{ts}\n#{upper_method}\n#{clean_path}\n#{clean_query}\n#{digest}"
    end

    def sign(api_secret, canonical_string)
      secret = validate_api_secret!(api_secret)
      canonical = ensure_utf8!(canonical_string, 'Canonical string')

      Base64.strict_encode64(OpenSSL::HMAC.digest('SHA256', secret, canonical))
    end

    def authorization(api_key, api_secret, timestamp, method, path, query = '', body = '')
      key = validate_api_key!(api_key)
      canonical = string_to_sign(timestamp, method, path, query, body)
      signature = sign(api_secret, canonical)
      "#{Constants::AUTHORIZATION_SCHEME} #{key}:#{signature}"
    end

    def headers(api_key, api_secret, timestamp, method, path, query = '', body = '')
      ts = validate_timestamp!(timestamp)
      {
        'Authorization' => authorization(api_key, api_secret, ts, method, path, query, body),
        Constants::REQUEST_TIMESTAMP_HEADER => ts
      }
    end

    def encode_query(params)
      raise ValidationError, 'Query parameters must be a Hash' unless params.is_a?(Hash)

      grouped = {}
      params.each do |key, raw|
        next if raw.nil?

        unless key.is_a?(String) || key.is_a?(Symbol)
          raise ValidationError, 'Query parameter key must be a String or Symbol'
        end

        key_str = ensure_utf8!(key.to_s, 'Query parameter key')
        raise ValidationError, 'Query parameter key cannot be empty' if key_str.empty?
        if key_str.match?(Constants::CONTROL_OR_LINE_SEP_RE)
          raise ValidationError, 'Query parameter key contains disallowed control characters'
        end

        values = raw.is_a?(Array) ? raw : [raw]
        raise ValidationError, "Query filter cannot be empty: #{key_str}" if values.empty?

        normalized_values = values.map do |value|
          val_str = if value.is_a?(Integer)
                      value.to_s
                    elsif value.is_a?(String)
                      ensure_utf8!(value, "Query parameter value for #{key_str}")
                    else
                      raise ValidationError, "Invalid query parameter value for #{key_str}"
                    end

          raise ValidationError, "Query parameter value cannot be empty for #{key_str}" if val_str.empty?
          if val_str.match?(Constants::CONTROL_OR_LINE_SEP_RE)
            raise ValidationError, "Query parameter value contains disallowed control characters for #{key_str}"
          end

          val_str
        end

        grouped[key_str] ||= []
        grouped[key_str].concat(normalized_values)
      end

      parts = grouped.keys.sort.flat_map do |key_str|
        encoded_key = percent_encode(key_str)
        grouped[key_str].sort.map do |val_str|
          "#{encoded_key}=#{percent_encode(val_str)}"
        end
      end

      parts.empty? ? '' : "?#{parts.join('&')}"
    end

    def path_segment(value)
      raise ValidationError, 'Path segment must be a non-empty String' unless value.is_a?(String) && !value.empty?

      utf8 = ensure_utf8!(value, 'Path segment')
      if utf8 == '.' || utf8 == '..'
        raise ValidationError, 'Path segment must not be . or ..'
      end
      if utf8.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ValidationError, 'Path segment must not contain control characters'
      end

      percent_encode(utf8)
    end

    def percent_encode(value)
      utf8 = ensure_utf8!(value.to_s, 'Encoded value')
      utf8.bytes.map do |byte|
        char = byte.chr
        char.match?(/\A[A-Za-z0-9._~-]\z/) ? char : format('%%%02X', byte)
      end.join
    end
  end
end
