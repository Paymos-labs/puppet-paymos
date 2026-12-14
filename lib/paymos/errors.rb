# frozen_string_literal: true

require 'json'

module Paymos
  # Base error class for the Paymos Puppet module library.
  class Error < StandardError; end

  class ConfigurationError < Error; end
  class ValidationError < Error; end
  class SignatureError < Error; end
  class TimestampSkewError < SignatureError; end
  class RedirectError < Error; end
  class NetworkError < Error; end

  # Structured HTTP error raised for non-2xx responses from the Paymos Merchant API.
  # Never interpolates API credentials or raw untrusted response bodies into exception messages.
  class ApiError < Error
    MAX_DETAIL_CHARS = 512

    attr_reader :status, :problem

    def initialize(status, body = '', headers = {})
      @status = Integer(status)
      @headers = headers.to_h.transform_keys { |k| k.to_s.downcase }
      @problem = parse_problem(body.to_s)
      super("Paymos API HTTP #{@status}: #{detail}")
    end

    def code
      return '' unless @problem.is_a?(Hash)

      @problem['code'].to_s
    end

    def title
      return '' unless @problem.is_a?(Hash)

      @problem['title'].to_s
    end

    def field
      return nil unless @problem.is_a?(Hash)

      @problem['field']
    end

    def errors
      return [] unless @problem.is_a?(Hash) && @problem['errors'].is_a?(Array)

      @problem['errors']
    end

    def detail
      raw = if @problem.is_a?(Hash)
              if @problem['detail'].is_a?(String) && !@problem['detail'].empty?
                @problem['detail']
              elsif @problem['title'].is_a?(String) && !@problem['title'].empty?
                @problem['title']
              elsif @problem['code'].is_a?(String) && !@problem['code'].empty?
                @problem['code']
              end
            end
      sanitize_detail(raw)
    end

    def retry_after
      @headers['retry-after']
    end

    private

    def sanitize_detail(value)
      return 'request failed' unless value.is_a?(String) && !value.empty?

      utf8 = value.dup.force_encoding(Encoding::UTF_8)
      utf8 = utf8.scrub('?') unless utf8.valid_encoding?
      cleaned = utf8.gsub(Constants::CONTROL_OR_LINE_SEP_RE, ' ').strip
      return 'request failed' if cleaned.empty?

      cleaned.length > MAX_DETAIL_CHARS ? cleaned[0, MAX_DETAIL_CHARS] : cleaned
    end

    def parse_problem(raw_body)
      return nil if raw_body.empty?

      parsed = JSON.parse(raw_body)
      return nil unless parsed.is_a?(Hash)
      return nil unless parsed['status'].is_a?(Integer) && parsed['status'] == @status
      return nil unless parsed['title'].is_a?(String) && parsed['detail'].is_a?(String) && parsed['code'].is_a?(String)

      parsed
    rescue JSON::ParserError
      nil
    end
  end

  class ApiValidationError < ApiError; end
  class AuthenticationError < ApiError; end
  class PermissionError < AuthenticationError; end
  class NotFoundError < ApiError; end
  class ConflictError < ApiError; end
  class GoneError < ApiError; end
  class RateLimitError < ApiError; end
  class ServerError < ApiError; end
  class UnavailableError < ServerError; end

  HTTP_ERROR_MAP = {
    400 => ApiValidationError,
    401 => AuthenticationError,
    403 => PermissionError,
    404 => NotFoundError,
    409 => ConflictError,
    410 => GoneError,
    429 => RateLimitError,
    503 => UnavailableError
  }.freeze

  def self.api_error(status, body = '', headers = {})
    code = Integer(status)
    klass = HTTP_ERROR_MAP.fetch(code, code >= 500 ? ServerError : ApiError)
    klass.new(code, body, headers)
  end
end
