# frozen_string_literal: true

require 'json'
require 'net/http'
require 'openssl'
require 'uri'
require 'zlib'

module Paymos
  # HTTPS-only Paymos Merchant API client built purely on Ruby stdlib Net::HTTP.
  #
  # Enforces TLS 1.2+, OpenSSL::SSL::VERIFY_PEER, identity encoding (blocking compressed
  # payload amplification), bounded 4 MiB responses, zero retries on Net::HTTP, zero redirects
  # (preventing credential leakage across hops), and canonical HMAC-SHA256 request signing.
  class Client
    Response = Struct.new(:status, :body, :headers, keyword_init: true)

    MAX_RESPONSE_BYTES = 4 * 1024 * 1024

    HTTP_METHOD_CLASSES = {
      'GET' => Net::HTTP::Get,
      'POST' => Net::HTTP::Post,
      'PUT' => Net::HTTP::Put,
      'PATCH' => Net::HTTP::Patch,
      'DELETE' => Net::HTTP::Delete,
      'HEAD' => Net::HTTP::Head,
      'OPTIONS' => Net::HTTP::Options
    }.freeze

    ORIGIN_RE = /\Ahttps:\/\/([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)(?::([1-9][0-9]{0,4}))?\/?\z/
    ALLOWED_UTF8_ENCODINGS = [Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT].freeze

    attr_reader :base_url, :timeout

    def initialize(api_key: nil, api_secret: nil, base_url: Constants::API_BASE_URL,
                   timeout: 30, transport: nil, clock: nil)
      @base_url = self.class.validate_base_url!(base_url)
      unless timeout.is_a?(Numeric) && timeout.positive? && timeout <= 300
        raise ConfigurationError, 'timeout must be a positive number up to 300 seconds'
      end

      if api_key.nil? ^ api_secret.nil?
        raise ConfigurationError, 'api_key and api_secret must be provided together'
      end

      @api_key = api_key.nil? ? nil : Signer.validate_api_key!(api_key)
      @api_secret = api_secret.nil? ? nil : Signer.validate_api_secret!(api_secret)
      @timeout = timeout
      @transport = transport || method(:default_transport)
      @clock = clock || -> { Time.now.to_i }
    end

    def inspect
      "#<Paymos::Client base_url=#{@base_url.inspect} authenticated=#{!@api_key.nil?}>"
    end
    alias to_s inspect

    def self.validate_base_url!(base_url)
      raise ConfigurationError, 'base_url must be a non-empty String' unless base_url.is_a?(String) && !base_url.empty?
      unless ALLOWED_UTF8_ENCODINGS.include?(base_url.encoding)
        raise ConfigurationError, 'base_url must be UTF-8 encoded'
      end

      utf8 = base_url.encoding == Encoding::UTF_8 ? base_url : base_url.dup.force_encoding(Encoding::UTF_8)
      raise ConfigurationError, 'base_url must be valid UTF-8' unless utf8.valid_encoding?

      match = ORIGIN_RE.match(utf8)
      unless match
        raise ConfigurationError, 'base_url must be an https:// origin with a valid DNS hostname and optional port 1-65535'
      end

      host = match[1]
      port_str = match[2]
      if host.bytesize > 253
        raise ConfigurationError, 'base_url hostname exceeds 253 characters'
      end
      if port_str && !port_str.to_i.between?(1, 65_535)
        raise ConfigurationError, 'base_url port must be between 1 and 65535'
      end

      uri = URI.parse(utf8)
      unless uri.is_a?(URI::HTTPS) && uri.scheme == 'https' && uri.userinfo.nil? && uri.query.nil? && uri.fragment.nil?
        raise ConfigurationError, 'base_url must be a valid https:// origin without credentials, path, query, or fragment'
      end

      utf8.delete_suffix('/')
    rescue URI::InvalidURIError
      raise ConfigurationError, 'base_url is not a valid HTTPS URL'
    end

    def system_time
      request('GET', '/v1/time', require_auth: false)
    end

    def create_invoice(project_id:, amount:, currency:, external_order_id:,
                       network: nil, customer_fee_percent: nil, client_id: nil, products: nil)
      validate_required_strings!(
        project_id: project_id,
        amount: amount,
        currency: currency,
        external_order_id: external_order_id
      )
      validate_optional_string!(:network, network) unless network.nil?
      validate_optional_string!(:client_id, client_id) unless client_id.nil?

      if !customer_fee_percent.nil? && !(customer_fee_percent.is_a?(Integer) && customer_fee_percent.between?(0, 100))
        raise ValidationError, 'customer_fee_percent must be an integer between 0 and 100'
      end

      payload = {
        'project_id' => project_id,
        'amount' => amount,
        'currency' => currency,
        'external_order_id' => external_order_id
      }
      payload['network'] = network unless network.nil?
      payload['customer_fee_percent'] = customer_fee_percent unless customer_fee_percent.nil?
      payload['client_id'] = client_id unless client_id.nil?
      payload['products'] = serialize_products(products) unless products.nil?

      request('POST', '/v1/invoices', payload: payload, require_auth: true)
    end

    def get_invoice(invoice_id)
      segment = Signer.path_segment(invoice_id)
      request('GET', "/v1/invoices/#{segment}", require_auth: true)
    end

    def list_invoices(limit: nil, cursor: nil, status: nil, external_order_id: nil,
                      project_id: nil, created_from: nil, created_to: nil)
      if !limit.nil? && !(limit.is_a?(Integer) && limit.between?(1, 100))
        raise ValidationError, 'limit must be an integer between 1 and 100'
      end
      if !created_from.nil? && !(created_from.is_a?(Integer) && created_from >= 0)
        raise ValidationError, 'created_from must be a non-negative Unix timestamp'
      end
      if !created_to.nil? && !(created_to.is_a?(Integer) && created_to >= 0)
        raise ValidationError, 'created_to must be a non-negative Unix timestamp'
      end
      if created_from && created_to && created_from >= created_to
        raise ValidationError, 'created_to must be later than created_from'
      end

      filters = {
        limit: limit,
        cursor: cursor,
        status: status,
        external_order_id: external_order_id,
        project_id: project_id,
        created_from: created_from,
        created_to: created_to
      }.compact

      query = filters.empty? ? '' : Signer.encode_query(filters)
      request('GET', '/v1/invoices', query: query, require_auth: true)
    end

    def cancel_invoice(invoice_id, reason: nil)
      segment = Signer.path_segment(invoice_id)
      payload = if reason.nil?
                  nil
                else
                  clean_reason = Signer.ensure_utf8!(reason, 'Cancellation reason')
                  unless !clean_reason.strip.empty? && clean_reason.length <= 500
                    raise ValidationError, 'Cancellation reason must be 1 to 500 non-blank characters'
                  end
                  if clean_reason.match?(Constants::CONTROL_OR_LINE_SEP_RE)
                    raise ValidationError, 'Cancellation reason must not contain control characters'
                  end

                  { 'reason' => clean_reason }
                end

      request('POST', "/v1/invoices/#{segment}/cancel", payload: payload, require_auth: true)
    end

    def get_balances
      request('GET', '/v1/balances', require_auth: true)
    end

    def request(method, path, payload: nil, query: '', require_auth: true)
      upper_method = Signer.validate_method!(method)
      unless HTTP_METHOD_CLASSES.key?(upper_method)
        raise ValidationError, "Unsupported HTTP method: #{upper_method}"
      end

      clean_path = Signer.validate_path!(path)
      clean_query = Signer.normalize_query!(query)
      body = payload.nil? ? '' : JSON.generate(payload)

      if require_auth && (@api_key.nil? || @api_secret.nil?)
        raise ConfigurationError, 'api_key and api_secret are required for authenticated Paymos API requests'
      end

      headers = {
        'Accept' => 'application/json',
        'Accept-Encoding' => 'identity',
        'User-Agent' => "paymos-puppet/#{Constants::VERSION}"
      }
      headers['Content-Type'] = 'application/json' unless body.empty?

      if !@api_key.nil? && !@api_secret.nil?
        ts = @clock.call.to_i.to_s
        auth_headers = Signer.headers(@api_key, @api_secret, ts, upper_method, clean_path, clean_query, body)
        headers.merge!(auth_headers)
      end

      url = "#{@base_url}#{clean_path}#{clean_query}"
      response = begin
        @transport.call(upper_method, url, headers, body.empty? ? nil : body, @timeout)
      rescue Paymos::Error
        raise
      rescue OpenSSL::SSL::SSLError
        raise NetworkError, 'TLS verification failed while connecting to Paymos API'
      rescue Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Zlib::Error,
             IOError, SystemCallError, Timeout::Error, SocketError => e
        raise NetworkError, "Network error communicating with Paymos API (#{e.class.name})"
      end

      unless response.respond_to?(:status) && response.respond_to?(:body) && response.respond_to?(:headers)
        raise NetworkError, 'Transport returned an invalid response object'
      end

      resp_headers = response.headers.to_h
      content_len_pair = resp_headers.find { |k, _v| k.to_s.casecmp?('content-length') }
      if content_len_pair
        len_str = content_len_pair.last.to_s
        if len_str.match?(/\A\d+\z/) && len_str.to_i > MAX_RESPONSE_BYTES
          raise NetworkError, "Paymos API response exceeds maximum allowed size of #{MAX_RESPONSE_BYTES} bytes"
        end
      end

      raw_body = response.body.to_s
      if raw_body.bytesize > MAX_RESPONSE_BYTES
        raise NetworkError, "Paymos API response exceeds maximum allowed size of #{MAX_RESPONSE_BYTES} bytes"
      end

      status = Integer(response.status)
      if (300..399).cover?(status)
        raise RedirectError, "Paymos API returned HTTP #{status} redirect; redirects are disabled to protect credentials"
      end

      unless (200..299).cover?(status)
        raise Paymos.api_error(status, raw_body, resp_headers)
      end

      raise Error, 'Paymos API returned an empty response body' if raw_body.empty?

      JSON.parse(raw_body)
    rescue JSON::ParserError
      raise Error, 'Paymos API returned invalid JSON'
    end

    private

    def default_transport(method, url, headers, body, timeout)
      req_class = HTTP_METHOD_CLASSES[method]
      raise ValidationError, "Unsupported HTTP method: #{method}" unless req_class

      uri = URI.parse(url)
      raise ConfigurationError, 'Refusing non-HTTPS transport URL' unless uri.is_a?(URI::HTTPS)

      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = true
      http.verify_mode = OpenSSL::SSL::VERIFY_PEER
      http.min_version = OpenSSL::SSL::TLS1_2_VERSION
      http.open_timeout = timeout
      http.read_timeout = timeout
      http.write_timeout = timeout if http.respond_to?(:write_timeout=)
      http.max_retries = 0 if http.respond_to?(:max_retries=)

      req = req_class.new(uri.request_uri)
      headers.each { |key, value| req[key] = value }
      req.body = body unless body.nil?

      status = nil
      resp_headers = {}
      body_buf = +''.b

      http.start do |conn|
        conn.request(req) do |res|
          status = res.code.to_i
          resp_headers = res.to_hash.transform_values(&:first)
          content_len = res['content-length']
          if content_len && content_len.match?(/\A\d+\z/) && content_len.to_i > MAX_RESPONSE_BYTES
            raise NetworkError, "Paymos API response exceeds maximum allowed size of #{MAX_RESPONSE_BYTES} bytes"
          end

          res.read_body do |chunk|
            next if chunk.nil? || chunk.empty?

            if body_buf.bytesize + chunk.bytesize > MAX_RESPONSE_BYTES
              raise NetworkError, "Paymos API response exceeds maximum allowed size of #{MAX_RESPONSE_BYTES} bytes"
            end

            body_buf << chunk.b
          end
        end
      end

      Response.new(status: status, body: body_buf, headers: resp_headers)
    end

    def validate_required_strings!(**fields)
      fields.each do |name, value|
        utf8 = Signer.ensure_utf8!(value, name.to_s)
        raise ValidationError, "#{name} must be a non-empty String" if utf8.strip.empty?
        if utf8.match?(Constants::CONTROL_OR_LINE_SEP_RE)
          raise ValidationError, "#{name} must not contain control characters"
        end
      end
    end

    def validate_optional_string!(name, value)
      utf8 = Signer.ensure_utf8!(value, name.to_s)
      raise ValidationError, "#{name} must be a non-empty String" if utf8.strip.empty?
      if utf8.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        raise ValidationError, "#{name} must not contain control characters"
      end
    end

    def serialize_products(products)
      raise ValidationError, 'products must be an Array' unless products.is_a?(Array)
      raise ValidationError, 'products must contain between 1 and 50 items' unless products.length.between?(1, 50)

      products.map do |item|
        raise ValidationError, 'Each product item must be a Hash' unless item.is_a?(Hash)

        normalized = item.transform_keys(&:to_s)
        normalized.delete('description') if normalized.key?('description') && normalized['description'].nil?
        normalized
      end
    end
  end
end
