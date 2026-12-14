# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Signer)

# Generates canonical Paymos Merchant API HMAC-SHA256 request authentication headers.
Puppet::Functions.create_function(:'paymos::sign_request') do
  # @param api_key Paymos API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, or `rk_test_*`).
  # @param api_secret Paymos API secret (`sk_live_*` or `sk_test_*`).
  # @param timestamp Unix timestamp in seconds (Integer or canonical decimal String).
  # @param method HTTP request method (for example `GET` or `POST`).
  # @param path Request path starting with `/` (for example `/v1/invoices`).
  # @param query Optional query string starting with `?` or Hash of query filters.
  # @param body Optional exact UTF-8 request body string (empty string for body-less requests).
  # @return [Hash[String[1], String[1]]] Hash with `Authorization` and `X-Request-Timestamp` headers.
  dispatch :sign_request do
    param 'Variant[String[1], Sensitive[String[1]]]', :api_key
    param 'Variant[String[1], Sensitive[String[1]]]', :api_secret
    param 'Variant[Integer[0], String[1]]', :timestamp
    param 'String[1]', :method
    param 'String[1]', :path
    optional_param 'Variant[String, Hash, Undef]', :query
    optional_param 'Variant[String, Undef]', :body
    return_type 'Hash[String[1], String[1]]'
  end

  def sign_request(api_key, api_secret, timestamp, method, path, query = '', body = '')
    Paymos::Signer.headers(api_key, api_secret, timestamp, method, path, query || '', body || '')
  end
end
