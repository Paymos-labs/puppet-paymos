# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Webhook)

# Verifies a Paymos X-Webhook-Signature header offline against a raw UTF-8 request body.
Puppet::Functions.create_function(:'paymos::verify_webhook') do
  # @param signature_header Raw `X-Webhook-Signature` header value (`t=...,v1=...`).
  # @param raw_body Exact raw UTF-8 webhook payload bytes.
  # @param secret_or_secrets Single webhook secret (`whsec_*`) or Array of up to 8 rotating secrets.
  # @param tolerance_seconds Maximum allowed timestamp skew in seconds (default `300`).
  # @param now Optional Unix timestamp override for deterministic verification.
  # @return [Boolean] `true` when the signature and timestamp are valid, otherwise `false`.
  dispatch :verify_webhook do
    param 'String', :signature_header
    param 'String', :raw_body
    param 'Variant[String[1], Sensitive[String[1]], Array[Variant[String[1], Sensitive[String[1]]], 1, 8]]', :secret_or_secrets
    optional_param 'Integer[0, 86400]', :tolerance_seconds
    optional_param 'Optional[Integer[0]]', :now
    return_type 'Boolean'
  end

  def verify_webhook(signature_header, raw_body, secret_or_secrets,
                     tolerance_seconds = Paymos::Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                     now = nil)
    result = if secret_or_secrets.is_a?(Array)
               Paymos::Webhook.verify(
                 signature_header,
                 raw_body,
                 secrets: secret_or_secrets,
                 tolerance_seconds: tolerance_seconds,
                 now: now
               )
             else
               Paymos::Webhook.verify(
                 signature_header,
                 raw_body,
                 secret: secret_or_secrets,
                 tolerance_seconds: tolerance_seconds,
                 now: now
               )
             end
    result.valid?
  end
end
