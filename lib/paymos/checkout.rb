# frozen_string_literal: true

module Paymos
  # Strict builder for Paymos Hosted Checkout URLs.
  module Checkout
    INVOICE_ID_RE = /\A[A-Za-z0-9_-]{1,128}\z/
    ALLOWED_UTF8_ENCODINGS = [Encoding::UTF_8, Encoding::US_ASCII, Encoding::ASCII_8BIT].freeze

    module_function

    def checkout_url(invoice_id)
      unless invoice_id.is_a?(String) &&
             ALLOWED_UTF8_ENCODINGS.include?(invoice_id.encoding) &&
             invoice_id.valid_encoding? &&
             INVOICE_ID_RE.match?(invoice_id)
        raise ValidationError, 'Invalid invoice_id: expected 1-128 ASCII letters, digits, underscores, or hyphens'
      end

      utf8 = invoice_id.encoding == Encoding::UTF_8 ? invoice_id : invoice_id.dup.force_encoding(Encoding::UTF_8)
      "#{Constants::CHECKOUT_BASE_URL}#{utf8}"
    end
  end
end
