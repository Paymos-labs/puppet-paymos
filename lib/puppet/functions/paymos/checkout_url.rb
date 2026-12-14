# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Checkout)

# Builds a validated Paymos Hosted Checkout URL from an invoice identifier.
Puppet::Functions.create_function(:'paymos::checkout_url') do
  # @param invoice_id Paymos invoice identifier matching `^[A-Za-z0-9_-]{1,128}$`.
  # @return [String[1]] Hosted checkout URL (`https://checkout.paymos.io/invoice/{id}`).
  dispatch :checkout_url do
    param 'String[1]', :invoice_id
    return_type 'String[1]'
  end

  def checkout_url(invoice_id)
    Paymos::Checkout.checkout_url(invoice_id)
  end
end
