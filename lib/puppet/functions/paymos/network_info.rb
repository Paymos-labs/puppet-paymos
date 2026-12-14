# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Constants)

# Returns canonical deposit/withdrawal metadata for one of the 13 supported Paymos mainnet networks.
Puppet::Functions.create_function(:'paymos::network_info') do
  # @param network Network code (one of the 13 Paymos mainnet deposit networks).
  # @return [Hash[String[1], Variant[String[1], Boolean]]] Metadata hash with `code`, `name`, `deposits`, `withdrawals`, and `address_family`.
  dispatch :network_info do
    param 'String[1]', :network
    return_type 'Hash[String[1], Variant[String[1], Boolean]]'
  end

  def network_info(network)
    Paymos::Constants.network_info(network)
  end
end
