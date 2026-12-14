# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Constants)

# Returns canonical metadata for one of the 5 supported Paymos crypto assets.
Puppet::Functions.create_function(:'paymos::asset_info') do
  # @param asset Asset symbol (`USDT`, `USDC`, `USD1`, `DAI`, or gold-backed `XAUT`).
  # @return [Hash[String[1], Variant[String[1], Integer]]] Metadata hash with `symbol`, `name`, `category`, and `decimals`.
  dispatch :asset_info do
    param 'String[1]', :asset
    return_type 'Hash[String[1], Variant[String[1], Integer]]'
  end

  def asset_info(asset)
    Paymos::Constants.asset_info(asset)
  end
end
