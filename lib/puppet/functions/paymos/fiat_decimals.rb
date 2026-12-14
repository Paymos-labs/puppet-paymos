# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Constants)

# Returns the exact ISO 4217 minor-unit decimal precision for a supported Paymos fiat currency.
Puppet::Functions.create_function(:'paymos::fiat_decimals') do
  # @param currency 3-letter ISO 4217 fiat currency code supported by Paymos (45 currencies).
  # @return [Integer[0, 3]] Minor-unit decimals (`0` for JPY/KRW/VND/CLP, `3` for BHD/KWD, `2` for remaining 39).
  dispatch :fiat_decimals do
    param 'String[1]', :currency
    return_type 'Integer[0, 3]'
  end

  def fiat_decimals(currency)
    Paymos::Constants.fiat_decimals(currency)
  end
end
