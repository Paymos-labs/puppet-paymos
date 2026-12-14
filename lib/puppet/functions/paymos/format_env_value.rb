# frozen_string_literal: true

require_relative '../../../paymos' unless defined?(Paymos::Constants)

# Validates and formats a value for safe single-line rendering in Paymos environment files.
Puppet::Functions.create_function(:'paymos::format_env_value') do
  # @param value String or Sensitive[String] environment variable value to validate.
  # @param kind Optional semantic validation kind (`generic`, `api_key`, `api_secret`, or `webhook_secret`).
  # @return [String[1]] Validated value guaranteed free of CR/LF/NUL, quotes, backticks, whitespace, and shell metacharacters.
  dispatch :format_env_value do
    param 'Variant[String, Sensitive[String]]', :value
    optional_param "Enum['generic', 'api_key', 'api_secret', 'webhook_secret']", :kind
    return_type 'String[1]'
  end

  def format_env_value(value, kind = 'generic')
    Paymos::Constants.format_env_value(value, kind)
  end
end
