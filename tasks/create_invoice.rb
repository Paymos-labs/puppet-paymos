#!/usr/bin/env ruby
# frozen_string_literal: true

require 'json'

def load_paymos_lib(install_dir = nil)
  return if defined?(Paymos::Client)

  if install_dir.is_a?(String) && !install_dir.empty?
    staged = File.join(install_dir, 'paymos', 'lib', 'paymos.rb')
    if File.file?(staged)
      require staged
      return
    end
  end

  local_lib = File.expand_path('../lib/paymos.rb', __dir__)
  require local_lib if File.file?(local_lib)
end

def run_task(params, transport: nil, clock: nil)
  load_paymos_lib(params.is_a?(Hash) ? params['_installdir'] : nil)
  raise Paymos::ValidationError, 'Task input must be a JSON object' unless params.is_a?(Hash)

  base_url = params['base_url'].nil? ? Paymos::Constants::API_BASE_URL : params['base_url']
  timeout = params['timeout'].nil? ? 30 : params['timeout']
  client = Paymos::Client.new(
    api_key: params['api_key'],
    api_secret: params['api_secret'],
    base_url: base_url,
    timeout: timeout,
    transport: transport,
    clock: clock
  )

  invoice = client.create_invoice(
    project_id: params['project_id'],
    amount: params['amount'],
    currency: params['currency'],
    external_order_id: params['external_order_id'],
    network: params['network'],
    customer_fee_percent: params['customer_fee_percent'],
    client_id: params['client_id']
  )

  result = { 'invoice' => invoice }
  if invoice.is_a?(Hash) && invoice['invoice_id'].is_a?(String)
    result['checkout_url'] = Paymos::Checkout.checkout_url(invoice['invoice_id'])
  end
  result
end

if $PROGRAM_NAME == __FILE__
  load_paymos_lib
  begin
    raw = $stdin.read.to_s
    params = raw.strip.empty? ? {} : JSON.parse(raw)
    unless params.is_a?(Hash)
      puts JSON.generate({ '_error' => { 'msg' => 'Task input must be a JSON object', 'kind' => 'paymos/invalid_input' } })
      exit 1
    end
    load_paymos_lib(params['_installdir'])
    puts JSON.generate(run_task(params))
  rescue JSON::ParserError
    puts JSON.generate({ '_error' => { 'msg' => 'Invalid JSON input', 'kind' => 'paymos/invalid_input' } })
    exit 1
  rescue StandardError => e
    if defined?(Paymos::Error) && e.is_a?(Paymos::Error)
      kind = "paymos/#{e.class.name.split('::').last.downcase}"
      details = e.is_a?(Paymos::ApiError) ? { 'status' => e.status, 'code' => e.code } : {}
      puts JSON.generate({ '_error' => { 'msg' => e.message, 'kind' => kind, 'details' => details } })
    else
      puts JSON.generate({ '_error' => { 'msg' => 'Task execution failed', 'kind' => 'paymos/task_error' } })
    end
    exit 1
  end
end
