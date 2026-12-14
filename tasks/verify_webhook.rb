#!/usr/bin/env ruby
# frozen_string_literal: true

require 'json'

def load_paymos_lib(install_dir = nil)
  return if defined?(Paymos::Webhook)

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

def run_task(params)
  load_paymos_lib(params.is_a?(Hash) ? params['_installdir'] : nil)
  raise Paymos::ValidationError, 'Task input must be a JSON object' unless params.is_a?(Hash)

  signature_header = params['signature_header']
  raw_body = params['raw_body']
  secret = params['secret']
  tolerance = params['tolerance_seconds'].nil? ? Paymos::Constants::DEFAULT_WEBHOOK_TOLERANCE_SECONDS : params['tolerance_seconds']
  now = params['now']
  parse_event = params['parse_event'].nil? ? false : params['parse_event']

  result = if parse_event
             Paymos::Webhook.verify_and_parse(
               signature_header,
               raw_body,
               secret: secret,
               tolerance_seconds: tolerance,
               now: now
             )
           else
             Paymos::Webhook.verify(
               signature_header,
               raw_body,
               secret: secret,
               tolerance_seconds: tolerance,
               now: now
             )
           end

  output = {
    'valid' => result.valid?,
    'timestamp' => result.timestamp
  }
  output['error_code'] = result.error_code.to_s if result.error_code
  if result.event
    output['event'] = {
      'event_id' => result.event.event_id,
      'event_type' => result.event.event_type,
      'version' => result.event.version,
      'occurred_at' => result.event.occurred_at
    }
  end
  output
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
      puts JSON.generate({ '_error' => { 'msg' => e.message, 'kind' => kind } })
    else
      puts JSON.generate({ '_error' => { 'msg' => 'Task execution failed', 'kind' => 'paymos/task_error' } })
    end
    exit 1
  end
end
