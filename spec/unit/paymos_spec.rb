# frozen_string_literal: true

require 'spec_helper'
require 'fileutils'
require 'open3'
require 'tmpdir'

# Helper for loading and invoking Puppet 4.x functions directly in RSpec.
# Uses real Puppet 4.x function dispatch when the `puppet` gem is available,
# and falls back to a lightweight dispatcher when running on Ruby stdlib alone.
module PuppetFunctionTestHarness
  FakeSensitive = Struct.new(:value) do
    def unwrap
      value
    end
  end

  module_function

  def puppet_available?
    return @puppet_available unless @puppet_available.nil?

    require 'puppet'
    @puppet_available = true
  rescue LoadError
    @puppet_available = false
  end

  def init_puppet!
    @puppet_initialized ||= begin
      Puppet.initialize_settings unless Puppet.settings.app_defaults_initialized?
      true
    end
  end

  def make_sensitive(value)
    if puppet_available?
      Puppet::Pops::Types::PSensitiveType::Sensitive.new(value)
    else
      FakeSensitive.new(value)
    end
  end

  def load_function(name)
    file = File.expand_path("../../lib/puppet/functions/paymos/#{name}.rb", __dir__)
    if puppet_available?
      init_puppet!
      node = Puppet::Node.new('paymos-spec.example.com')
      compiler = Puppet::Parser::Compiler.new(node)
      scope = compiler.topscope
      loader = Puppet::Pops::Loaders.static_loader
      fn_class = eval(File.read(file), TOPLEVEL_BINDING, file) # rubocop:disable Security/Eval
      fn_instance = fn_class.new(scope, loader)
      ->(*args) { fn_instance.call(scope, *args) }
    else
      load_with_shim(file)
    end
  end

  def compile_catalog(manifest_code)
    init_puppet!
    module_root = File.expand_path('../..', __dir__)
    Dir.mktmpdir('paymos-puppet-spec') do |dir|
      mod_dir = File.join(dir, 'paymos')
      FileUtils.mkdir_p(mod_dir)
      %w[manifests templates lib metadata.json].each do |entry|
        FileUtils.cp_r(File.join(module_root, entry), File.join(mod_dir, entry))
      end

      Puppet[:code] = manifest_code
      node = Puppet::Node.new('paymos-spec.example.com')
      node.environment = Puppet::Node::Environment.create(:paymos_spec, [dir])
      Puppet::Parser::Compiler.compile(node)
    end
  end

  ShimDispatcher = Struct.new(:method_name) do
    def param(*); end
    def optional_param(*); end
    def return_type(*); end
  end

  def load_with_shim(file)
    unless defined?(::Puppet::Functions)
      Object.const_set(:Puppet, Module.new) unless defined?(::Puppet)
      ::Puppet.const_set(:Functions, Module.new)
    end

    singleton = ::Puppet::Functions.singleton_class
    unless singleton.method_defined?(:create_function)
      singleton.define_method(:create_function) do |_name, &block|
        klass = Class.new do
          @dispatches = []
          class << self
            attr_reader :dispatches

            def dispatch(method_name, &dblock)
              d = PuppetFunctionTestHarness::ShimDispatcher.new(method_name)
              d.instance_eval(&dblock)
              @dispatches << d
            end
          end
        end
        klass.class_eval(&block)
        klass
      end
    end

    captured_class = eval(File.read(file), TOPLEVEL_BINDING, file) # rubocop:disable Security/Eval
    instance = captured_class.new
    method_name = captured_class.dispatches.first.method_name
    ->(*args) { instance.public_send(method_name, *args) }
  end
end

RSpec.describe 'Paymos Puppet Module' do
  describe 'Conformance Vectors (20/20 pinned from plugins/sdk-conformance/contract.json)' do
    # Vector 1/20: POST request with JSON body
    it 'passes vector 01: post_signing' do
      ts = '1700000000'
      body = '{"amount":"10.00"}'
      expect(Paymos::Signer.body_sha256(body)).to eq(
        'e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53'
      )

      canonical = Paymos::Signer.string_to_sign(ts, 'POST', '/v1/invoices', '', body)
      signature = Paymos::Signer.sign('sk_test_secret', canonical)
      auth = Paymos::Signer.authorization('pk_test_key', 'sk_test_secret', ts, 'POST', '/v1/invoices', '', body)
      headers = Paymos::Signer.headers('pk_test_key', 'sk_test_secret', ts, 'POST', '/v1/invoices', '', body)

      expect(signature).to eq('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=')
      expect(auth).to eq('HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=')
      expect(headers['Authorization']).to eq(auth)
      expect(headers['X-Request-Timestamp']).to eq(ts)
    end

    # Vector 2/20: POST with empty body (body hash MUST be "", never sha256(""))
    it 'passes vector 02: post_empty_body_signing' do
      ts = '1700000000'
      path = '/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel'
      expect(Paymos::Signer.body_sha256('')).to eq('')
      expect(Paymos::Signer.body_sha256(nil)).to eq('')

      canonical = Paymos::Signer.string_to_sign(ts, 'POST', path, '', '')
      expect(canonical).to eq("#{ts}\nPOST\n#{path}\n\n")
      expect(canonical).not_to include('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')

      signature = Paymos::Signer.sign('sk_test_secret', canonical)
      auth = Paymos::Signer.authorization('pk_test_key', 'sk_test_secret', ts, 'POST', path, '', '')
      expect(signature).to eq('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=')
      expect(auth).to eq('HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=')
    end

    # Vector 3/20: GET request with RFC 3986 sorted query parameters and repeated values
    it 'passes vector 03: get_query_signing' do
      query = Paymos::Signer.encode_query(status: %w[paid_over paid], project_id: 'prj/a', limit: 50)
      expect(query).to eq('?limit=50&project_id=prj%2Fa&status=paid&status=paid_over')
      expect(Paymos::Signer.path_segment('a b/*~')).to eq('a%20b%2F%2A~')

      canonical = Paymos::Signer.string_to_sign('1700000000', 'GET', '/v1/invoices', query, '')
      signature = Paymos::Signer.sign('sk_test_secret', canonical)
      expect(signature).to eq('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=')
    end

    # Vector 4/20: Dual-v1 webhook rotation vector
    it 'passes vector 04: webhook dual-v1 rotation' do
      secret = 'whsec_test_secret'
      header = 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,' \
               'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
      raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,' \
                 '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'

      res = Paymos::Webhook.verify_and_parse(header, raw_body, secret: secret, tolerance_seconds: 300, now: 1_700_000_000)
      expect(res.valid?).to be(true)
      expect(res.timestamp).to eq(1_700_000_000)
      expect(res.event.event_id).to eq('evt_123')
      expect(res.event.event_type).to eq('invoice.paid')
      expect(res.event.version).to eq(1)
      expect(res.event.data['invoice_id']).to eq('inv_123')
    end

    # Vectors 5..20/20: All 16 TON webhook conformance vectors
    ton_vectors = [
      {
        num: 5,
        name: 'invoice_raw',
        event_id: 'evt_invoice_raw',
        event_type: 'invoice.paid',
        version: 1,
        header: 't=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c',
        raw_body: '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect: { %w[payment address] => '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e', %w[payment expected] => '10.50', %w[is_test] => false }
      },
      {
        num: 6,
        name: 'withdrawal_raw',
        event_id: 'evt_withdrawal_raw',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26',
        raw_body: '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: { %w[destination_address] => '0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e', %w[amount] => '10.50' }
      },
      {
        num: 7,
        name: 'refund_raw',
        event_id: 'evt_refund_raw',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649',
        raw_body: '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
        expect: { %w[invoice_id] => 'inv_1', %w[mode] => 'overpayment', %w[is_final] => true }
      },
      {
        num: 8,
        name: 'channel_deposit_raw',
        event_id: 'evt_channel_deposit_raw',
        event_type: 'payment_channel.deposit.confirmed',
        version: 1,
        header: 't=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b',
        raw_body: '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: { %w[gross] => '10.50', %w[network] => 'TON' }
      },
      {
        num: 9,
        name: 'invoice_friendly',
        event_id: 'evt_invoice_friendly',
        event_type: 'invoice.paid',
        version: 1,
        header: 't=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3',
        raw_body: '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect: { %w[payment address] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA', %w[payment contract_address] => 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs' }
      },
      {
        num: 10,
        name: 'withdrawal_friendly',
        event_id: 'evt_withdrawal_friendly',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e',
        raw_body: '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: { %w[destination_address] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA' }
      },
      {
        num: 11,
        name: 'refund_friendly',
        event_id: 'evt_refund_friendly',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b',
        raw_body: '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
        expect: { %w[type] => 'refund', %w[project_id] => 'prj_1' }
      },
      {
        num: 12,
        name: 'channel_deposit_friendly',
        event_id: 'evt_channel_deposit_friendly',
        event_type: 'payment_channel.deposit.confirmed',
        version: 1,
        header: 't=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3',
        raw_body: '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: { %w[contract_address] => 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs' }
      },
      {
        num: 13,
        name: 'invoice_v1',
        event_id: 'evt_invoice_v1',
        event_type: 'invoice.paid',
        version: 1,
        header: 't=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196',
        raw_body: '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
        expect: { %w[payment network] => 'TON' }
      },
      {
        num: 14,
        name: 'withdrawal_v1',
        event_id: 'evt_withdrawal_v1',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63',
        raw_body: '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: { %w[amount] => '10.50' }
      },
      {
        num: 15,
        name: 'refund_v1',
        event_id: 'evt_refund_v1',
        event_type: 'withdrawal.completed',
        version: 1,
        header: 't=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba',
        raw_body: '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: { %w[type] => 'refund', %w[invoice_id] => 'inv_1' }
      },
      {
        num: 16,
        name: 'channel_deposit_v1',
        event_id: 'evt_channel_deposit_v1',
        event_type: 'payment_channel.deposit.confirmed',
        version: 1,
        header: 't=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557',
        raw_body: '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
        expect: { %w[gross] => '10.50' }
      },
      {
        num: 17,
        name: 'invoice_v2',
        event_id: 'evt_invoice_v2',
        event_type: 'invoice.paid',
        version: 2,
        header: 't=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea',
        raw_body: '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
        expect: { %w[payment address] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA' }
      },
      {
        num: 18,
        name: 'withdrawal_v2',
        event_id: 'evt_withdrawal_v2',
        event_type: 'withdrawal.completed',
        version: 2,
        header: 't=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5',
        raw_body: '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: { %w[destination_address] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA' }
      },
      {
        num: 19,
        name: 'refund_v2',
        event_id: 'evt_refund_v2',
        event_type: 'withdrawal.completed',
        version: 2,
        header: 't=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276',
        raw_body: '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: { %w[first_sender] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA', %w[type] => 'refund' }
      },
      {
        num: 20,
        name: 'channel_deposit_v2',
        event_id: 'evt_channel_deposit_v2',
        event_type: 'payment_channel.deposit.confirmed',
        version: 2,
        header: 't=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f',
        raw_body: '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
        expect: { %w[source_address] => 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA', %w[gross] => '10.50' }
      }
    ]

    ton_vectors.each do |vec|
      it format('passes vector %02d: ton %s', vec[:num], vec[:name]) do
        res = Paymos::Webhook.verify_and_parse(
          vec[:header],
          vec[:raw_body],
          secret: 'whsec_sdk_fixture',
          tolerance_seconds: 300,
          now: 1_700_000_000
        )
        expect(res.valid?).to be(true)
        expect(res.event.event_id).to eq(vec[:event_id])
        expect(res.event.event_type).to eq(vec[:event_type])
        expect(res.event.version).to eq(vec[:version])
        expect(res.event.occurred_at).to eq(1_700_000_000)

        vec[:expect].each do |path, expected|
          actual = path.reduce(res.event.data) { |cur, key| cur.fetch(key) }
          expect(actual).to eq(expected)
        end

        tampered = Paymos::Webhook.verify(
          vec[:header],
          "#{vec[:raw_body]} ",
          secret: 'whsec_sdk_fixture',
          tolerance_seconds: 300,
          now: 1_700_000_000
        )
        expect(tampered.valid?).to be(false)
      end
    end
  end

  describe 'Canonical Catalog (5 Assets, 13 Deposit / 11 Withdrawal Networks, 45 ISO 4217 Fiat Currencies)' do
    it 'exposes the exact 5 assets with strict stablecoin vs gold-backed separation' do
      expect(Paymos::Constants::SUPPORTED_ASSETS).to eq(%w[USDT USDC USD1 DAI XAUT])
      expect(Paymos::Constants::STABLECOIN_ASSETS).to eq(%w[USDT USDC USD1 DAI])
      expect(Paymos::Constants::GOLD_BACKED_ASSETS).to eq(%w[XAUT])

      %w[USDT USDC USD1 DAI].each do |sym|
        info = Paymos::Constants.asset_info(sym)
        expect(info['category']).to eq('stablecoin')
        expect(info['decimals']).to eq(2)
      end

      expect(Paymos::Constants.asset_info('USD1')['name']).to eq('World Liberty USD')

      xaut = Paymos::Constants.asset_info('xaut')
      expect(xaut['symbol']).to eq('XAUT')
      expect(xaut['category']).to eq('gold_backed')
      expect(xaut['decimals']).to eq(6)

      expect { Paymos::Constants.asset_info('BTC') }.to raise_error(Paymos::ValidationError)
    end

    it 'exposes exact 13 deposit networks and 11 withdrawal networks (NEAR and SUI deposit-only)' do
      expect(Paymos::Constants::DEPOSIT_NETWORKS).to eq(
        %w[TRC20 ERC20 BEP20 POLYGON ARBITRUM OPTIMISM BASE TON AVAX SOL NEAR SUI PLASMA]
      )
      expect(Paymos::Constants::DEPOSIT_NETWORKS.length).to eq(13)
      expect(Paymos::Constants::WITHDRAWAL_NETWORKS.length).to eq(11)
      expect(Paymos::Constants::WITHDRAWAL_NETWORKS).not_to include('NEAR', 'SUI')

      expect(Paymos::Constants.network_info('NEAR')['deposits']).to be(true)
      expect(Paymos::Constants.network_info('NEAR')['withdrawals']).to be(false)
      expect(Paymos::Constants.network_info('SUI')['deposits']).to be(true)
      expect(Paymos::Constants.network_info('SUI')['withdrawals']).to be(false)
      expect(Paymos::Constants.network_info('TRC20')['withdrawals']).to be(true)
      expect(Paymos::Constants.network_info('PLASMA')['withdrawals']).to be(true)

      expect { Paymos::Constants.network_info('BTC') }.to raise_error(Paymos::ValidationError)
    end

    it 'exposes exact 45 ISO 4217 fiat currencies and minor units' do
      expect(Paymos::Constants::FIAT_MINOR_UNITS.size).to eq(45)

      zero_dec = Paymos::Constants::FIAT_MINOR_UNITS.select { |_k, v| v == 0 }.keys
      three_dec = Paymos::Constants::FIAT_MINOR_UNITS.select { |_k, v| v == 3 }.keys
      two_dec = Paymos::Constants::FIAT_MINOR_UNITS.select { |_k, v| v == 2 }.keys

      expect(zero_dec).to contain_exactly('JPY', 'KRW', 'VND', 'CLP')
      expect(three_dec).to contain_exactly('BHD', 'KWD')
      expect(two_dec.length).to eq(39)

      expect(Paymos::Constants.fiat_decimals('JPY')).to eq(0)
      expect(Paymos::Constants.fiat_decimals('KWD')).to eq(3)
      expect(Paymos::Constants.fiat_decimals('USD')).to eq(2)
      expect(Paymos::Constants.fiat_decimals('eur')).to eq(2)
      expect { Paymos::Constants.fiat_decimals('USDT') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Constants.fiat_decimals('ZZZ') }.to raise_error(Paymos::ValidationError)
    end
  end

  describe 'Adversarial Signing, Webhook, Checkout & Env Validation' do
    it 'rejects CRLF, NUL, invalid paths, and invalid timestamps in Signer' do
      expect { Paymos::Signer.headers("pk_test_1\r\n", 'sk_test_1', 1_700_000_000, 'GET', '/v1/time') }
        .to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Signer.headers('pk_test:colon', 'sk_test_1', 1_700_000_000, 'GET', '/v1/time') }
        .to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Signer.headers('pk_test_1', "sk_test\x00bad", 1_700_000_000, 'GET', '/v1/time') }
        .to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Signer.string_to_sign('01700000000', 'GET', '/v1/time') }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign('-1', 'GET', '/v1/time') }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign("1700000000\n", 'GET', '/v1/time') }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign(1_700_000_000, 'GET', 'v1/time') }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign(1_700_000_000, 'GET', '/v1/time?a=1') }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign(1_700_000_000, 'GET', "/v1/time\r\nX: y") }
        .to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.string_to_sign(1_700_000_000, 'GET', '/v1/time', 'no_question=1') }
        .to raise_error(Paymos::ValidationError)

      # MEDIUM-1: Reject dot segments in path_segment
      expect { Paymos::Signer.path_segment('.') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.path_segment('..') }.to raise_error(Paymos::ValidationError)

      # MEDIUM-3: Encoding & invalid byte guards across Signer & Checkout
      invalid_utf8 = "\xFF\xFE".b
      utf16 = 'inv_123'.encode(Encoding::UTF_16LE)
      valid_utf8_bin = 'café'.encode(Encoding::UTF_8).b

      expect(Paymos::Signer.encode_query(note: valid_utf8_bin)).to eq('?note=caf%C3%A9')
      expect(Paymos::Signer.body_sha256(valid_utf8_bin)).to eq(OpenSSL::Digest::SHA256.hexdigest('café'))
      expect { Paymos::Signer.encode_query(bad: invalid_utf8) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.encode_query(invalid_utf8 => 'ok') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.validate_method!(invalid_utf8) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.validate_method!(utf16) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.body_sha256(invalid_utf8) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Signer.body_sha256(utf16) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Checkout.checkout_url(invalid_utf8) }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Checkout.checkout_url(utf16) }.to raise_error(Paymos::ValidationError)

      # LOW-5: Duplicate Symbol/String keys merge cleanly in encode_query
      expect(Paymos::Signer.encode_query(status: 'paid_over', 'status' => 'paid')).to eq('?status=paid&status=paid_over')
    end

    it 'handles webhook secret rotation, replay window boundaries, and rejects malformed headers' do
      old_secret = 'whsec_old_rotation_key'
      new_secret = 'whsec_new_rotation_key'
      body = '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
      ts = 1_700_000_000
      sig_old = OpenSSL::HMAC.hexdigest('SHA256', old_secret, "#{ts}.#{body}")
      sig_new = OpenSSL::HMAC.hexdigest('SHA256', new_secret, "#{ts}.#{body}")
      header = "t=#{ts},v1=#{sig_old},v1=#{sig_new}"

      # Both secrets and either single secret match
      expect(Paymos::Webhook.verify(header, body, secrets: [old_secret, new_secret], now: ts).valid?).to be(true)
      expect(Paymos::Webhook.verify(header, body, secret: new_secret, now: ts).valid?).to be(true)

      # Exact replay boundaries: +-300 accepted, +-301 rejected
      expect(Paymos::Webhook.verify(header, body, secret: new_secret, tolerance_seconds: 300, now: ts + 300).valid?).to be(true)
      expect(Paymos::Webhook.verify(header, body, secret: new_secret, tolerance_seconds: 300, now: ts - 300).valid?).to be(true)

      past_skew = Paymos::Webhook.verify(header, body, secret: new_secret, tolerance_seconds: 300, now: ts + 301)
      expect(past_skew.valid?).to be(false)
      expect(past_skew.error_code).to eq(:timestamp_skew)

      future_skew = Paymos::Webhook.verify(header, body, secret: new_secret, tolerance_seconds: 300, now: ts - 301)
      expect(future_skew.valid?).to be(false)
      expect(future_skew.error_code).to eq(:timestamp_skew)

      expect { Paymos::Webhook.verify!(header, body, secret: new_secret, tolerance_seconds: 300, now: ts + 301) }
        .to raise_error(Paymos::TimestampSkewError)

      # Malformed headers rejected fail-closed
      [
        '',
        "t=#{ts},v1=#{sig_new.upcase}",
        "t=0#{ts},v1=#{sig_new}",
        "t=+#{ts},v1=#{sig_new}",
        "t=#{ts},t=#{ts},v1=#{sig_new}",
        "t=#{ts},v1=#{sig_new}\r\n",
        "t=#{ts},v1=#{sig_new}\x00",
        "t=#{ts},v1=#{sig_new},",
        "t=#{ts},v2=#{sig_new}",
        "t=#{ts}, v1=#{sig_new}"
      ].each do |bad_header|
        expect(Paymos::Webhook.verify(bad_header, body, secret: new_secret, now: ts).valid?).to be(false)
      end

      # Constant-time fallback produces identical results
      expect(Paymos::Webhook.fallback_secure_compare(sig_new, sig_new)).to be(true)
      expect(Paymos::Webhook.fallback_secure_compare(sig_new, sig_old)).to be(false)

      # Reject API keys passed as webhook secrets
      expect { Paymos::Webhook.verify(header, body, secret: 'pk_live_not_a_webhook_secret', now: ts) }
        .to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Webhook.verify(header, body, secret: 'sk_live_not_a_webhook_secret', now: ts) }
        .to raise_error(Paymos::ConfigurationError)

      # LOW-5: UTF-8 normalization of validated ASCII-8BIT secrets
      normalized_secrets = Paymos::Webhook.validate_secrets!(secret: new_secret.b)
      expect(normalized_secrets.first.encoding).to eq(Encoding::UTF_8)
      expect(normalized_secrets.first).to eq(new_secret)
    end

    it 'strictly validates checkout URLs' do
      expect(Paymos::Checkout.checkout_url('inv_74BPZFhr9qy9Uz2fbRkdJX'))
        .to eq('https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX')

      ['', '../etc/passwd', 'inv_1/extra', 'inv_1?x=1', 'inv_1#frag', "inv_1\n", "inv_1\x00", 'a' * 129].each do |bad|
        expect { Paymos::Checkout.checkout_url(bad) }.to raise_error(Paymos::ValidationError)
      end
    end

    it 'rejects injection payloads in paymos.env.epp value formatting' do
      expect(Paymos::Constants.format_env_value('https://api.paymos.io')).to eq('https://api.paymos.io')
      expect(Paymos::Constants.format_env_value('sk_test_abc+/=123_-')).to eq('sk_test_abc+/=123_-')

      sensitive_val = PuppetFunctionTestHarness.make_sensitive('whsec_secret_123')
      expect(Paymos::Constants.format_env_value(sensitive_val)).to eq('whsec_secret_123')

      [
        '',
        "line1\nINJECTED=1",
        "line1\rINJECTED=1",
        "null\x00byte",
        'quote"breakout',
        "single'quote",
        'backtick`id`',
        '$(whoami)',
        'space separated',
        'semi;colon',
        'glob*star',
        'quest?mark',
        'bracket[0]',
        'brace{a}',
        'tilde~home',
        'bang!hist'
      ].each do |bad|
        expect { Paymos::Constants.format_env_value(bad) }.to raise_error(Paymos::ValidationError)
      end

      expect { Paymos::Constants.format_env_value('pk_test:bad', 'api_key') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Constants.format_env_value('pk_live_wrong', 'webhook_secret') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Constants.format_env_value('sk_live_wrong', 'webhook_secret') }.to raise_error(Paymos::ValidationError)
      expect { Paymos::Constants.format_env_value('rk_live_wrong', 'webhook_secret') }.to raise_error(Paymos::ValidationError)
    end
  end

  describe 'Paymos::Client (HTTPS-only, zero redirects, bounded responses, clean errors)' do
    it 'enforces HTTPS-only base_url and rejects HTTP, userinfo, paths, bad hosts, and invalid ports' do
      expect(Paymos::Client.new.base_url).to eq('https://api.paymos.io')
      expect(Paymos::Client.new(base_url: 'https://api.paymos.io:443').base_url).to eq('https://api.paymos.io:443')
      expect(Paymos::Client.new(base_url: 'https://api.paymos.io:65535').base_url).to eq('https://api.paymos.io:65535')
      expect { Paymos::Client.new(base_url: 'http://api.paymos.io') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'http://127.0.0.1:8080') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://user:pass@api.paymos.io') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://api.paymos.io/v1') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: "https://api.paymos.io\r\n") }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://api.paymos.io:') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://api.paymos.io:0') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://api.paymos.io:99999') }.to raise_error(Paymos::ConfigurationError)
      expect { Paymos::Client.new(base_url: 'https://..') }.to raise_error(Paymos::ConfigurationError)
    end

    it 'enforces Accept-Encoding identity, 4 MiB response cap, HTTP method allowlist, and protocol/zlib error wrapping' do
      seen_headers = nil
      ok_transport = lambda do |_method, _url, headers, _body, _timeout|
        seen_headers = headers
        Paymos::Client::Response.new(status: 200, body: '{"unix_time":1700000000}', headers: {})
      end
      client = Paymos::Client.new(api_key: 'pk_test_key', api_secret: 'sk_test_secret', transport: ok_transport)
      client.system_time
      expect(seen_headers['Accept-Encoding']).to eq('identity')

      # MEDIUM-2: Unsupported HTTP verb (e.g., OBJECT) rejected via allowlist
      expect { client.request('OBJECT', '/v1/time', require_auth: false) }.to raise_error(Paymos::ValidationError)

      # HIGH-1: 4 MiB response cap enforced on both Content-Length and body bytesize
      expect(Paymos::Client::MAX_RESPONSE_BYTES).to eq(4 * 1024 * 1024)
      huge_body_transport = lambda do |_method, _url, _headers, _body, _timeout|
        Paymos::Client::Response.new(status: 200, body: 'a' * (Paymos::Client::MAX_RESPONSE_BYTES + 1), headers: {})
      end
      expect { Paymos::Client.new(transport: huge_body_transport).system_time }.to raise_error(Paymos::NetworkError)

      huge_cl_transport = lambda do |_method, _url, _headers, _body, _timeout|
        Paymos::Client::Response.new(
          status: 200,
          body: '{}',
          headers: { 'Content-Length' => (Paymos::Client::MAX_RESPONSE_BYTES + 100).to_s }
        )
      end
      expect { Paymos::Client.new(transport: huge_cl_transport).system_time }.to raise_error(Paymos::NetworkError)

      # HIGH-1: Protocol/Zlib errors normalized into Paymos::NetworkError
      [Net::ProtocolError, Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Zlib::DataError].each do |err_cls|
        failing_transport = ->(*_) { raise err_cls, 'wire failure' }
        expect { Paymos::Client.new(transport: failing_transport).system_time }.to raise_error(Paymos::NetworkError)
      end

      # LOW-3: Validate optional network and client_id in create_invoice
      expect do
        client.create_invoice(project_id: 'prj_1', amount: '10.00', currency: 'USD', external_order_id: 'ord_1', network: "TON\r\n")
      end.to raise_error(Paymos::ValidationError)
      expect do
        client.create_invoice(project_id: 'prj_1', amount: '10.00', currency: 'USD', external_order_id: 'ord_1', client_id: 123)
      end.to raise_error(Paymos::ValidationError)
    end

    it 'sanitizes control characters and caps ApiError detail length to 512 chars' do
      long_detail = "line1\r\nline2\x00#{'x' * 700}"
      err = Paymos.api_error(
        400,
        JSON.generate('type' => 'about:blank', 'title' => 'Bad Request', 'status' => 400, 'detail' => long_detail, 'code' => 'validation_failed')
      )
      expect(err.detail).not_to include("\r", "\n", "\x00")
      expect(err.detail.length).to eq(512)
      expect(err.message).not_to include("\r", "\n")
    end

    it 'rejects HTTP 3xx redirects to prevent credential leakage' do
      redirect_transport = lambda do |_method, _url, _headers, _body, _timeout|
        Paymos::Client::Response.new(
          status: 302,
          body: '',
          headers: { 'location' => 'https://attacker.example/steal' }
        )
      end
      client = Paymos::Client.new(
        api_key: 'pk_test_key',
        api_secret: 'sk_test_secret',
        transport: redirect_transport,
        clock: -> { 1_700_000_000 }
      )

      expect { client.get_balances }.to raise_error(Paymos::RedirectError)
    end

    it 'never leaks api_key or api_secret in inspect or error messages' do
      secret_key = 'pk_test_superkey'
      secret_val = 'sk_test_supersecretvalue'
      error_transport = lambda do |_method, _url, _headers, _body, _timeout|
        Paymos::Client::Response.new(
          status: 401,
          body: '{"type":"https://paymos.io/docs/errors/codes#invalid_signature","title":"Unauthorized","status":401,"detail":"Invalid signature.","code":"invalid_signature"}',
          headers: {}
        )
      end
      client = Paymos::Client.new(api_key: secret_key, api_secret: secret_val, transport: error_transport)

      expect(client.inspect).not_to include(secret_key)
      expect(client.inspect).not_to include(secret_val)

      expect { client.get_balances }.to raise_error(Paymos::AuthenticationError) do |err|
        expect(err.status).to eq(401)
        expect(err.code).to eq('invalid_signature')
        expect(err.message).not_to include(secret_key)
        expect(err.message).not_to include(secret_val)
      end
    end

    it 'executes system_time, create_invoice, get_invoice, list_invoices, cancel_invoice, and get_balances with canonical signing' do
      calls = []
      stub_transport = lambda do |method, url, headers, body, _timeout|
        calls << { method: method, url: url, headers: headers, body: body }
        payload = case [method, url]
                  when ['GET', 'https://api.paymos.io/v1/time']
                    { 'unix_time' => 1_700_000_000 }
                  when ['POST', 'https://api.paymos.io/v1/invoices']
                    { 'invoice_id' => 'inv_prod_1', 'status' => 'awaiting_client' }
                  when ['GET', 'https://api.paymos.io/v1/invoices/inv_prod_1']
                    { 'invoice_id' => 'inv_prod_1', 'status' => 'paid' }
                  when ['GET', 'https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over']
                    { 'items' => [], 'next_cursor' => nil }
                  when ['POST', 'https://api.paymos.io/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel']
                    { 'invoice_id' => 'inv_74BPZFhr9qy9Uz2fbRkdJX', 'status' => 'cancelled' }
                  when ['GET', 'https://api.paymos.io/v1/balances']
                    [{ 'currency' => 'USDT', 'available' => '100.00', 'on_hold' => '0.00' }]
                  else
                    raise "Unexpected call: #{method} #{url}"
                  end
        Paymos::Client::Response.new(status: 200, body: JSON.generate(payload), headers: {})
      end

      client = Paymos::Client.new(
        api_key: 'pk_test_key',
        api_secret: 'sk_test_secret',
        transport: stub_transport,
        clock: -> { 1_700_000_000 }
      )

      expect(client.system_time).to eq({ 'unix_time' => 1_700_000_000 })
      expect(client.create_invoice(project_id: 'prj_1', amount: '10.00', currency: 'USD', external_order_id: 'ord_1')['invoice_id'])
        .to eq('inv_prod_1')
      expect(client.get_invoice('inv_prod_1')['status']).to eq('paid')
      expect(client.list_invoices(limit: 50, project_id: 'prj/a', status: %w[paid_over paid])['items']).to eq([])
      expect(client.cancel_invoice('inv_74BPZFhr9qy9Uz2fbRkdJX')['status']).to eq('cancelled')
      expect(client.get_balances.first['currency']).to eq('USDT')

      # Verify vector 2 (empty-body POST cancel) & vector 3 (GET query signing) headers sent by client
      list_call = calls.find { |c| c[:url].include?('project_id=prj%2Fa') }
      expect(list_call[:headers]['Authorization']).to eq('HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=')

      cancel_call = calls.find { |c| c[:url].end_with?('/cancel') }
      expect(cancel_call[:body]).to be_nil
      expect(cancel_call[:headers]['Authorization']).to eq('HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=')
    end
  end

  describe 'Puppet 4.x Functions (direct load & invocation)' do
    it 'invokes paymos::sign_request with Sensitive credentials' do
      fn = PuppetFunctionTestHarness.load_function('sign_request')
      headers = fn.call(
        PuppetFunctionTestHarness.make_sensitive('pk_test_key'),
        PuppetFunctionTestHarness.make_sensitive('sk_test_secret'),
        1_700_000_000,
        'POST',
        '/v1/invoices',
        '',
        '{"amount":"10.00"}'
      )
      expect(headers).to eq(
        'Authorization' => 'HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=',
        'X-Request-Timestamp' => '1700000000'
      )
    end

    it 'invokes paymos::verify_webhook for valid and invalid payloads' do
      fn = PuppetFunctionTestHarness.load_function('verify_webhook')
      header = 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,' \
               'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b'
      body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
      secret = PuppetFunctionTestHarness.make_sensitive('whsec_test_secret')

      expect(fn.call(header, body, secret, 300, 1_700_000_000)).to be(true)
      expect(fn.call(header, '{}', secret, 300, 1_700_000_000)).to be(false)
      expect(fn.call(header, body, [secret], 300, 1_700_000_301)).to be(false)
    end

    it 'invokes paymos::checkout_url, paymos::fiat_decimals, paymos::asset_info, paymos::network_info, and paymos::format_env_value' do
      checkout_fn = PuppetFunctionTestHarness.load_function('checkout_url')
      fiat_fn = PuppetFunctionTestHarness.load_function('fiat_decimals')
      asset_fn = PuppetFunctionTestHarness.load_function('asset_info')
      network_fn = PuppetFunctionTestHarness.load_function('network_info')
      env_fn = PuppetFunctionTestHarness.load_function('format_env_value')

      expect(checkout_fn.call('inv_12345')).to eq('https://checkout.paymos.io/invoice/inv_12345')
      expect(fiat_fn.call('JPY')).to eq(0)
      expect(fiat_fn.call('BHD')).to eq(3)
      expect(fiat_fn.call('USD')).to eq(2)
      expect(asset_fn.call('XAUT')).to include('category' => 'gold_backed', 'decimals' => 6)
      expect(network_fn.call('SUI')).to include('deposits' => true, 'withdrawals' => false)
      expect(env_fn.call(PuppetFunctionTestHarness.make_sensitive('https://api.paymos.io'))).to eq('https://api.paymos.io')
      expect { env_fn.call("bad\nvalue") }.to raise_error(Paymos::ValidationError)
    end
  end

  describe 'Puppet Bolt Tasks & Module Metadata' do
    it 'marks all secret parameters sensitive: true in Bolt task metadata' do
      verify_meta = JSON.parse(File.read(File.expand_path('../../tasks/verify_webhook.json', __dir__)))
      expect(verify_meta.dig('parameters', 'secret', 'sensitive')).to be(true)

      invoice_meta = JSON.parse(File.read(File.expand_path('../../tasks/create_invoice.json', __dir__)))
      expect(invoice_meta.dig('parameters', 'api_key', 'sensitive')).to be(true)
      expect(invoice_meta.dig('parameters', 'api_secret', 'sensitive')).to be(true)

      time_meta = JSON.parse(File.read(File.expand_path('../../tasks/system_time.json', __dir__)))
      expect(time_meta.dig('parameters', 'api_key', 'sensitive')).to be(true)
      expect(time_meta.dig('parameters', 'api_secret', 'sensitive')).to be(true)
    end

    it 'runs tasks/verify_webhook.rb via stdin/stdout on vector 04 and handles explicit null optional params' do
      task_script = File.expand_path('../../tasks/verify_webhook.rb', __dir__)
      input = JSON.generate(
        'signature_header' => 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,' \
                              'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        'raw_body' => '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
        'secret' => 'whsec_test_secret',
        'tolerance_seconds' => nil,
        'now' => 1_700_000_000,
        'parse_event' => nil
      )

      stdout, stderr, status = Open3.capture3('ruby', task_script, stdin_data: input)
      expect(status.exitstatus).to eq(0), "stderr: #{stderr}"
      parsed = JSON.parse(stdout)
      expect(parsed['valid']).to be(true)
      expect(stdout).not_to include('whsec_test_secret')

      input_parse = JSON.generate(
        'signature_header' => 't=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,' \
                              'v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        'raw_body' => '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}',
        'secret' => 'whsec_test_secret',
        'tolerance_seconds' => 300,
        'now' => 1_700_000_000,
        'parse_event' => true
      )
      stdout2, stderr2, status2 = Open3.capture3('ruby', task_script, stdin_data: input_parse)
      expect(status2.exitstatus).to eq(0), "stderr: #{stderr2}"
      expect(JSON.parse(stdout2).dig('event', 'event_id')).to eq('evt_123')
    end

    it 'handles explicit null params and non-Hash responses safely in tasks/system_time.rb' do
      task_mod = Module.new do
        extend self
        eval(File.read(File.expand_path('../../tasks/system_time.rb', __dir__))) # rubocop:disable Security/Eval
      end
      array_transport = ->(*_) { Paymos::Client::Response.new(status: 200, body: '[1,2,3]', headers: {}) }
      out = task_mod.run_task(
        { 'base_url' => nil, 'timeout' => nil, 'api_key' => nil, 'api_secret' => nil },
        transport: array_transport,
        clock: -> { 1_700_000_000 }
      )
      expect(out['base_url']).to eq('https://api.paymos.io')
      expect(out['response']).to eq([1, 2, 3])
      expect(out).not_to have_key('clock_skew_seconds')
    end

    it 'never leaks secrets on malformed JSON or non-object stdin across all Bolt tasks' do
      fake_secret = 'whsec_super_sensitive_do_not_leak_999'
      malformed = "{\"secret\":\"#{fake_secret}\", \"api_secret\":\"sk_live_leak_999\", broken"

      %w[verify_webhook.rb create_invoice.rb system_time.rb].each do |script_name|
        script_path = File.expand_path("../../tasks/#{script_name}", __dir__)

        stdout, _stderr, status = Open3.capture3('ruby', script_path, stdin_data: malformed)
        expect(status.exitstatus).to eq(1)
        parsed = JSON.parse(stdout)
        expect(parsed.dig('_error', 'msg')).to eq('Invalid JSON input')
        expect(stdout).not_to include(fake_secret)
        expect(stdout).not_to include('sk_live_leak_999')

        stdout_arr, _stderr_arr, status_arr = Open3.capture3('ruby', script_path, stdin_data: '["not","an","object"]')
        expect(status_arr.exitstatus).to eq(1)
        parsed_arr = JSON.parse(stdout_arr)
        expect(parsed_arr.dig('_error', 'msg')).to eq('Task input must be a JSON object')
      end
    end

    it 'has valid Puppet Forge metadata.json with zero external dependencies' do
      meta = JSON.parse(File.read(File.expand_path('../../metadata.json', __dir__)))
      expect(meta['name']).to eq('paymoslabs-paymos')
      expect(meta['version']).to eq('1.0.0')
      expect(meta['license']).to eq('Apache-2.0')
      expect(meta['dependencies']).to eq([])
      expect(meta['project_page']).to eq('https://paymos.io/docs/overview')
      expect(meta['requirements']).to include(
        'name' => 'puppet',
        'version_requirement' => '>= 7.0.0 < 9.0.0'
      )
    end
  end

  describe 'Puppet Catalog & EPP Template Compilation', if: PuppetFunctionTestHarness.puppet_available? do
    it 'compiles class paymos with mode 0750 dir, mode 0600 Sensitive env_file, and show_diff => false' do
      catalog = PuppetFunctionTestHarness.compile_catalog(<<~PP)
        class { 'paymos':
          api_key                   => Sensitive('pk_test_key'),
          api_secret                => Sensitive('sk_test_secret'),
          webhook_secret            => Sensitive('whsec_test_secret'),
          webhook_tolerance_seconds => 300,
        }
      PP

      dir_res = catalog.resource('File', '/etc/paymos')
      expect(dir_res[:ensure]).to eq('directory')
      expect(dir_res[:mode]).to eq('0750')

      env_res = catalog.resource('File', '/etc/paymos/paymos.env')
      expect(env_res[:ensure]).to eq('file')
      expect(env_res[:mode]).to eq('0600')
      expect(env_res[:show_diff]).to be(false)
      expect(env_res.sensitive_parameters).to include(:content)
      expect(env_res[:content]).to include('PAYMOS_BASE_URL=https://api.paymos.io')
      expect(env_res[:content]).to include('PAYMOS_API_KEY=pk_test_key')
      expect(env_res[:content]).to include('PAYMOS_API_SECRET=sk_test_secret')
      expect(env_res[:content]).to include('PAYMOS_WEBHOOK_SECRET=whsec_test_secret')
      expect(env_res[:content]).to include('PAYMOS_WEBHOOK_TOLERANCE_SECONDS=300')
    end

    it 'compiles paymos::webhook_health with non-privileged owner and Sensitive config' do
      catalog = PuppetFunctionTestHarness.compile_catalog(<<~PP)
        paymos::webhook_health { 'payments':
          owner          => 'paymos',
          group          => 'paymos',
          listen_port    => 8081,
          webhook_secret => Sensitive('whsec_test_secret'),
        }
      PP

      res = catalog.resource('File', '/etc/paymos/webhook-health-payments.conf')
      expect(res[:ensure]).to eq('file')
      expect(res[:owner]).to eq('paymos')
      expect(res[:mode]).to eq('0600')
      expect(res[:show_diff]).to be(false)
      expect(res.sensitive_parameters).to include(:content)
      expect(res[:content]).to include('PAYMOS_WEBHOOK_BIND_ADDRESS=127.0.0.1')
      expect(res[:content]).to include('PAYMOS_WEBHOOK_LISTEN_PORT=8081')
    end

    it 'rejects non-HTTPS/bad base_url, newline/secret misuse in paymos.env.epp, path bypasses, and root webhook_health' do
      [
        "class { 'paymos': base_url => 'http://api.paymos.io' }",
        "class { 'paymos': base_url => 'https://..' }",
        "class { 'paymos': base_url => 'https://api.paymos.io:' }",
        "class { 'paymos': base_url => 'https://api.paymos.io:0' }",
        "class { 'paymos': base_url => 'https://api.paymos.io:99999' }",
        "class { 'paymos': config_dir => '/etc' }",
        "class { 'paymos': config_dir => '/etc/' }",
        "class { 'paymos': config_dir => '//etc' }",
        "class { 'paymos': config_dir => '/etc/.' }",
        "class { 'paymos': config_dir => '//' }",
        "class { 'paymos': config_dir => '/.' }",
        "class { 'paymos': config_dir => '/etc/paymos', env_file => '/etc/paymos' }",
        "class { 'paymos': api_key => Sensitive(\"pk_test_1\\nINJECTED=1\"), api_secret => Sensitive('sk_test_1') }",
        "class { 'paymos': api_key => Sensitive('pk_test:colon'), api_secret => Sensitive('sk_test_1') }",
        "class { 'paymos': webhook_secret => Sensitive('pk_live_not_webhook') }",
        "class { 'paymos': webhook_secret => Sensitive('sk_live_not_webhook') }",
        "class { 'paymos': webhook_secret => Sensitive('rk_live_not_webhook') }",
        "paymos::webhook_health { 'bad': owner => 'root' }",
        "paymos::webhook_health { 'bad': bind_address => '0.0.0.0' }",
        "paymos::webhook_health { 'bad': config_dir => '/etc/' }",
        "paymos::webhook_health { 'bad': config_path => '//etc/paymos.conf' }",
        "paymos::webhook_health { 'bad': config_path => '/etc/paymos/.' }",
        "paymos::webhook_health { 'bad': webhook_secret => Sensitive('pk_live_wrong') }"
      ].each do |bad_manifest|
        expect { PuppetFunctionTestHarness.compile_catalog(bad_manifest) }
          .to raise_error(Puppet::Error), "Expected Puppet::Error for: #{bad_manifest}"
      end

      # Boundary: valid port 65535 accepted
      valid_port_catalog = PuppetFunctionTestHarness.compile_catalog("class { 'paymos': base_url => 'https://api.paymos.io:65535' }")
      expect(valid_port_catalog.resource('File', '/etc/paymos/paymos.env')[:content])
        .to include('PAYMOS_BASE_URL=https://api.paymos.io:65535')
    end
  end
end
