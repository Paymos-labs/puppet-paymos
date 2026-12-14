# @summary Manage Paymos crypto payment gateway configuration and environment files.
#
# Configures the Paymos host directory and a mode `0600` environment file containing
# Paymos API and webhook credentials wrapped in `Sensitive(...)` so secrets never
# appear in Puppet reports or catalog diffs. Production and Sandbox share the single
# API origin `https://api.paymos.io` isolated by credential prefix (`pk_live_*` vs `pk_test_*`).
#
# @param base_url
#   HTTPS origin for the Paymos Merchant API. Defaults to `https://api.paymos.io`.
# @param api_key
#   Optional Paymos API key wrapped in `Sensitive` (`pk_live_*`, `pk_test_*`, `rk_live_*`, or `rk_test_*`).
# @param api_secret
#   Optional Paymos API secret wrapped in `Sensitive` (`sk_live_*` or `sk_test_*`).
# @param webhook_secret
#   Optional Paymos webhook signing secret wrapped in `Sensitive` (`whsec_*`).
# @param webhook_tolerance_seconds
#   Maximum allowed replay skew in seconds for `X-Webhook-Signature` verification.
# @param config_dir
#   Dedicated configuration directory managed with mode `0750`.
# @param env_file
#   Path to the managed Paymos environment file rendered with mode `0600` and `show_diff => false`.
# @param owner
#   POSIX user owning the managed configuration directory and environment file.
# @param group
#   POSIX group owning the managed configuration directory and environment file.
# @param manage_env_file
#   Whether Puppet manages `$env_file`. Set to `false` to manage only `$config_dir`.
#
# @example Manage Paymos credentials with Hiera eyaml Sensitive values
#   class { 'paymos':
#     api_key                   => Sensitive('pk_live_example'),
#     api_secret                => Sensitive('sk_live_example'),
#     webhook_secret            => Sensitive('whsec_example'),
#     webhook_tolerance_seconds => 300,
#   }
class paymos (
  Pattern[
    /\Ahttps:\/\/[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*(?::[1-9][0-9]{0,4})?\z/
  ] $base_url = 'https://api.paymos.io',
  Optional[Sensitive[String[1]]] $api_key = undef,
  Optional[Sensitive[String[1]]] $api_secret = undef,
  Optional[Sensitive[String[1]]] $webhook_secret = undef,
  Integer[1, 3600] $webhook_tolerance_seconds = 300,
  String[1] $config_dir = '/etc/paymos',
  String[1] $env_file = '/etc/paymos/paymos.env',
  String[1] $owner = 'root',
  String[1] $group = 'root',
  Boolean $manage_env_file = true
) {
  if $base_url =~ /:([0-9]+)\z/ and Integer($1) > 65535 {
    fail("paymos: base_url port '${1}' must be between 1 and 65535")
  }

  $protected_dirs = [
    '/',
    '/bin',
    '/boot',
    '/dev',
    '/etc',
    '/home',
    '/lib',
    '/lib64',
    '/opt',
    '/proc',
    '/root',
    '/run',
    '/sbin',
    '/srv',
    '/sys',
    '/tmp',
    '/usr',
    '/var',
  ]

  $bad_path_re = /\/\z|\/\/|(?:\A|\/)\.\.?(?:\/|\z)/

  if $config_dir !~ /\A\/[A-Za-z0-9._\/-]+\z/ or $config_dir =~ $bad_path_re or $config_dir in $protected_dirs {
    fail("paymos: config_dir '${config_dir}' must be a dedicated normalized absolute path")
  }

  if $env_file !~ /\A\/[A-Za-z0-9._\/-]+\z/ or $env_file =~ $bad_path_re or $env_file in $protected_dirs {
    fail("paymos: env_file '${env_file}' must be a dedicated normalized absolute path")
  }

  if $env_file == $config_dir {
    fail('paymos: env_file must not equal config_dir')
  }

  if $owner !~ /\A[a-z_][a-z0-9_-]{0,31}\z/ {
    fail("paymos: owner '${owner}' must be a valid POSIX user name")
  }

  if $group !~ /\A[a-z_][a-z0-9_-]{0,31}\z/ {
    fail("paymos: group '${group}' must be a valid POSIX group name")
  }

  if ($api_key == undef and $api_secret != undef) or ($api_key != undef and $api_secret == undef) {
    fail('paymos: api_key and api_secret must be supplied together')
  }

  file { $config_dir:
    ensure => directory,
    owner  => $owner,
    group  => $group,
    mode   => '0750',
  }

  if $manage_env_file {
    $env_content = Sensitive(epp('paymos/paymos.env.epp', {
      'base_url'                  => $base_url,
      'api_key'                   => $api_key,
      'api_secret'                => $api_secret,
      'webhook_secret'            => $webhook_secret,
      'webhook_tolerance_seconds' => $webhook_tolerance_seconds,
    }))

    file { $env_file:
      ensure    => file,
      owner     => $owner,
      group     => $group,
      mode      => '0600',
      show_diff => false,
      content   => $env_content,
      require   => File[$config_dir],
    }
  }
}
