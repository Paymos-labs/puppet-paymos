# @summary Deploy a local non-privileged Paymos webhook verification helper config.
#
# Renders a tightly scoped, loopback-bound configuration file for a local non-privileged
# Paymos webhook health and signature verification helper. Rejects privileged `root`
# ownership, directory traversal, protected system paths, and non-loopback bind hosts.
#
# @param ensure
#   Whether the helper configuration file should be `present` or `absent`.
# @param config_dir
#   Dedicated parent directory containing the helper configuration file.
# @param config_path
#   Optional explicit path for the rendered config file; defaults to `${config_dir}/webhook-health-${title}.conf`.
# @param bind_address
#   Loopback bind address for the local verification helper (`127.0.0.1`, `::1`, or `localhost`).
# @param listen_port
#   Non-privileged TCP port (`1024..65535`) for the local verification helper.
# @param webhook_path
#   Exact HTTP path monitored for incoming Paymos webhooks (defaults to `/webhooks/paymos`).
# @param tolerance_seconds
#   Maximum allowed replay skew in seconds for `X-Webhook-Signature` checks.
# @param max_body_bytes
#   Maximum accepted webhook payload size in bytes (`256..10485760`).
# @param webhook_secret
#   Optional Paymos webhook signing secret wrapped in `Sensitive` (`whsec_*`).
# @param owner
#   Non-privileged POSIX user owning the configuration file (`root` is rejected).
# @param group
#   POSIX group owning the configuration file.
# @param mode
#   Octal file permission mode (`0600` or `0640`).
#
# @example Deploy a local non-privileged Paymos webhook health check config
#   paymos::webhook_health { 'payments':
#     owner          => 'paymos',
#     group          => 'paymos',
#     listen_port    => 8080,
#     webhook_secret => Sensitive('whsec_example'),
#   }
define paymos::webhook_health (
  Enum['present', 'absent'] $ensure = 'present',
  Pattern[/\A\/[A-Za-z0-9._\/-]+\z/] $config_dir = '/etc/paymos',
  Optional[Pattern[/\A\/[A-Za-z0-9._\/-]+\z/]] $config_path = undef,
  Pattern[/\A(?:127\.0\.0\.1|::1|localhost)\z/] $bind_address = '127.0.0.1',
  Integer[1024, 65535] $listen_port = 8080,
  Pattern[/\A\/[A-Za-z0-9._\/-]{1,127}\z/] $webhook_path = '/webhooks/paymos',
  Integer[1, 3600] $tolerance_seconds = 300,
  Integer[256, 10485760] $max_body_bytes = 1048576,
  Optional[Sensitive[String[1]]] $webhook_secret = undef,
  Pattern[/\A[a-z_][a-z0-9_-]{0,31}\z/] $owner = 'paymos',
  Pattern[/\A[a-z_][a-z0-9_-]{0,31}\z/] $group = 'paymos',
  Enum['0600', '0640'] $mode = '0600'
) {
  $protected_paths = [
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

  if $title !~ /\A[A-Za-z0-9_-]{1,64}\z/ {
    fail("paymos::webhook_health: resource title '${title}' must match ^[A-Za-z0-9_-]{1,64}$")
  }

  if $owner == 'root' {
    fail('paymos::webhook_health: owner must be a non-privileged user (root is not allowed)')
  }

  if $config_dir =~ $bad_path_re or $config_dir in $protected_paths {
    fail("paymos::webhook_health: config_dir '${config_dir}' must be a dedicated normalized path")
  }

  if $webhook_path =~ $bad_path_re {
    fail("paymos::webhook_health: webhook_path '${webhook_path}' must be a normalized path")
  }

  if $config_path == undef {
    $resolved_config_path = "${config_dir}/webhook-health-${title}.conf"
  } else {
    $resolved_config_path = $config_path
  }

  if $resolved_config_path =~ $bad_path_re or $resolved_config_path in $protected_paths {
    fail("paymos::webhook_health: config_path '${resolved_config_path}' must be a dedicated normalized path")
  }

  if $resolved_config_path == $config_dir {
    fail('paymos::webhook_health: config_path must not equal config_dir')
  }

  if $ensure == 'absent' {
    file { $resolved_config_path:
      ensure => absent,
    }
  } else {
    $rendered_config = Sensitive(epp('paymos/webhook_health.conf.epp', {
      'instance_name'     => $title,
      'bind_address'      => $bind_address,
      'listen_port'       => $listen_port,
      'webhook_path'      => $webhook_path,
      'tolerance_seconds' => $tolerance_seconds,
      'max_body_bytes'    => $max_body_bytes,
      'webhook_secret'    => $webhook_secret,
    }))

    file { $resolved_config_path:
      ensure    => file,
      owner     => $owner,
      group     => $group,
      mode      => $mode,
      show_diff => false,
      content   => $rendered_config,
    }
  }
}
