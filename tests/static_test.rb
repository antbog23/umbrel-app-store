#!/usr/bin/env ruby
# Checks the package's security properties from its files alone. Needs no Docker.
require "yaml"

APP = "antbog-infisical"
root = File.expand_path("..", __dir__)
compose = YAML.load_file("#{root}/#{APP}/docker-compose.yml")
manifest = YAML.load_file("#{root}/#{APP}/umbrel-app.yml")
store = YAML.load_file("#{root}/umbrel-app-store.yml")
services = compose["services"].reject { |name, _| name == "app_proxy" }
$failures = []

def check(message, ok)
  $failures << message unless ok
end

check "app id starts with the store id", manifest["id"] == APP && APP.start_with?("#{store["id"]}-")
check "manifest version matches the Infisical image",
      services["backend"]["image"].include?(":v#{manifest["version"]}@")
check "internal network is cut off from the internet", compose["networks"] == { "internal" => { "internal" => true } }

proxy = compose["services"]["app_proxy"]["environment"]
check "Umbrel login covers every path", proxy.keys.sort == %w[APP_HOST APP_PORT]

%w[backend db redis].each do |name|
  check "#{name} is only on the internal network", services[name]["networks"] == ["internal"]
end

services.each do |name, service|
  check "#{name}: image pinned by version and digest", service["image"].match?(/\A[^:@]+:[^:@]+@sha256:\h{64}\z/)
  check "#{name}: drops all capabilities", service["cap_drop"] == ["ALL"] && !service.key?("cap_add")
  check "#{name}: no privilege escalation", service["security_opt"] == ["no-new-privileges:true"]
  %w[ports privileged network_mode devices pid ipc].each { |key| check "#{name}: must not set #{key}", !service.key?(key) }
  (service["volumes"] || []).each do |volume|
    check "#{name}: volume stays in app data", volume.start_with?("${APP_DATA_DIR}/data/") && !volume.include?("..")
  end
  check "#{name}: read-only filesystem", service["read_only"] == true unless name == "backend"
end

env = services["backend"]["environment"]
%w[ENCRYPTION_KEY AUTH_SECRET INSTANCE_SETUP_TOKEN].each do |key|
  check "#{key} comes from exports.sh", env[key].to_s.match?(/\A\$\{APP_ANTBOG_INFISICAL_\w+\}\z/)
end
check "backend uses the egress proxy", env["HTTPS_PROXY"].to_s.include?("#{APP}_egress_1")

squid = services["egress"]["command"].first
rules = squid.scan(/^(http_access .+|include .+)$/).flatten
check "squid rules are in the safe order",
      rules == ["http_access deny !CONNECT", "http_access deny !https_port", "include /tmp/strict.conf",
                "http_access deny private", "http_access allow all"]
check "mail relay verifies TLS", services["mail"]["command"].first.include?("proxy_ssl_verify on;")

if $failures.empty?
  puts "PASS: static"
else
  $failures.each { |message| warn "FAIL: #{message}" }
  exit 1
end
