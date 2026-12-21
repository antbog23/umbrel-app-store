# METADATA
# title: Umbrel compose hardening
# description: Trivy has no Docker Compose scanner, so these rules read compose files as YAML.
# custom:
#   id: ANT-CMP
#   severity: HIGH
#   input:
#     selector:
#       - type: yaml
package user.compose

import rego.v1

services[name] := svc if {
	some name, svc in input.services
	name != "app_proxy"
}

# Override files repeat a service without its image; what they omit is set in the main file.
defined[name] := svc if {
	some name, svc in services
	svc.image
}

# Every script or argument a service runs, as one string.
script(svc) := concat("\n", array.concat(strings_of(object.get(svc, "entrypoint", [])), strings_of(object.get(svc, "command", []))))

strings_of(value) := [value] if is_string(value)

strings_of(value) := [s | some s in value; is_string(s)] if is_array(value)

env_pairs(svc) := {[k, sprintf("%v", [v])] | some k, v in svc.environment} if is_object(svc.environment)

env_pairs(svc) := {[parts[0], concat("=", array.slice(parts, 1, count(parts)))] |
	some entry in svc.environment
	parts := split(entry, "=")
} if is_array(svc.environment)

volume_source(volume) := split(volume, ":")[0] if is_string(volume)

volume_source(volume) := object.get(volume, "source", "") if is_object(volume)

finding(id, severity, msg) := result.new(sprintf("[%s %s] %s", [id, severity, msg]), {})

deny contains finding("ANT-CMP-001", "HIGH", sprintf("%s: image is not pinned by digest: %s", [name, svc.image])) if {
	some name, svc in services
	not regex.match(`@sha256:[a-f0-9]{64}$`, svc.image)
}

deny contains finding("ANT-CMP-002", "CRITICAL", sprintf("%s: sets %s, which breaks container isolation", [name, key])) if {
	some name, svc in services
	some key in ["privileged", "cap_add", "devices", "device_cgroup_rules", "network_mode", "pid", "ipc", "userns_mode", "cgroup_parent"]
	svc[key]
}

deny contains finding("ANT-CMP-003", "CRITICAL", sprintf("%s: mounts a container engine socket", [name])) if {
	some name, svc in input.services
	some volume in svc.volumes
	regex.match(`(docker|containerd|podman)\.sock`, volume_source(volume))
}

deny contains finding("ANT-CMP-004", "HIGH", sprintf("%s: mounts a path outside the app's own data: %s", [name, source])) if {
	some name, svc in input.services
	some volume in svc.volumes
	source := volume_source(volume)
	escapes(source)
}

escapes(source) if startswith(source, "/")

escapes(source) if contains(source, "..")

escapes(source) if {
	contains(source, "$")
	not startswith(source, "${APP_DATA_DIR}/")
}

deny contains finding("ANT-CMP-005", "HIGH", sprintf("%s: publishes a port, reachable without the Umbrel login", [name])) if {
	some name, svc in input.services
	some port in svc.ports
	not loopback_only(port)
}

loopback_only(port) if startswith(port, "127.0.0.1:")

loopback_only(port) if port.host_ip == "127.0.0.1"

deny contains finding("ANT-CMP-006", "MEDIUM", sprintf("%s: does not drop all capabilities", [name])) if {
	some name, svc in defined
	not "ALL" in object.get(svc, "cap_drop", [])
}

deny contains finding("ANT-CMP-007", "MEDIUM", sprintf("%s: can gain new privileges", [name])) if {
	some name, svc in defined
	not "no-new-privileges:true" in object.get(svc, "security_opt", [])
}

deny contains finding("ANT-CMP-008", "HIGH", sprintf("%s: turns off a kernel sandbox: %s", [name, opt])) if {
	some name, svc in services
	some opt in svc.security_opt
	regex.match(`(unconfined|label[:=]disable|no-new-privileges[:=]false)`, opt)
}

deny contains finding("ANT-CMP-009", "HIGH", sprintf("app_proxy: %s removes the Umbrel login from some or all paths", [key])) if {
	some [key, value] in env_pairs(input.services.app_proxy)
	removes_login(key, value)
}

removes_login("PROXY_AUTH_ADD", value) if lower(value) == "false"

removes_login("PROXY_AUTH_WHITELIST", value) if value != ""

deny contains finding("ANT-CMP-010", "HIGH", sprintf("%s: %s holds a value written into the file", [name, key])) if {
	some name, svc in services
	some [key, value] in env_pairs(svc)
	regex.match(`(_KEY|SECRET|PASSWORD|PASSWD|TOKEN|_AUTH)$`, key)
	value != ""
	value != "null"
	not startswith(value, "$")
}

deny contains finding("ANT-CMP-011", "HIGH", sprintf("%s: fetches and runs code when it starts, so the image digest no longer says what runs", [name])) if {
	some name, svc in services
	regex.match(`((curl|wget)[^\n|]*\|\s*(ba|da|z)?sh\b|\b(apt-get|apt|apk|pip3?|npm|yarn|pnpm)\s+(install|add)\b|\bnpx\s)`, script(svc))
}

deny contains finding("ANT-CMP-012", "HIGH", sprintf("%s: turns off TLS certificate checking", [name])) if {
	some name, svc in services
	disables_tls(svc)
}

disables_tls(svc) if regex.match(`(proxy_ssl_verify\s+off|tls_outgoing_options[^\n]*DONT_VERIFY|curl\s[^\n]*(\s-k\b|--insecure)|--no-check-certificate)`, script(svc))

disables_tls(svc) if {
	some [key, value] in env_pairs(svc)
	bad := {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "GIT_SSL_NO_VERIFY": "true", "PYTHONHTTPSVERIFY": "0"}
	bad[key] == value
}

# nginx's $request and friends carry the query string. In compose the dollar is written $$.
deny contains finding("ANT-CMP-013", "MEDIUM", sprintf("%s: logs full request lines, which can carry tokens", [name])) if {
	some name, svc in services
	regex.match(`log_format[^;]*\$\$?(request\b|request_uri|args|query_string)`, script(svc))
}

# Anything on the default network is reachable by every other app on the Umbrel.
deny contains finding("ANT-CMP-014", "HIGH", sprintf("%s: holds secrets and sits on the network shared with other apps", [name])) if {
	some name, svc in services
	on_shared_network(svc)
	some [_, value] in env_pairs(svc)
	regex.match(`\$\{?APP_\w*(KEY|SECRET|PASSWORD|TOKEN)`, value)
}

on_shared_network(svc) if not svc.networks

on_shared_network(svc) if "default" in svc.networks

on_shared_network(svc) if svc.networks["default"]
