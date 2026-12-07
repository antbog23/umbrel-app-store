# Changing any label below changes that secret and locks existing installs out of their data.
_antbog_infisical_secret() {
  derive_entropy "app-antbog-infisical-seed-${1}"
}

# Infisical requires these two as base64 of exactly 32 bytes.
_antbog_infisical_secret_base64() {
  local hex
  hex="$(_antbog_infisical_secret "${1}")"
  printf "$(printf '%s' "${hex}" | sed 's/../\\x&/g')" | openssl base64 -A
}

export APP_ANTBOG_INFISICAL_ENCRYPTION_KEY="$(_antbog_infisical_secret_base64 "encryption-key")"
export APP_ANTBOG_INFISICAL_AUTH_SECRET="$(_antbog_infisical_secret_base64 "auth-secret")"
export APP_ANTBOG_INFISICAL_POSTGRES_PASSWORD="$(_antbog_infisical_secret "postgres-password")"
export APP_ANTBOG_INFISICAL_REDIS_PASSWORD="$(_antbog_infisical_secret "redis-password")"

# Same label as Umbrel's APP_PASSWORD, so the setup token is the first 32 characters of the password Umbrel displays.
_antbog_infisical_password="$(_antbog_infisical_secret "APP_PASSWORD")"
export APP_ANTBOG_INFISICAL_SETUP_TOKEN="${_antbog_infisical_password:0:32}"
unset _antbog_infisical_password
