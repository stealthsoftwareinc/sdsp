#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/setup_distributed_tls.sh --alice <alice-ssh-host> --bob <bob-ssh-host> [options]

Generates a fresh self-signed certificate/key pair on this machine, then copies
both PEM files to Alice and Bob for a distributed run of step_one/step_three.

Options:
  --alice <host>       SSH host/IP for Alice.
  --bob <host>         SSH host/IP for Bob.
  --user <user>        SSH username. Default: ubuntu.
  --ssh-key <path>     SSH private key path.
  --local-dir <dir>    Local output directory. Default: .distributed_tls.
  --remote-dir <dir>   Remote directory on Alice/Bob. Default: /home/ubuntu/sdsp_tls.
  --days <n>           Certificate validity in days. Default: 365 (1 year).
  --force              Replace existing local cert/key.
  -h, --help           Show this help.

Example:
  scripts/setup_distributed_tls.sh \
      --alice 3.1.2.3 \
      --bob 4.5.6.7 \
      --ssh-key /path/to/key
EOF
}

alice_host=""
bob_host=""
ssh_user="ubuntu"
ssh_key=""
local_dir=".distributed_tls"
remote_dir="/home/ubuntu/sdsp_tls"
days="365"
force=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --alice)
      alice_host="${2:?missing value for --alice}"
      shift 2
      ;;
    --bob)
      bob_host="${2:?missing value for --bob}"
      shift 2
      ;;
    --user)
      ssh_user="${2:?missing value for --user}"
      shift 2
      ;;
    --ssh-key)
      ssh_key="${2:?missing value for --ssh-key}"
      shift 2
      ;;
    --local-dir)
      local_dir="${2:?missing value for --local-dir}"
      shift 2
      ;;
    --remote-dir)
      remote_dir="${2:?missing value for --remote-dir}"
      shift 2
      ;;
    --days)
      days="${2:?missing value for --days}"
      shift 2
      ;;
    --force)
      force=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$alice_host" || -z "$bob_host" ]]; then
  echo "error: --alice and --bob are required" >&2
  usage >&2
  exit 2
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: required command not found: openssl" >&2
  exit 1
fi

if ! [[ "$days" =~ ^[0-9]+$ ]] || [[ "$days" -lt 1 ]]; then
  echo "error: --days must be a positive integer" >&2
  exit 2
fi

cert_path="${local_dir}/cert.pem"
key_path="${local_dir}/key.pem"

mkdir -p "$local_dir"

if [[ "$force" -eq 1 ]]; then
  rm -f "$cert_path" "$key_path"
fi

if [[ ! -f "$cert_path" || ! -f "$key_path" ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$key_path" \
    -out "$cert_path" \
    -subj "/CN=sdsp-mpc-demo" \
    -days "$days" \
    >/dev/null 2>&1
  chmod 600 "$key_path"
  chmod 644 "$cert_path"
else
  echo "Reusing existing $cert_path and $key_path"
fi

ssh_opts=(-o StrictHostKeyChecking=no)
if [[ -n "$ssh_key" ]]; then
  ssh_opts+=(-i "$ssh_key")
fi

copy_to_host() {
  local host="$1"
  local target="${ssh_user}@${host}"

  ssh "${ssh_opts[@]}" "$target" "mkdir -p '$remote_dir' && chmod 700 '$remote_dir'"
  scp "${ssh_opts[@]}" "$cert_path" "$key_path" "${target}:${remote_dir}/"
  ssh "${ssh_opts[@]}" "$target" "chmod 644 '$remote_dir/cert.pem' && chmod 600 '$remote_dir/key.pem'"
}

copy_to_host "$alice_host"
copy_to_host "$bob_host"

cat <<EOF

Distributed TLS material installed on Alice and Bob.

Add these arguments to both Alice and Bob ols_regression.py commands:

  --tls-cert ${remote_dir}/cert.pem \\
  --tls-key ${remote_dir}/key.pem \\
  --tls-ca ${remote_dir}/cert.pem

EOF
