#!/usr/bin/env bash
# Wrapper for native nodeos on external sync nodes.
# Mirrors infra/boot/savanna/spring-node-entry.sh semantics:
# --genesis-json is required ONLY when the chain has not been initialized yet
# (no blocks.log). Passing it on an existing chain is avoided.
set -euo pipefail
set +x
umask 077

guard_no_secret_in_argv() {
  set +x
  local arg
  for arg in "$@"; do
    case "${arg}" in
      --privkey|--privkey=*|--private-key|--private-key=*|--signature-provider|--signature-provider=*)
        printf 'FATAL [ERR_SECRET_IN_ARGV=30]: CLI key/signature-provider flags are forbidden; use 0600 key files.\n' >&2
        exit 30
        ;;
    esac
    if [[ "${arg}" =~ (^|[^1-9A-HJ-NP-Za-km-z])5[HJK][1-9A-HJ-NP-Za-km-z]{49}($|[^1-9A-HJ-NP-Za-km-z]) ]] \
       || [[ "${arg}" =~ PVT_(K1|R1|WA)_[1-9A-HJ-NP-Za-km-z]{20,} ]] \
       || [[ "${arg}" =~ PW5[1-9A-HJ-NP-Za-km-z]{45,60} ]]; then
      printf 'FATAL [ERR_SECRET_IN_ARGV=30]: Secret pattern detected in CLI arguments.\n' >&2
      exit 30
    fi
  done
}

guard_no_secret_in_argv "$@"

DATA_DIR="${SP8DE_SYNC_DATA_DIR:-/var/lib/sp8de/sync-node/data}"
CONFIG_DIR="${SP8DE_SYNC_CONFIG_DIR:-/var/lib/sp8de/sync-node/config}"
GENESIS_PATH="${SP8DE_GENESIS_JSON:-${CONFIG_DIR}/genesis.json}"

mkdir -p "${DATA_DIR}" "${CONFIG_DIR}"

declare -a EXTRA_ARGS=()
if [[ ! -f "${DATA_DIR}/blocks/blocks.log" ]]; then
  if [[ ! -f "${GENESIS_PATH}" ]]; then
    echo "FATAL: no blocks.log and genesis.json missing at ${GENESIS_PATH}" >&2
    exit 1
  fi
  EXTRA_ARGS+=("--genesis-json=${GENESIS_PATH}")
  echo "[sp8de-sync-node] first boot: initializing chain from ${GENESIS_PATH}"
fi

exec nodeos \
  --data-dir="${DATA_DIR}" \
  --config-dir="${CONFIG_DIR}" \
  "${EXTRA_ARGS[@]}" \
  "$@"
