#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Deploy an SP8DE Savanna testnet SYNC/OBSERVER node on a Linux host
# (written for `quantra`, works on any x86_64 Linux with nodeos installed).
#
# What it does:
#   1. Locates nodeos (native Antelope Spring install)
#   2. Installs config + genesis under /var/lib/sp8de/sync-node/
#   3. Installs sp8de-nodeos-run.sh wrapper + systemd unit
#   4. Starts the node and verifies it is syncing from the public seed
#
# What it does NOT do:
#   - No keys are generated, imported, or stored. This is a read/observer
#     node only; producing requires the separate producer onboarding flow
#     (see docs/JOIN_TESTNET.md PATH A).
#   - Does not open inbound RPC beyond loopback (p2p 9876 listens publicly
#     so other nodes can peer with us).
#
# Usage (on the target machine, as a sudo-capable user):
#   tar xzf sp8de-quantra-node-bundle.tar.gz
#   cd sp8de-quantra-node
#   sudo ./deploy_quantra_node.sh
#
# Re-run is safe (idempotent): existing chain data is preserved.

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

BUNDLE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX=/usr/local
SYNC_ROOT=/var/lib/sp8de/sync-node
CONFIG_DIR="${SYNC_ROOT}/config"
DATA_DIR="${SYNC_ROOT}/data"
SEED="p2p.testnet.sp8de.com:9876"
RPC="http://127.0.0.1:8888"

log()  { printf '[deploy] %s\n' "$*"; }
die()  { printf '[deploy] FATAL: %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run with sudo"

# --- 1. locate nodeos -------------------------------------------------------
NODEOS=""
for cand in /usr/local/bin/nodeos /opt/Antelope/bin/nodeos \
            /opt/antelope/bin/nodeos "$HOME/antelope/bin/nodeos"; do
  [[ -x "$cand" ]] && NODEOS="$cand" && break
done
if [[ -z "$NODEOS" ]]; then
  NODEOS="$(command -v nodeos || true)"
fi
[[ -n "$NODEOS" && -x "$NODEOS" ]] || die "nodeos not found. Install Antelope Spring 1.0.x first (quantra previously ran a native Spring BP — check /usr/local/bin, /opt/Antelope, or ~/antelope)."
NODEOS_VER="$("$NODEOS" --version 2>/dev/null | head -1 || echo unknown)"
log "nodeos: $NODEOS ($NODEOS_VER)"

# --- 2. dirs + config -------------------------------------------------------
install -d -m 0755 "${CONFIG_DIR}" "${DATA_DIR}"

if [[ ! -f "${CONFIG_DIR}/config.ini" ]]; then
  install -m 0644 "${BUNDLE_DIR}/sp8de-sync-node.ini" "${CONFIG_DIR}/config.ini"
  log "installed config.ini"
else
  log "config.ini exists — keeping it (edit p2p-peer-address to add seeds)"
fi

if [[ ! -f "${CONFIG_DIR}/genesis.json" ]]; then
  install -m 0644 "${BUNDLE_DIR}/genesis.json" "${CONFIG_DIR}/genesis.json"
  log "installed genesis.json"
fi

# chown to a dedicated unprivileged user if present, else root
RUN_USER="sp8de"
if ! id "${RUN_USER}" >/dev/null 2>&1; then
  useradd --system --home-dir "${SYNC_ROOT}" --shell /usr/sbin/nologin "${RUN_USER}" 2>/dev/null || RUN_USER="root"
fi
chown -R "${RUN_USER}:${RUN_USER}" "${SYNC_ROOT}"

# --- 3. wrapper + systemd unit ----------------------------------------------
install -m 0755 "${BUNDLE_DIR}/sp8de-nodeos-run.sh" "${PREFIX}/bin/sp8de-nodeos-run.sh"
# wrapper execs bare `nodeos`; pin the resolved absolute path so systemd
# does not depend on PATH lookup.
sed -i "s|^exec nodeos |exec ${NODEOS} |" "${PREFIX}/bin/sp8de-nodeos-run.sh"
grep -q "exec ${NODEOS}" "${PREFIX}/bin/sp8de-nodeos-run.sh" \
  || die "failed to pin nodeos path in wrapper"

install -m 0644 "${BUNDLE_DIR}/sp8de-sync-node.service" /etc/systemd/system/sp8de-sync-node.service
systemctl daemon-reload
systemctl enable --now sp8de-sync-node.service
log "systemd unit enabled+started"

# --- 4. verify ---------------------------------------------------------------
sleep 5
for i in $(seq 1 24); do
  INFO="$(curl -fsS --max-time 3 "${RPC}/v1/chain/get_info" 2>/dev/null || true)"
  if [[ -n "${INFO}" ]]; then
    HEAD="$(printf '%s' "${INFO}" | grep -o '"head_block_num":[0-9]*' | head -1 | cut -d: -f2)"
    LIB="$(printf '%s' "${INFO}" | grep -o '"last_irreversible_block_num":[0-9]*' | head -1 | cut -d: -f2)"
    log "RPC up — head_block_num=${HEAD:-?} lib=${LIB:-?} (seed=${SEED})"
    if [[ -n "${HEAD}" && "${HEAD}" -gt 100 ]]; then
      log "SYNCING OK. Logs: journalctl -u sp8de-sync-node -f"
      log "Local RPC: ${RPC}  (loopback only)"
      exit 0
    fi
  fi
  sleep 5
done
log "WARN: node started but head not advancing yet — check 'journalctl -u sp8de-sync-node -n 100'"
log "Common causes: p2p seed unreachable, genesis mismatch, still in snap-sync."
exit 0
