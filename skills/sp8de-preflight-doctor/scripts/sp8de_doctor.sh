#!/usr/bin/env bash
# SP8DE Read-Only Host Preflight Doctor (Linux / macOS)
# Invariants: 100% read-only, zero secrets read or printed, zero pipe-to-shell, JSON output.
set -euo pipefail
set +x
umask 077

JSON_MODE=1
SKIP_NETWORK=0
RPC_PROBE_URL="${SP8DE_RPC_PROBE_URL:-https://rpc.testnet.sp8de.com/v1/chain/get_info}"
SNAPSHOT_PROBE_URL="${SP8DE_SNAPSHOT_PROBE_URL:-https://snapshots.testnet.sp8de.com/latest-manifest.json}"

usage() {
  cat <<'EOF'
Usage: sp8de_doctor.sh [--json] [--skip-network] [--help]

Read-only SP8DE host readiness audit outputting strict JSON covering:
  - OS, kernel, CPU arch, CPU cores, RAM, free disk space
  - NTP/Chrony clock skew (< 250 ms required for 500 ms Savanna blocks)
  - Docker + Docker Compose v2 + docker group membership
  - Physical QCicada USB devices (/dev/ttyUSB*, /dev/ttyACM*), dialout group, udev rules
  - OpenSSL RIPEMD-160 (rmd160) support
  - Local port availability (9876, 8888, 8080, 7852, 7855, 7860)
  - Outbound HTTPS reachability to testnet RPC and snapshots manifest
  - Role eligibility matrix + remediation commands
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json)
      JSON_MODE=1
      shift
      ;;
    --skip-network)
      SKIP_NETWORK=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      printf '{"ok":false,"error":"unknown_option","option":"%s"}\n' "${1//\"/}" >&2
      exit 2
      ;;
  esac
done

# Reject any accidental secret pattern in CLI or environment variables (HR-01)
if [[ -n "${SP8DE_PRIVKEY:-}" ]]; then
  printf '{"ok":false,"error":"secret_firewall_blocked","exit_code":30}\n' >&2
  exit 30
fi

OS_KERNEL="$(uname -s 2>/dev/null || printf 'unknown')"
KERNEL_RELEASE="$(uname -r 2>/dev/null || printf 'unknown')"
ARCH="$(uname -m 2>/dev/null || printf 'unknown')"
OS_ID="unknown"
OS_VERSION="unknown"
OS_CODENAME="unknown"

if [[ -f /etc/os-release ]]; then
  OS_ID="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release || printf 'unknown')"
  OS_VERSION="$(awk -F= '/^VERSION_ID=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release || printf 'unknown')"
  OS_CODENAME="$(awk -F= '/^VERSION_CODENAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release || printf 'unknown')"
elif [[ "${OS_KERNEL}" == "Darwin" ]]; then
  OS_ID="macos"
  OS_VERSION="$(sw_vers -productVersion 2>/dev/null || printf 'unknown')"
fi

CPU_CORES=0
if command -v nproc >/dev/null 2>&1; then
  CPU_CORES="$(nproc 2>/dev/null || printf '0')"
elif command -v sysctl >/dev/null 2>&1; then
  CPU_CORES="$(sysctl -n hw.ncpu 2>/dev/null || printf '0')"
fi

RAM_MB=0
if [[ -r /proc/meminfo ]]; then
  RAM_KB="$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo || printf '0')"
  RAM_MB=$(( RAM_KB / 1024 ))
elif command -v sysctl >/dev/null 2>&1; then
  RAM_BYTES="$(sysctl -n hw.memsize 2>/dev/null || printf '0')"
  RAM_MB=$(( RAM_BYTES / 1048576 ))
fi

DISK_FREE_GB=0
if command -v df >/dev/null 2>&1; then
  DISK_AVAIL_KB="$(df -Pk . 2>/dev/null | awk 'NR==2{print $4}' || printf '0')"
  if [[ "${DISK_AVAIL_KB}" =~ ^[0-9]+$ ]]; then
    DISK_FREE_GB=$(( DISK_AVAIL_KB / 1048576 ))
  fi
fi

# Clock / NTP skew inspection (< 250 ms required for 500 ms Savanna block times)
NTP_SYNCED="unknown"
NTP_SKEW_MS="-1"
if command -v chronyc >/dev/null 2>&1; then
  CHRONY_OUT="$(chronyc tracking 2>/dev/null || true)"
  if [[ -n "${CHRONY_OUT}" ]]; then
    NTP_SYNCED="true"
    NTP_SKEW_MS="$(printf '%s\n' "${CHRONY_OUT}" | awk '/System time/{val=$4; if (val < 0) val = -val; printf "%.2f", val * 1000; exit}' || printf '-1')"
  fi
elif command -v timedatectl >/dev/null 2>&1; then
  if timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -qi '^yes$'; then
    NTP_SYNCED="true"
  else
    NTP_SYNCED="false"
  fi
fi

# Docker & Docker Compose v2
DOCKER_INSTALLED="false"
DOCKER_RUNNING="false"
DOCKER_COMPOSE_V2="false"
DOCKER_GROUP_MEMBER="false"
if command -v docker >/dev/null 2>&1; then
  DOCKER_INSTALLED="true"
  if docker info >/dev/null 2>&1; then
    DOCKER_RUNNING="true"
  fi
  if docker compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE_V2="true"
  fi
fi
if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx 'docker'; then
  DOCKER_GROUP_MEMBER="true"
fi

# QCicada USB devices, dialout group, and udev rule
QCICADA_DEVICES_CSV=""
for devpath in /dev/ttyUSB* /dev/ttyACM*; do
  if [[ -e "${devpath}" ]]; then
    if [[ -z "${QCICADA_DEVICES_CSV}" ]]; then
      QCICADA_DEVICES_CSV="${devpath}"
    else
      QCICADA_DEVICES_CSV="${QCICADA_DEVICES_CSV},${devpath}"
    fi
  fi
done
DIALOUT_MEMBER="false"
if id -nG 2>/dev/null | tr ' ' '\n' | grep -qx 'dialout'; then
  DIALOUT_MEMBER="true"
fi
UDEV_RULE_PRESENT="false"
if [[ -f /etc/udev/rules.d/99-sp8de-qcicada.rules ]]; then
  UDEV_RULE_PRESENT="true"
fi

# OpenSSL rmd160 provider check
RMD160_OK="false"
PYTHON_BIN=""
for cand in python3 python; do
  if command -v "${cand}" >/dev/null 2>&1; then
    if "${cand}" -c "import sys; raise SystemExit(0 if sys.version_info[0] >= 3 else 1)" >/dev/null 2>&1; then
      PYTHON_BIN="${cand}"
      break
    fi
  fi
done

if [[ -n "${PYTHON_BIN}" ]]; then
  if "${PYTHON_BIN}" -c "import hashlib; assert hashlib.new('ripemd160', b'sp8de').hexdigest() == '733b007b08f52fa12e7cc534981ff97d7d16a4ec'" >/dev/null 2>&1; then
    RMD160_OK="true"
  fi
elif command -v openssl >/dev/null 2>&1; then
  if printf 'sp8de' | openssl dgst -rmd160 >/dev/null 2>&1; then
    RMD160_OK="true"
  fi
fi

# Outbound HTTPS reachability (TLS 1.2+ strictly, zero pipe-to-shell)
RPC_REACHABLE="skipped"
SNAPSHOT_REACHABLE="skipped"
if [[ "${SKIP_NETWORK}" -eq 0 ]]; then
  if command -v curl >/dev/null 2>&1; then
    if curl --proto '=https' --tlsv1.2 -fsS --max-time 5 "${RPC_PROBE_URL}" >/dev/null 2>&1; then
      RPC_REACHABLE="true"
    else
      RPC_REACHABLE="false"
    fi
    if curl --proto '=https' --tlsv1.2 -fsS --max-time 5 "${SNAPSHOT_PROBE_URL}" >/dev/null 2>&1; then
      SNAPSHOT_REACHABLE="true"
    else
      SNAPSHOT_REACHABLE="false"
    fi
  else
    RPC_REACHABLE="curl_missing"
    SNAPSHOT_REACHABLE="curl_missing"
  fi
fi

# Emit strict structured JSON via Python if available (with exact TCP port bind probe), else pure Bash fallback
if [[ -n "${PYTHON_BIN}" ]]; then
  "${PYTHON_BIN}" - \
    "${OS_KERNEL}" "${KERNEL_RELEASE}" "${ARCH}" "${OS_ID}" "${OS_VERSION}" "${OS_CODENAME}" \
    "${CPU_CORES}" "${RAM_MB}" "${DISK_FREE_GB}" \
    "${NTP_SYNCED}" "${NTP_SKEW_MS}" \
    "${DOCKER_INSTALLED}" "${DOCKER_RUNNING}" "${DOCKER_COMPOSE_V2}" "${DOCKER_GROUP_MEMBER}" \
    "${QCICADA_DEVICES_CSV}" "${DIALOUT_MEMBER}" "${UDEV_RULE_PRESENT}" \
    "${RMD160_OK}" "${RPC_REACHABLE}" "${SNAPSHOT_REACHABLE}" <<'PY'
import datetime
import json
import socket
import sys

(
    os_kernel, kernel_release, arch, os_id, os_version, os_codename,
    cpu_cores_s, ram_mb_s, disk_free_gb_s,
    ntp_synced, ntp_skew_ms_s,
    docker_installed, docker_running, docker_compose_v2, docker_group_member,
    qcicada_csv, dialout_member, udev_rule_present,
    rmd160_ok, rpc_reachable, snapshot_reachable,
) = sys.argv[1:22]

def to_bool(val: str) -> bool:
    return val.lower() == "true"

cpu_cores = int(cpu_cores_s) if cpu_cores_s.isdigit() else 0
ram_gb = round((int(ram_mb_s) if ram_mb_s.isdigit() else 0) / 1024.0, 2)
disk_free_gb = int(disk_free_gb_s) if disk_free_gb_s.isdigit() else 0
try:
    ntp_skew_ms = float(ntp_skew_ms_s)
except ValueError:
    ntp_skew_ms = -1.0

qcicada_ports = [p for p in qcicada_csv.split(",") if p]

ports = {}
for port in (9876, 8888, 8080, 7852, 7855, 7860):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        ports[str(port)] = "available"
    except OSError:
        ports[str(port)] = "in_use"
    finally:
        sock.close()

clock_ok = (ntp_synced == "true") and (ntp_skew_ms < 0 or ntp_skew_ms < 250.0)
docker_ok = to_bool(docker_installed) and to_bool(docker_running)

remediation = []
if not docker_ok:
    remediation.append("Install/start Docker Engine + Docker Compose v2 and add user to docker group: sudo usermod -aG docker $USER")
if not clock_ok:
    remediation.append("Enable Chrony NTP sync (< 250 ms skew required for 500 ms Savanna blocks): sudo apt-get install -y chrony && sudo systemctl enable --now chrony")
if not to_bool(rmd160_ok):
    remediation.append("Enable OpenSSL 3.x legacy provider (rmd160) via scoped OPENSSL_CONF=/etc/sp8de/openssl-legacy.cnf (see failure_catalog.md)")
if not qcicada_ports:
    remediation.append("Plug in a physical qrng.xyz QCicada USB stick (/dev/ttyUSB0 or /dev/ttyACM0) to unlock the QRNG Generator role")
if qcicada_ports and not to_bool(dialout_member):
    remediation.append("Add operator user to dialout group: sudo usermod -a -G dialout $USER (then re-login)")
if qcicada_ports and not to_bool(udev_rule_present):
    remediation.append("Install /etc/udev/rules.d/99-sp8de-qcicada.rules via launcher/launch-generator.sh --hardened")

obs_reasons = []
if cpu_cores < 2:
    obs_reasons.append("requires >= 2 vCPU")
if ram_gb < 7.5:
    obs_reasons.append("requires >= 8 GB RAM")
if disk_free_gb < 50:
    obs_reasons.append("requires >= 50 GB free SSD/NVMe")
if not docker_ok:
    obs_reasons.append("requires running Docker daemon")

val_reasons = []
if cpu_cores < 4:
    val_reasons.append("requires >= 4 vCPU")
if ram_gb < 15.0:
    val_reasons.append("requires >= 16 GB RAM")
if disk_free_gb < 150:
    val_reasons.append("requires >= 150 GB free NVMe")
if not docker_ok:
    val_reasons.append("requires running Docker daemon")
if not clock_ok:
    val_reasons.append("requires NTP/Chrony sync with < 250 ms skew")

gen_reasons = []
if not qcicada_ports:
    gen_reasons.append("requires physical qrng.xyz QCicada USB serial device")

cluster_reasons = []
if cpu_cores < 8:
    cluster_reasons.append("requires >= 8 vCPU")
if ram_gb < 30.0:
    cluster_reasons.append("requires >= 32 GB RAM")
if disk_free_gb < 200:
    cluster_reasons.append("requires >= 200 GB free NVMe")
if not (docker_ok and to_bool(docker_compose_v2)):
    cluster_reasons.append("requires Docker Engine + Docker Compose v2")

report = {
    "ok": True,
    "schema_version": "1.0.0",
    "read_only": True,
    "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "os": {
        "kernel": os_kernel,
        "kernel_release": kernel_release,
        "id": os_id,
        "version": os_version,
        "codename": os_codename,
    },
    "arch": arch,
    "cpu_cores": cpu_cores,
    "ram_gb": ram_gb,
    "disk_free_gb": disk_free_gb,
    "clock": {
        "ntp_synced": ntp_synced,
        "skew_ms": None if ntp_skew_ms < 0 else ntp_skew_ms,
        "savanna_250ms_ok": clock_ok,
    },
    "docker": {
        "installed": to_bool(docker_installed),
        "running": to_bool(docker_running),
        "compose_v2": to_bool(docker_compose_v2),
        "docker_group_member": to_bool(docker_group_member),
    },
    "qcicada_ports": qcicada_ports,
    "usb_access": {
        "dialout_group_member": to_bool(dialout_member),
        "udev_rule_present": to_bool(udev_rule_present),
    },
    "openssl_rmd160_ok": to_bool(rmd160_ok),
    "ports": ports,
    "network": {
        "rpc_testnet_https": rpc_reachable,
        "snapshots_testnet_https": snapshot_reachable,
    },
    "role_eligibility": {
        "observer": {"eligible": len(obs_reasons) == 0, "blockers": obs_reasons},
        "savanna_validator": {"eligible": len(val_reasons) == 0, "blockers": val_reasons},
        "generator": {"eligible": len(gen_reasons) == 0, "blockers": gen_reasons},
        "testnet_cluster": {"eligible": len(cluster_reasons) == 0, "blockers": cluster_reasons},
        "ai_agent_wallet": {"eligible": True, "blockers": []},
    },
    "remediation": remediation,
}
print(json.dumps(report, indent=2))
PY
else
  # Pure-Bash JSON fallback when python3 is not yet installed
  TS_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ" 2>/dev/null || printf '1970-01-01T00:00:00Z')"
  printf '{"ok":true,"schema_version":"1.0.0","read_only":true,"timestamp_utc":"%s","os":{"kernel":"%s","id":"%s","version":"%s"},"arch":"%s","cpu_cores":%s,"ram_mb":%s,"disk_free_gb":%s,"docker":{"installed":%s,"running":%s,"compose_v2":%s},"openssl_rmd160_ok":%s,"remediation":["Install Python 3 for complete port and role-eligibility checks"]}\n' \
    "${TS_UTC}" "${OS_KERNEL}" "${OS_ID}" "${OS_VERSION}" "${ARCH}" "${CPU_CORES}" "${RAM_MB}" "${DISK_FREE_GB}" \
    "${DOCKER_INSTALLED}" "${DOCKER_RUNNING}" "${DOCKER_COMPOSE_V2}" "${RMD160_OK}"
fi
