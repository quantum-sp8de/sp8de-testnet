---
name: sp8de-run-node
description: Deploy and verify an SP8DE Savanna testnet sync/observer node on Linux — bundle install, systemd service, p2p sync from the public seed, local RPC verification, and optional producer-onboarding path. Load when a user wants to run a node for the SP8DE testnet.
---

# SP8DE Testnet — Run a Sync/Observer Node

Deploys a full-validation observer node that syncs from the public seed
`p2p-testnet.sp8de.com:9876` and serves local RPC on `127.0.0.1:8888`.
The node holds **no keys** and cannot sign or produce anything.

Prerequisite skill: `sp8de-join-testnet` (role detection + custody rules).

## REBIRTH REVISION (2026-12-17) — read before anything else

The chain was reborn post-quantum-from-genesis (chain id `225325e62dbf0a96…`).
**Stock Antelope Spring nodeos — including 1.0.5 — CANNOT sync this chain.**
Blocks carry hybrid ML-DSA-65+K1 signatures and `0x5051` Dual-QC finality
extensions that stock nodeos cannot validate. Sync nodes MUST run the
**quantelope build**, distributed as a docker image with the joiner packet:

- primary path: `artifacts/testnet/joiner-packet/` — `docs/run-sync-node.md`,
  docker-compose + reference config + byte-exact genesis, image
  `quantelope:v1.0.3-pqc` (~97 MB compressed tarball)
- the bare-metal systemd flow below remains valid in its operational logic
  (ports, verification, layout) but only with a quantelope nodeos binary —
  treat it as the advanced path, docker as the default

## 0. Preconditions

- Linux x86_64 (tested path). Windows → WSL2 or VM.
- Docker (default path) OR a quantelope `nodeos` binary (advanced path).
  If neither: STOP — do not install stock Spring, it cannot validate this chain.
- ~60 GB free disk (chain grows; `state_history_plugin` is the heavy part).
- Passwordless or interactive `sudo` for the systemd install step (advanced path).

## 1. Get the public node bundle

The bundle contains only public configuration and genesis data — no keys:

```text
genesis.json                  # live-chain genesis public data
sp8de-sync-node.ini           # config.ini — p2p seed, loopback RPC, plugins
sp8de-nodeos-run.sh           # wrapper: --genesis-json only on first boot
sp8de-sync-node.service       # hardened systemd unit
deploy_quantra_node.sh        # idempotent installer + verification
```

Preferred source for an external user: the sanitized public packet
`artifacts/testnet/public_joiner_packet/node-bundle/` (or the tarball built
from that packet). Internal repo source: `infra/boot/external_nodes/`.

Install layout on the target machine:

```bash
mkdir -p /tmp/sp8de-packet ~/sp8de-node
tar xzf sp8de-public-testnet-joiner-packet.tar.gz -C /tmp/sp8de-packet
cd /tmp/sp8de-packet/public_joiner_packet
sha256sum -c SHA256SUMS.txt
cp node-bundle/* ~/sp8de-node/
cd ~/sp8de-node
chmod +x deploy_sp8de_sync_node.sh sp8de-nodeos-run.sh
```

If the user cannot verify the bundle hash, pause and get a correct copy; do
not improvise a genesis file.

## 2. Pre-flight checks (run, show output)

```bash
nodeos --version                    # must be Spring 1.0.x
df -h /var/lib | tail -1            # >60G free
ss -tlnp | grep -E ':9876|:8888' || echo "ports free"
curl -s --max-time 5 https://rpc-testnet.sp8de.com/v1/chain/get_info \
  | grep -o '"head_block_num":[0-9]*'   # seed is live
```

If `:9876` or `:8888` are already bound, ask the user — do NOT kill
unknown processes.

## 3. Install

```bash
cd ~/sp8de-node
sudo ./deploy_quantra_node.sh
```

The script: locates `nodeos`, installs config+genesis to
`/var/lib/sp8de/sync-node/`, installs the wrapper to
`/usr/local/bin/sp8de-nodeos-run.sh`, installs + enables
`sp8de-sync-node.service`, then polls `get_info` until
`head_block_num > 100`.

**If nodeos is not at a standard path** the script fails with a clear
message — find it (`which nodeos`, `ls /opt/Antelope/bin`, `find / -name
nodeos -type f 2>/dev/null | head`) and either symlink into
`/usr/local/bin` or tell the user to adjust `NODEOS` detection.

## 4. Verify sync (mandatory — show the user)

```bash
systemctl status sp8de-sync-node --no-pager | head -15
curl -s http://127.0.0.1:8888/v1/chain/get_info | python3 -m json.tool \
  | grep -E 'head_block_num|last_irreversible|chain_id'
journalctl -u sp8de-sync-node -n 50 --no-pager | grep -iE 'connect|sync|error'
```

Pass criteria:
- `chain_id` == `225325e62dbf0a968ff3fdda0f6c02a1a0730a121183dd6f8c6c402fe21c3296`
- `head_block_num` within ~50 of `https://rpc-testnet.sp8de.com`'s head and **advancing**
- No repeating `fork`/`validation` errors in the journal

First sync from genesis takes a while (hundreds of MB→GB of blocks).
`read-mode=head` + `validation-mode=full` is the safe default; the node
verifies every block. If disk pressure appears, the user may drop
`state_history_plugin` from `config.ini` and `systemctl restart` —
history queries then 404 but sync is lighter.

## 5. Useful operations (give these to the user)

```bash
journalctl -u sp8de-sync-node -f          # live logs
systemctl restart sp8de-sync-node         # restart (genesis NOT re-passed)
curl -s http://127.0.0.1:8888/v1/chain/get_info   # local RPC
# expose RPC beyond loopback ONLY if user asks: edit
# /var/lib/sp8de/sync-node/config/config.ini
# http-server-address = 0.0.0.0:8888  then restart
```

## 6. Optional: become a block producer

Only after the node syncs cleanly. This is a **governance action** —
route to `docs/JOIN_TESTNET.md` §2b and the operators:

1. User generates a producer keypair **on their machine**
   (`cleos create key --to-console`) — private key never leaves.
2. User submits ONLY the public key + desired producer name to operators.
3. Operators execute `regproducer` + schedule update signed by `eosio`.
4. User then configures `producer_plugin` + `--producer-name` + signer
   config locally. NEVER put keys on the command line; use a mode-0600
   key-file/keosd flow.

Until scheduled, the node is a read replica — that is a perfectly good
contribution.

## 7. Troubleshooting

| Symptom | Check |
|---|---|
| `genesis mismatch` / `irreversible fork` | Wrong genesis.json — must be the public bundle's live-chain genesis, unmodified |
| `head_block_num` stuck at 0/1 | p2p seed unreachable: `nc -zv p2p-testnet.sp8de.com 9876`; check local firewall/ISP |
| `get_info` connection refused | Service not up: `systemctl status`; journal for plugin errors |
| Sync very slow | Normal for full validation + state_history; ensure >100Mbit and SSD |
| `state_history` errors | Remove `plugin = eosio::state_history_plugin` from config.ini, restart |
