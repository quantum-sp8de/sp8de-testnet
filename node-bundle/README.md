# Run a Sync Node — SP8DE Quantelope Testnet

## Read this first: stock Spring 1.0.5 will NOT work

This chain's blocks carry **hybrid ML-DSA-65 + K1 signatures** and `0x5051`
Dual-QC finality extensions. Stock Spring nodeos has no ML-DSA verifier and
will reject or stall on these blocks. Sync nodes must run the **quantelope
build** — same Spring 1.0.x lineage plus the post-quantum validation layer.

(Read-only clients — cleos, eosjs, wharfkit — are unaffected by this and work
fine against the public RPC for everything except hybrid-account signing.)

## What you need

- Linux x86_64 host, Docker, ~15 GB free disk is enough with the shipped default
  `block-log-retain-blocks = 500000` (~3 days of blocks, ~7-8 GB steady-state);
  a full-archive node needs the growth budget instead, stable bandwidth
- The quantelope image: `quantelope-v1.2.2-pqc-docker.tar.gz`
  (see the release page: https://github.com/quantum-sp8de/sp8de-testnet/releases)
- `genesis.json` from this packet — byte-exact, do not reformat
- Outbound TCP to the public p2p seed (see below)

## Install

```bash
# 1. load the image
gunzip -c quantelope-v1.2.2-pqc-docker.tar.gz | docker load
docker images | grep quantelope     # expect quantelope-node:v1.2.2-pqc

# 2. lay out the node directory
mkdir -p sp8de-node/data sp8de-node/config
cp genesis.json sp8de-node/config/
cp config/config.ini sp8de-node/config/config.ini

# 3. hand the directories to the container's unprivileged user — nodeos must
# WRITE to both (protocol_features/ under config, everything under data) and a
# read-only or wrongly-owned mount crash-loops it at startup. The image's user
# is uid 10001 (sp8de):
sudo chown -R 10001:10001 sp8de-node/config sp8de-node/data
# (rootless-docker users instead: skip the chown and add `user: "0:0"` to the
# compose service — on rootless, container root IS your host user, so the node
# stays effectively unprivileged either way.)

# 4. run
docker compose -f docker-compose.syncnode.yml up -d
```

## Verify sync

```bash
# your node's local RPC — use localhost, NOT 127.0.0.1 (see Host-header note below)
curl -s http://localhost:8888/v1/chain/get_info | python3 -m json.tool | head -8
```

Healthy sync: `chain_id` = `225325e62dbf0a96…` and `head_block_num` within a
few blocks of the public RPC's:

```bash
curl -s https://rpc-testnet.sp8de.com/v1/chain/get_info | grep head_block_num
```

First sync replays the chain from genesis — minutes, not hours (the chain is
young; this window is the easy time to join).

## What your node is (and is not)

- A **sync/observer node**: validates every block, every hybrid signature,
  every finality certificate — the strongest trustless verification position
  short of producing.
- Not a producer: block production on this testnet is currently the operator
  mesh. Producer onboarding is a separate conversation — a working sync node
  with demonstrated uptime is the prerequisite.

## Operational notes

- nodeos validates the HTTP `Host` header strictly, and the v1.2.x build rejects
  IP-literal Host values CATEGORICALLY — even an exact alias entry does not help
  (verified on the live build). Always query via `http://localhost:8888`; if your
  scripts use another hostname, add it to the `http-alias` list in config.ini.
  This is a deliberate anti-DNS-rebinding control, not a bug.
- The data directory grows **~2.5 GB/day** at current chain traffic (measured on
  the live hybrid chain, Dec 2026) — the compose file binds it outside the
  container, prune is your choice.
- The shipped config prunes the block log to the most recent ~500k blocks
  (~3 days) — steady-state disk stays bounded around ~7-8 GB instead of growing
  ~2.5 GB/day forever. The seed and validators retain full history. Delete the
  `block-log-retain-blocks` line if you want a full archive — then budget the
  growth rate instead. Container logs are likewise bounded (50 MB x 3) in compose.
- Container-file ownership: the node runs unprivileged as uid 10001 inside the
  container; files in `data/` and `config/` will appear owned by that uid on the
  host. This is expected — cleanup with sudo if ever needed.
- State history is OFF in the reference config — enable it only if you need
  deep-history queries; it multiplies disk use.

## The p2p seed

`p2p-testnet.sp8de.com:9876` — operated on the same edge that serves the
public RPC. If the seed is unreachable, check the testnet status channel /
operator notes first; a seed rotation or a second community seed is the
fix-forward path, never a hardcoded mesh peer.
