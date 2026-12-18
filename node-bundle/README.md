# Run a Sync Node — SP8DE Quantelope Testnet

## Read this first: stock Spring 1.0.5 will NOT work

This chain's blocks carry **hybrid ML-DSA-65 + K1 signatures** and `0x5051`
Dual-QC finality extensions. Stock Spring nodeos has no ML-DSA verifier and
will reject or stall on these blocks. Sync nodes must run the **quantelope
build** — same Spring 1.0.x lineage plus the post-quantum validation layer.

(Read-only clients — cleos, eosjs, wharfkit — are unaffected by this and work
fine against the public RPC for everything except hybrid-account signing.)

## What you need

- Linux x86_64 host, Docker, ~20 GB free disk, stable bandwidth
- The quantelope image: `quantelope-v1.0.3-pqc-docker.tar.gz`
  (distributed with this packet's release — see the release page)
- `genesis.json` from this packet — byte-exact, do not reformat
- Outbound TCP to the public p2p seed (see below)

## Install

```bash
# 1. load the image
gunzip -c quantelope-v1.0.3-pqc-docker.tar.gz | docker load
docker tag quantelope-node:v1.0.3-pqc quantelope:v1.0.3-pqc   # the tarball loads as quantelope-node
docker images | grep quantelope     # expect quantelope:v1.0.3-pqc

# 2. lay out the node directory
mkdir -p sp8de-node/data sp8de-node/config
cp genesis.json sp8de-node/config/
cp config/config.ini sp8de-node/config/config.ini

# 3. run
docker compose -f docker-compose.syncnode.yml up -d
```

## Verify sync

```bash
# your node's local RPC (host-validated — use the alias header or localhost exactly as configured)
curl -s http://127.0.0.1:8888/v1/chain/get_info | python3 -m json.tool | head -8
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

- nodeos validates the HTTP `Host` header against its `--http-alias` list —
  if your scripts hit the RPC with a hostname, add it to the aliases in
  config.ini or use `127.0.0.1` exactly. This is a deliberate anti-DNS-rebinding
  control, not a bug.
- The data directory grows ~1 GB/day at current chain traffic when fully
  hybrid — the compose file binds it outside the container, prune is your choice.
- State history is OFF in the reference config — enable it only if you need
  deep-history queries; it multiplies disk use.

## The p2p seed

`p2p-testnet.sp8de.com:9876` — operated on the same edge that serves the
public RPC. If the seed is unreachable, check the testnet status channel /
operator notes first; a seed rotation or a second community seed is the
fix-forward path, never a hardcoded mesh peer.
