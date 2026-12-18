#!/usr/bin/env python3
"""SP8DE Quantelope ML-DSA-65 keypair generator (hybrid-at-birth).

Runs inside the quantelope-node image — uses the chain's own native crypto
library, so keys are exactly what the chain expects. Your private seed never
leaves this machine; only the PUB_MLDSA65_ public key is printed for submission
to the faucet.

Usage (on your machine, in the directory where you want the key files):
  docker run --rm --user "$(id -u):$(id -g)" --network none \
      -v "$PWD:/out" --entrypoint python3 \
      quantelope-node:v1.0.3-pqc /out/mldsa_keygen.py myaccount

  --user makes the seed files owned by you, not root.
  --network none is deliberate: key generation needs no network, ever.

Produces two keypairs (hot 'active' + cold 'owner', mirroring the K1 keys):
  myaccount.active.mldsa65.seed   <- 32-byte hex seed, KEEP SECRET (hot)
  myaccount.owner.mldsa65.seed    <- 32-byte hex seed, KEEP SECRET (cold, offline!)
and prints the two public keys for the faucet claim.

SAFETY: refuses to run if either output file already exists — re-running for
the same account name would otherwise silently destroy the previous keys.
"""
import ctypes, secrets, os, sys, pathlib

def keypair_from_seed(seed):
    lib = ctypes.CDLL("/usr/lib/libquantelope_core.so")
    lib.quantelope_mldsa65_keypair_from_seed.argtypes = [ctypes.c_char_p]*4
    lib.quantelope_mldsa65_keypair_from_seed.restype = ctypes.c_int32
    lib.quantelope_format_pub_mldsa65.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.quantelope_format_pub_mldsa65.restype = ctypes.c_int32
    pk = ctypes.create_string_buffer(1952)
    sk = ctypes.create_string_buffer(4032)
    com = ctypes.create_string_buffer(33)
    rc = lib.quantelope_mldsa65_keypair_from_seed(seed, pk, sk, com)
    if rc != 0:
        raise RuntimeError(f"keygen failed rc={rc}")
    pub = ctypes.create_string_buffer(128)
    n = lib.quantelope_format_pub_mldsa65(com, pub, 128)
    if n <= 0:
        raise RuntimeError("pubkey formatting failed")
    return pub.value.decode("ascii")

def write_secret_excl(path, seed):
    # O_EXCL: fail loudly rather than truncate an existing key — keys are irreproducible.
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, seed.hex().encode() + b"\n")
    finally:
        os.close(fd)

def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "account"
    outdir = pathlib.Path("/out") if pathlib.Path("/out").is_dir() else pathlib.Path(".")
    targets = [outdir / f"{label}.{kind}.mldsa65.seed" for kind in ("active", "owner")]
    existing = [str(t) for t in targets if t.exists()]
    if existing:
        print(f"ERROR: refusing to overwrite existing key file(s): {', '.join(existing)}", file=sys.stderr)
        print("Re-running keygen for the same account name would destroy those keys.", file=sys.stderr)
        print("If you really want fresh keys, move the old files aside first (and be sure", file=sys.stderr)
        print("the account they control is not relying on them).", file=sys.stderr)
        sys.exit(2)
    result = {}
    for kind in ("active", "owner"):
        seed = secrets.token_bytes(32)
        pub = keypair_from_seed(seed)
        write_secret_excl(outdir / f"{label}.{kind}.mldsa65.seed", seed)
        result[kind] = pub
    print(f"mldsa_active_pubkey={result['active']}")
    print(f"mldsa_owner_pubkey={result['owner']}")
    print(f"# seed files written (mode 0600) — back up the OWNER seed offline,", file=sys.stderr)
    print(f"# it is the cold recovery key for this account's PQ half.", file=sys.stderr)

if __name__ == "__main__":
    main()
