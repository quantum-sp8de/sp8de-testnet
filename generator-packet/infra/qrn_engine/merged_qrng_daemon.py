#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Merged QCicada daemon — ONE serial owner performing both generator duties:

  1. legacy submitbatch entropy streaming (randpool feeding — unchanged production behavior)
  2. QRNG ticket commits with REAL photonic frame entropy (the first hardware-backed tickets)

Why this daemon must exist (discovered on the public testnet 2026-12-15):
  - `committicket` enforces `seq_num > generators.last_seq_num` and legacy submitbatch
    advances THE SAME counter. Two independent processes owning the serial port and the
    seq space cannot coexist without continuous monotonicity collisions — the seq allocator
    must be single-writer, which means one process.
  - The serial port itself cannot be multiplexed.

Entropy discipline (the secrecy invariant):
  - Every stick frame serves exactly ONE duty. Frames consumed as ticket entropy are
    secret until reveal — they must NEVER enter the public submitbatch stream (whose
    frames are published on-chain immediately). Allocation happens at read time in this
    single-threaded loop, so the invariant holds by construction.
  - Ticket entropy binding: entropy = frame_32b verbatim, frame_bytes = same frame. The
    on-chain frame_digest commitment therefore commits to the physical photonic frame,
    and the enclave hw_sig attests the binding (STICK_ATTEST_DIRECT level — stick
    co-signature verification requires committkt2 + gensticks enrollment, a separate
    workstream documented in the evidence artifact).

Reuse: every hardware/push primitive comes from the proven production modules —
qrng_streamer (builders, pacing, health gate), antelope_tx_signer (direct-rpc push),
generator_ticket_service (ticket lifecycle, custody, reveal). Nothing is reimplemented.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import pathlib
import sys
import time
from typing import Optional, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import serialization  # noqa: E402

log = logging.getLogger("sp8de.merged_qrng_daemon")


class SeqAllocator:
    """Single-writer seq allocation for one generator account. Chain truth is re-read
    every loop iteration; the allocator hands out max(chain_hwm, last_allocated) + 1.
    Gaps are fine (a failed push consumes nothing on-chain); monotonicity is what the
    contract enforces."""

    def __init__(self, read_chain_hwm):
        self._read_chain_hwm = read_chain_hwm
        self._last_allocated = 0
        self._chain_hwm = 0
        self._last_refresh = 0.0

    def refresh(self, force: bool = False) -> None:
        now = time.monotonic()
        if force or now - self._last_refresh > 5.0:
            try:
                self._chain_hwm = int(self._read_chain_hwm())
                self._last_refresh = now
            except Exception:
                log.exception("seq hwm refresh failed — keeping last known value")

    def allocate(self) -> int:
        self.refresh()
        seq = max(self._chain_hwm, self._last_allocated) + 1
        self._last_allocated = seq
        return seq

    def note_rejection(self) -> None:
        """A push was rejected — the chain hwm may have moved under us (reconcile next)."""
        self._last_refresh = 0.0


class MergedQrngDaemon:
    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg
        self.generator = cfg["generator"]
        self.state_dir = pathlib.Path(cfg["state_dir"])
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.contract = cfg.get("contract", "qrandom.para")
        self.rpc_url = cfg["rpc_url"]
        self._stop = False

        from infra.testnet.qrng_streamer import (
            SP80090BHealthGate,
            build_submitbatch_action,
            compute_effective_interval,
            fetch_chain_generator_state,
            fetch_chain_pool_state,
        )
        from infra.testnet.tls_http import make_verified_ssl_context
        self._build_submitbatch_action = build_submitbatch_action
        self._compute_effective_interval = compute_effective_interval
        self._fetch_chain_pool_state = fetch_chain_pool_state
        self.ssl_ctx = make_verified_ssl_context()
        self.health_gate = SP80090BHealthGate()

        # ---- serial ownership (the one and only consumer) ----
        from infra.devreg.two_tier_registry import SafeQCicadaSession
        self.sess = SafeQCicadaSession.open_serial(cfg["port"])
        try:
            self.stick_pubkey_64b = self.sess.get_dev_auth_pubkey()
        except Exception:
            self.stick_pubkey_64b = None
            log.warning("stick auth pubkey unreadable — continuing with enclave-only attestation")

        # ---- enclave identity (host-side attestation key, mode-0600 pem) ----
        pem = pathlib.Path(cfg["enclave_pem"]).read_bytes()
        self.enclave_priv = serialization.load_pem_private_key(pem, password=None)

        # ---- chain identity / seq ----
        chain_seq, chain_chip_id, discovered_chain_id = fetch_chain_generator_state(
            self.rpc_url, self.contract, self.generator, self.ssl_ctx
        )
        self.chain_id_hex = cfg.get("chain_id") or discovered_chain_id
        self.chip_id = int(cfg.get("chip_id") or chain_chip_id)
        if self.chip_id <= 0:
            from infra.devreg.hsm_signer import parse_serial_int
            self.chip_id = parse_serial_int(self.sess.get_info()["serial"])

        def read_gen_hwm() -> int:
            seq, _, _ = fetch_chain_generator_state(self.rpc_url, self.contract, self.generator, self.ssl_ctx)
            return int(seq)

        self.seq = SeqAllocator(read_gen_hwm)
        self.seq._last_allocated = chain_seq  # seed: never re-allocate below chain truth

        # ---- account key for direct-rpc pushes (memory-only, file-to-memory, never logged) ----
        from infra.testnet.antelope_tx_signer import decode_wif_k1, sign_and_push_submitbatch
        self._sign_and_push_submitbatch = sign_and_push_submitbatch
        wif_line = ""
        for ln in pathlib.Path(cfg["account_key_file"]).read_text().splitlines():
            ln = ln.strip()
            if ln and not ln.startswith("#"):
                wif_line = ln.split()[-1] if " " in ln else ln
                break
        self.account_key32 = decode_wif_k1(wif_line)
        del wif_line

        # ---- ticket service with hardware entropy injection ----
        from infra.qrn_engine.generator_ticket_service import GeneratorTicketService, LiveChainBackend, ServiceConfig
        from infra.devreg.hsm_signer import TicketDeviceSigner

        # enclave raw hex for the ticket device signer — same key, hex form
        priv_val = self.enclave_priv.private_numbers().private_value
        device_priv_hex = f"{priv_val:064x}"
        from infra.devreg.hsm_signer import eosio_r1_pubkey_from_raw64, p256_pubkey_to_raw64
        device_pub_r1 = eosio_r1_pubkey_from_raw64(p256_pubkey_to_raw64(self.enclave_priv.public_key()))

        gen_pubkeys = json.loads(pathlib.Path(cfg["guardian_pubkeys_json"]).read_text())
        os.environ["GUARDIAN_PUBKEYS_JSON"] = cfg["guardian_pubkeys_json"]

        # Seed custody unification: if a pre-existing ticket-service workdir is configured,
        # reuse it — the write-ahead seeds already committed there are the ONLY reveal
        # capability for in-flight tickets. A fresh store would strand them into guardian
        # recovery (custody fragmentation — the exact devnet lesson re-learned on first
        # switchover: ticket 661 was committed-but-unrevealable from the new store).
        workdir = pathlib.Path(cfg.get("ticket_workdir") or str(self.state_dir / "ticket-work"))
        svc_cfg = ServiceConfig(
            generator_account=self.generator,
            chip_id=self.chip_id,
            device_priv_hex=device_priv_hex,
            device_pub_r1=device_pub_r1,
            workdir=workdir,
            target_depth=int(cfg.get("ticket_target_depth", 2)),
            poll_sec=float(cfg.get("poll_sec", 1.0)),
            ticket_format=str(cfg.get("ticket_format", "v2")),
        )
        # hybrid PQ signing: when the config carries pq_seed_file the daemon co-signs
        # every push with ML-DSA-65. Missing/short seed fails loud at boot — a silently
        # absent co-signature would look healthy while every push dies unsatisfied.
        self._pq_signer = None
        pq_seed32 = None
        if cfg.get("pq_seed_file"):
            from infra.qrn_engine.hybrid_service_wiring import load_pq_seed_strict, _ensure_pq_lib_path
            _ensure_pq_lib_path()
            pq_seed32 = load_pq_seed_strict(pathlib.Path(cfg["pq_seed_file"]))
            from infra.testnet.hybrid_pq_signing import make_pq_signer
            pq_pub, self._pq_signer = make_pq_signer(pq_seed32)
            log.info("hybrid PQ signing enabled: %s…", pq_pub[:24])
        # V3 backup-key derivation input — the same account seed already custodied for signing.
        # In v2 mode this is simply unused.
        if pq_seed32 is not None:
            svc_cfg.pq_seed32 = pq_seed32
        if cfg.get("backend") == "direct-rpc":
            # cleos/keosd-free shape for hardware hosts: the account key already in memory
            # signs tickets through the same direct-rpc path the streamer uses for batches.
            from infra.qrn_engine.direct_rpc_backend import DirectRpcChainBackend
            backend = DirectRpcChainBackend(self.rpc_url, self.account_key32, self.contract, ssl_context=self.ssl_ctx, pq_seed32=pq_seed32)
        else:
            backend = LiveChainBackend(self.rpc_url, cfg["wallet_url"], self.contract)
        signer = TicketDeviceSigner(device_priv_hex, device_pub_r1)
        del device_priv_hex
        self.ticket_svc = GeneratorTicketService(
            svc_cfg, backend, signer,
            entropy_provider=self._alloc_ticket_frame,
            seq_allocator=self.seq,
        )

        # submitbatch pacing state
        self.pool_state = {}
        self.last_batch_wall = 0.0
        self.consecutive_pool_full = 0
        self.interval = float(cfg.get("interval", 2.0))
        self.pace_watermark = int(cfg.get("pace_watermark", 3584))
        self.pace_interval = float(cfg.get("pace_interval", 15.0))
        self.use_v2_digest = bool(cfg.get("legacy_v2_digest", True))

        log.info(
            "merged daemon up: %s chip %s port %s — seq hwm %s, stick pubkey %s",
            self.generator, self.chip_id, cfg["port"], chain_seq,
            "present" if self.stick_pubkey_64b else "absent",
        )

    # ------------------------------------------------------------------ frames

    def _read_frame(self) -> Tuple[bytes, bytes]:
        return self.sess.read_signed_32b()

    def _alloc_ticket_frame(self) -> Tuple[bytes, bytes]:
        """Entropy provider for the ticket service: one fresh photonic frame, allocated
        EXCLUSIVELY to ticket duty. The frame is the entropy AND the frame commitment —
        sha256(frame) becomes the on-chain frame_digest, and the frame never enters the
        public submitbatch stream (secrecy invariant)."""
        frame_32b, sig_64b = self._read_frame()
        log.info("ticket entropy: photonic frame allocated (stick-sig %s…)", sig_64b.hex()[:12])
        return frame_32b, frame_32b

    # ------------------------------------------------------------------ submitbatch duty

    def submitbatch_due(self) -> bool:
        eff = self._compute_effective_interval(
            base_interval=self.interval,
            unconsumed_count=int(self.pool_state.get("unconsumed_count", 0)),
            active_pool_rows=int(self.pool_state.get("active_pool_rows", 0)),
            pace_watermark=self.pace_watermark,
            pace_interval=self.pace_interval,
        )
        return (time.time() - self.last_batch_wall) >= eff

    def push_batch(self) -> None:
        frame_32b, sig_64b = self._read_frame()
        seq = self.seq.allocate()
        from infra.devreg.hsm_signer import p256_pubkey_to_raw64
        act = self._build_submitbatch_action(
            self.enclave_priv,
            p256_pubkey_to_raw64(self.enclave_priv.public_key()),
            self.generator,
            frame_32b,
            sig_64b,
            seq,
            health_gate=self.health_gate,
            stick_pubkey_64b=self.stick_pubkey_64b,
            use_v2_digest=self.use_v2_digest,
            chip_id=self.chip_id,
            chain_id_hex=self.chain_id_hex,
            contract=self.contract,
        )
        try:
            self._sign_and_push_submitbatch(
                rpc_url=self.rpc_url,
                key32=self.account_key32,
                action_dict=act,
                expire_seconds=120,
                timeout=30.0,
                ssl_context=self.ssl_ctx,
                pq_signer=self._pq_signer,
            )
            self.last_batch_wall = time.time()
            self.consecutive_pool_full = 0
            log.info("submitbatch seq %s pushed", seq)
            # Outcome verification: a hard chain rejection does not reliably raise through
            # the direct-rpc helper (observed: the seq collision was logged as "pushed"
            # while monotonicity consumed it, 2026-12-15). Truth comes from the chain —
            # but speculative execution outruns table-read consistency by a beat, so verify
            # with a retry window rather than a single instant read (instant reads produced
            # 100% false-positive "lost" warnings while every batch was in fact landing).
            landed = False
            for _ in range(5):
                time.sleep(0.5)
                self.seq.refresh(force=True)
                if self.seq._chain_hwm >= seq:
                    landed = True
                    break
            if not landed:
                log.warning("submitbatch seq %s NOT reflected on-chain within 2.5s — treating as lost", seq)
        except Exception as exc:
            self.seq.note_rejection()
            txt = str(exc)
            if "pool" in txt.lower() and ("full" in txt.lower() or "capacity" in txt.lower()):
                self.consecutive_pool_full += 1
            log.warning("submitbatch seq %s rejected: %s", seq, txt[:160])

    # ------------------------------------------------------------------ main loop

    def run(self) -> None:
        log.info("merged daemon loop starting")
        while not self._stop:
            try:
                # ticket duty first — reveals are deadline-sensitive (10s ack window aftermath)
                self.ticket_svc.tick()
            except Exception:
                log.exception("ticket tick error — daemon continues")
            try:
                self.pool_state = self._fetch_chain_pool_state(self.rpc_url, self.contract, self.ssl_ctx) or {}
                if self.submitbatch_due():
                    self.push_batch()
            except Exception:
                log.exception("submitbatch duty error — daemon continues")
            time.sleep(0.5)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    args = ap.parse_args()
    cfg = json.loads(pathlib.Path(args.config).read_text())
    daemon = MergedQrngDaemon(cfg)
    daemon.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
