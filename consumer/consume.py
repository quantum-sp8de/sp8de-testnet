#!/usr/bin/env python3
"""Launcher for the SP8DE testnet reference consumer.
Usage: python consume.py <command>  (try: python consume.py --help)
Requires: pip install base58 ecdsa
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from infra.qrn_engine.qrng_consumer import main

if __name__ == "__main__":
    raise SystemExit(main())
