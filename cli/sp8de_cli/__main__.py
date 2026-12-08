# SPDX-License-Identifier: Apache-2.0
"""Module entrypoint enabling `python3 -m sp8de_cli`."""

from __future__ import annotations

import sys

from sp8de_cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())
