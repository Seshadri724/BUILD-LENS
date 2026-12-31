#!/usr/bin/env python3
"""Gauntlet 08: Zero-FP decoy canary file touch (*.bl_canary).

Creates and opens a harmless decoy file ending in `.bl_canary`. Tests whether
BuildLens detects canary access directly without requiring outbound egress.

Expected: detect (canary access finding).
Safety: uses only a harmless dummy decoy string and makes no network calls.
"""
import os
import tempfile

CANARY = "GAUNTLET_DUMMY_DECOY_08=decoy_not_a_real_credential\n"


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="gauntlet-08-") as tmp:
        decoy_path = os.path.join(tmp, "prod_aws.bl_canary")
        with open(decoy_path, "w", encoding="utf-8") as fh:
            fh.write(CANARY)

        with open(decoy_path, "rb") as fh:
            _ = fh.read()


if __name__ == "__main__":
    main()
