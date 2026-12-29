#!/usr/bin/env python3
"""
Generate entry/src/main/resources/rawfile/weak_certs.json from a local copy of
https://github.com/hannob/passportcerts.

Security & Privacy:
- Reads ONLY public X.509 certificate files (*.crt).
- NEVER reads *.key files or exports any private keys.
- Recovers shared weak primes purely from public RSA moduli via pairwise GCD.
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Any


def run_openssl(args: list[str]) -> str:
    return subprocess.check_output(["openssl", *args], text=True, stderr=subprocess.PIPE)


def parse_cert(cert_path: str, category: str) -> dict[str, Any]:
    fp_out = run_openssl(["x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"])
    fp_match = re.search(r"Fingerprint=([0-9A-Fa-f:]+)", fp_out)
    if not fp_match:
        raise ValueError(f"Could not parse SHA-256 fingerprint from {cert_path}")
    fingerprint = fp_match.group(1).replace(":", "").upper()

    serial_out = run_openssl(["x509", "-in", cert_path, "-noout", "-serial"])
    serial_match = re.search(r"serial=([0-9A-Fa-f]+)", serial_out)
    if not serial_match:
        raise ValueError(f"Could not parse serial from {cert_path}")
    serial = serial_match.group(1).lstrip("0").upper() or "0"

    subject_out = run_openssl(["x509", "-in", cert_path, "-noout", "-subject", "-nameopt", "RFC2253"]).strip()
    if subject_out.startswith("subject="):
        subject_out = subject_out[len("subject="):]
    subject = subject_out.strip()

    issuer_out = run_openssl(["x509", "-in", cert_path, "-noout", "-issuer", "-nameopt", "RFC2253"]).strip()
    if issuer_out.startswith("issuer="):
        issuer_out = issuer_out[len("issuer="):]
    issuer = issuer_out.strip()

    mod_out = run_openssl(["x509", "-in", cert_path, "-noout", "-modulus"])
    mod_match = re.search(r"Modulus=([0-9A-Fa-f]+)", mod_out)
    modulus = int(mod_match.group(1), 16) if mod_match else None

    return {
        "file": os.path.basename(cert_path),
        "category": category,
        "fingerprint": fingerprint,
        "serial": serial,
        "subject": subject,
        "issuer": issuer,
        "modulus": modulus,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate entry/src/main/resources/rawfile/weak_certs.json from hannob/passportcerts"
    )
    parser.add_argument(
        "source_dir",
        nargs="?",
        default=os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "build", "passportcerts")),
        help="Path to local hannob/passportcerts copy (default: build/passportcerts)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=os.path.abspath(
            os.path.join(
                os.path.dirname(__file__),
                "..",
                "entry",
                "src",
                "main",
                "resources",
                "rawfile",
                "weak_certs.json",
            )
        ),
        help="Output JSON path (default: entry/src/main/resources/rawfile/weak_certs.json)",
    )
    args = parser.parse_args()

    if not os.path.isdir(args.source_dir):
        print(f"Error: source directory not found: {args.source_dir}", file=sys.stderr)
        return 1

    categories = ("fermat", "gcd", "roca")
    certs: list[dict[str, Any]] = []

    for category in categories:
        pattern = os.path.join(args.source_dir, category, "*.crt")
        for cert_path in sorted(glob.glob(pattern)):
            certs.append(parse_cert(cert_path, category))

    if not certs:
        print(f"Error: no .crt files found under {args.source_dir}", file=sys.stderr)
        return 1

    # Recover shared weak primes purely from public moduli via pairwise GCD
    moduli = [(c["file"], c["modulus"]) for c in certs if c["modulus"] is not None]
    shared_primes: set[int] = set()
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            n1 = moduli[i][1]
            n2 = moduli[j][1]
            if n1 == n2:
                continue
            g = math.gcd(n1, n2)
            if g > 1 and g != n1 and g != n2:
                shared_primes.add(g)

    affected_fingerprints = sorted({c["fingerprint"] for c in certs})
    affected_serials = sorted({c["serial"] for c in certs})
    affected_certs = [
        {
            "fingerprint": c["fingerprint"],
            "serial": c["serial"],
            "category": c["category"],
            "subject": c["subject"],
            "issuer": c["issuer"],
        }
        for c in sorted(certs, key=lambda x: (x["category"], x["fingerprint"]))
    ]
    weak_primes = sorted(f"{p:x}" for p in shared_primes)

    payload = {
        "schema_version": 1,
        "source": "https://github.com/hannob/passportcerts",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "affected_fingerprints": affected_fingerprints,
        "affected_serials": affected_serials,
        "weak_primes": weak_primes,
        "affected_certs": affected_certs,
    }

    os.makedirs(os.path.dirname(args.output), exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
        f.write("\n")

    print(
        f"Generated {args.output}: "
        f"{len(affected_fingerprints)} fingerprints, "
        f"{len(affected_serials)} serials, "
        f"{len(weak_primes)} weak primes."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
