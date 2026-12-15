#!/usr/bin/env python3
"""Same-core, interleaved timing of every verifier used in the 2-of-3 test, on the CI runner.
Pins to one CPU with taskset when available. Writes out/bench.json and prints raw tool output."""
import json, os, re, shutil, statistics, subprocess, sys
PQ, SECP, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
ROUNDS = int(sys.argv[4]) if len(sys.argv) > 4 else 3
pin = ["taskset", "-c", "1"] if shutil.which("taskset") else []
ALGS = ["ml_dsa_44", "faest_128f", "faest_128s", "faest_em_128f", "faest_em_128s"]
res = {"rounds": [], "pin": " ".join(pin)}
def run(cmd):
    r = subprocess.run(pin + cmd, capture_output=True, text=True)
    out = r.stdout + r.stderr
    print("$", " ".join(cmd)); print(out.strip()); return out
for rnd in range(ROUNDS):
    row = {}
    out = run([SECP, "schnorrsig"])
    m = re.search(r"schnorrsig_verify\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)", out)
    row["schnorr_verify_us"] = float(m.group(2)) if m else None
    out = run([PQ, "sha256", "bench", "3000000"])
    row["sha256_block_ns"] = float(re.search(r"sha256_one_block_ns ([\d.]+)", out).group(1))
    out = run([PQ, "sha256", "bulk", "64"])
    row["sha256_bulk_block_ns"] = float(re.search(r"sha256_bulk_block_ns ([\d.]+)", out).group(1))
    for a in ALGS:
        out = run([PQ, a, "bench", "31" if "128s" in a else "101"])
        m = re.search(r"pk (\d+) sig (\d+) keygen_us ([\d.]+) sign_us ([\d.]+) verify_us ([\d.]+)", out)
        row[a] = {"pk": int(m.group(1)), "sig": int(m.group(2)), "keygen_us": float(m.group(3)),
                  "sign_us": float(m.group(4)), "verify_us": float(m.group(5))}
    res["rounds"].append(row)
med = {k: statistics.median(r[k] for r in res["rounds"]) for k in ("schnorr_verify_us", "sha256_block_ns", "sha256_bulk_block_ns")}
for a in ALGS:
    med[a] = {k: statistics.median(r[a][k] for r in res["rounds"]) for k in ("keygen_us", "sign_us", "verify_us")}
    med[a].update(pk=res["rounds"][0][a]["pk"], sig=res["rounds"][0][a]["sig"])
res["median"] = med
json.dump(res, open(os.path.join(OUT, "bench.json"), "w"), indent=1)
print(json.dumps(med, indent=1))
