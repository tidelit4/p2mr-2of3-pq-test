#!/usr/bin/env python3
"""Turn out/results.json (real spends) + out/bench.json (+ out/native/bench.json) into the report tables.

Budget model (CHECKSIGMUX leaf 0xc2, pqc-workgroup/CHECKSIGMUX @ae38afd0, "Sigops Budget"):
  per-input budget = 50 + serialized witness bytes; each verified signature debits a scheme-defined cost.
  No PQ scheme BIP defines a cost yet, so two pricing regimes are compared:
  calibrated : cost = ceil(50 * t_verify / t_schnorr)  (BIP-342's "50 units ~ one Schnorr verify")
               -> worst block stays at today's level; a spend whose costs exceed its budget must pad its witness.
  flat50+cache: cost = 50 for every scheme + AntoineP's valid-signature cache (Delving t/3338 #200, 2026-12-11)
               -> every verification needs its own signature on the witness stack:
                  N = min(W/50, W/(sig+1)), worst block = N * t_verify.
Both regimes are governed by one number, the per-byte ratio
  r = (t_verify / (sig_bytes + 1)) / (t_schnorr / 50)
r <= 1  <=> calibrated cost <= the signature's own budget contribution (never needs padding)
        <=> under flat50+cache its worst block is no slower than today's Schnorr worst block (W/50 * t_schnorr).
SHRINCS has no C implementation; its verify time = SHA-256 compressions counted on our real signatures (midstate
variant, as in the draft's tables) x a measured SHA-256 time: one-shot 55-byte call (upper) and streaming (lower).
NAEST has no implementation; rows marked "est." use published sizes and 2 x the measured base-FAEST verify time
(NAEST authors, Delving t/3139 #3: runtime "roughly linear with the number of AES computations").
"""
import json, math, os, sys
OUT = sys.argv[1] if len(sys.argv) > 1 else "out"
R = json.load(open(os.path.join(OUT, "results.json")))
BENCH = {"default": json.load(open(os.path.join(OUT, "bench.json")))["median"]}
if os.path.exists(os.path.join(OUT, "native", "bench.json")):
    BENCH["native"] = json.load(open(os.path.join(OUT, "native", "bench.json")))["median"]
W = 4_000_000          # block weight; witness bytes weigh 1 WU each (upper bound for a one-input attack block)
P2TR_VB = 154          # 1-in/2-out P2TR key-path spend (616 WU)
FAEST = ("faest_128f", "faest_128s", "faest_em_128f", "faest_em_128s")
NAEST = {  # name: (sig bytes, base FAEST, source of the size)
    "NAEST-128f (est.)": (7210, "faest_128f", "NAEST authors, t/3139 #1 table"),
    "NAEST-128s (est.)": (5386, "faest_128s", "pharlow Lead lead_0mxef56b9b9118a50a7947746"),
    "NAEST-EM-128f (est.)": (5530, "faest_em_128f", "tranduy-pq Lead lead_0mxfu3n0lcded4ddac43a5e5a"),
}
g = R["shrincs_growth"]
sh_sf0 = next(r["shrincs_verify_compressions"][1] for r in R["runs"] if r.get("shrincs_state_ctr") == 0 and "shrincs_verify_compressions" in r)
sh_sl = next(x["verify_compressions"][1] for x in g if x["state_ctr"] is None)
L, A = [], {"builds": {}, "spends": []}
P = lambda s="": L.append(s)

def verifiers(B):
    ts, one, bulk = B["schnorr_verify_us"], B["sha256_block_ns"], B.get("sha256_bulk_block_ns", B["sha256_block_ns"])
    v = {"BIP-340 Schnorr (libsecp256k1)": (64, ts, "measured")}
    for label, sig, comp in (("SHRINCS stateful, ctr 0", 548, sh_sf0), ("SHRINCS stateful, draft max", 4619, 509),
                             ("SHRINCS stateless, this sig", 5777, sh_sl), ("SHRINCS stateless, draft max", 5777, 2792)):
        v[label] = (sig, comp * one / 1000, f"{comp} C x {one:.0f} ns (lower bound {comp * bulk / 1000:.1f} us)")
    v["ML-DSA-44 (liboqs)"] = (2420, B["ml_dsa_44"]["verify_us"], "measured")
    for k in FAEST:
        v[k.upper().replace("_", "-") + " (faest-ref)"] = (B[k]["sig"], B[k]["verify_us"], "measured")
    for name, (sig, base, src) in NAEST.items():
        v[name] = (sig, 2 * B[base]["verify_us"], f"2 x {base}; size: {src}")
    return v

for build, B in BENCH.items():
    ts = B["schnorr_verify_us"]
    unit = ts / 50
    P(f"### Verifiers, {build} build (CI runner, one core, median of 3 interleaved rounds)")
    P()
    P(f"Schnorr {ts:.1f} us -> one budget unit = {unit:.3f} us. SHA-256: one-shot 55 B call {B['sha256_block_ns']:.0f} ns, "
      f"streaming {B.get('sha256_bulk_block_ns', float('nan')):.1f} ns per compression.")
    P()
    P("| Verifier | Sig B | Verify us | x Schnorr | r = us/B / unit | Calibrated cost | Self-funding (cost <= sig+1) | Worst block flat 50, no cache | Worst block flat 50 + sig cache | Max verify for r<=1 | Basis |")
    P("|---|---|---|---|---|---|---|---|---|---|---|")
    A["builds"][build] = {"schnorr_us": ts, "sha_oneshot_ns": B["sha256_block_ns"], "sha_bulk_ns": B.get("sha256_bulk_block_ns"), "verifiers": {}}
    for name, (s, t, basis) in verifiers(B).items():
        cal = math.ceil(50 * t / ts)
        r = (t / (s + 1)) / unit
        nc = W / 50 * t / 1e6
        cache = min(W / 50, W / (s + 1)) * t / 1e6
        tmax = (s + 1) * unit
        A["builds"][build]["verifiers"][name] = {"sig": s, "verify_us": round(t, 2), "x_schnorr": round(t / ts, 2), "r": round(r, 3),
            "cost_calibrated": cal, "self_funding": cal <= s + 1, "worst_flat50_nocache_s": round(nc, 2),
            "worst_flat50_cache_s": round(cache, 2), "max_verify_us_for_r1": round(tmax, 1), "basis": basis}
        P(f"| {name} | {s:,} | {t:,.1f} | {t/ts:.2f} | {r:.2f} | {cal:,} | {'yes' if cal <= s + 1 else 'NO'} | {nc:,.1f} s | {cache:,.2f} s | {tmax:,.0f} us | {basis} |")
    P()
    P(f"Today's worst block (Schnorr, cost 50, no cache): {W/50*ts/1e6:.2f} s. Calibrated pricing holds every scheme to that by construction.")
    P()

# ---- spends (default build sets the calibrated cost)
B = BENCH["default"]; ts = B["schnorr_verify_us"]
cal = {"ML-DSA-44": math.ceil(50 * B["ml_dsa_44"]["verify_us"] / ts)}
for k in FAEST:
    cal[k] = math.ceil(50 * B[k]["verify_us"] / ts)
P("### Real spends (1 input -> 2 P2MR outputs, SIGHASH_ALL), every one validated by the P2MR + 0xC2 interpreter")
P()
P("Calibrated cost from the default build. Padding = witness bytes a spender must add so 50 + witness >= total cost (1 WU per byte).")
P()
P("| AES leg | Design | Spend | SHRINCS ctr | Depth | Leaf B | Witness B | WU | vB | x P2TR | Max element | Fits 6,000 B | Budget | Calibrated cost | Padding | Effective vB |")
P("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for r in R["runs"]:
    budget = r["validation"]["budget_initial"]
    cost = 0
    for name, slen, ok, _c in r["validation"]["verified"]:
        if name == "SHRINCS":
            cost += math.ceil(50 * r["shrincs_verify_compressions"][1] * B["sha256_block_ns"] / 1000 / ts)
        elif name == "ML-DSA-44":
            cost += cal["ML-DSA-44"]
        else:
            cost += cal[r["aes_leg"]]
    pad = max(0, cost - budget)
    eff = (r["weight"] + pad + 3) // 4
    ctr = "stateless" if r["shrincs_state_ctr"] is None and "S" in r["sig_lens_with_hashtype"] else (r["shrincs_state_ctr"] if r["shrincs_state_ctr"] is not None else "-")
    A["spends"].append({**{k: r[k] for k in ("aes_leg", "design", "label", "depth", "leaf_script_len", "witness_bytes", "weight", "vsize",
                                             "max_element", "fits_6000_cap", "fits_400k_WU", "txid", "wtxid", "valid", "files")},
                        "shrincs_ctr": ctr, "budget": budget, "calibrated_cost": cost, "padding": pad, "effective_vsize": eff})
    P(f"| {r['aes_leg']} | {r['design']} | {r['label']} | {ctr} | {r['depth']} | {r['leaf_script_len']:,} | {r['witness_bytes']:,} | {r['weight']:,} | "
      f"{r['vsize']:,} | {r['vsize']/P2TR_VB:.2f} | {r['max_element']:,} | {'yes' if r['fits_6000_cap'] else 'NO'} | {budget:,} | {cost:,} | {pad:,} | {eff:,} |")
P()
P(f"Valid spends: {sum(r['valid'] for r in R['runs'])}/{len(R['runs'])}. Negative tests: {sum(n['as_expected'] for n in R['negative_tests'])}/{len(R['negative_tests'])} behaved as expected.")
P(f"ML-DSA-44 cross-check (liboqs vs dilithium-py): {R.get('mldsa_crosscheck')}")
P(f"Self-test vs official BIP-360 vectors: {R['selftest']}")
P("SHRINCS stateful signature size by state counter (real signatures): " + ", ".join(f"{x['state_ctr']}: {x['sig_len']} B" for x in g if x["state_ctr"] is not None)
  + f"; stateless {sh_sl} C / {next(x['sig_len'] for x in g if x['state_ctr'] is None)} B.")
open(os.path.join(OUT, "analysis.md"), "w").write("\n".join(L) + "\n")
json.dump(A, open(os.path.join(OUT, "analysis.json"), "w"), indent=1)
print("\n".join(L))
