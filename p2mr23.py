#!/usr/bin/env python3
"""
End-to-end test of the 2-of-3 post-quantum P2MR design (SHRINCS / AES-leg / ML-DSA-44).

What it does, with REAL signatures (no size formulas):
  1. Self-tests the P2MR (BIP-360 v0.13.0) tree code and the BIP-341/342 signature message
     against the official BIP-360 vectors (p2mr_construction.json, p2mr_pqc_construction.json,
     p2mr_spending.json: every sigMsg/sigHash).
  2. Generates keys for SHRINCS (shrincs-bip reference impl), ML-DSA-44 (liboqs via pqtool) and
     FAEST (faest-ref via pqtool; FAEST-128f is the scheme NAEST nests, no NAEST code exists).
  3. Builds byte-exact leaf version 0xC2 (CHECKSIGMUX) leaf scripts for design B (three 2-of-2 pair
     leaves) and design A (one CHECKSIGADD 2-of-3 leaf), the P2MR tree, scriptPubKey and address.
  4. Builds a 1-input / 2-output v2 transaction spending the P2MR output, computes the 0xC2
     sighash (hash_type SIGHASH_ALL, key_version = scheme flag), signs with each scheme, assembles
     the witness and serialises the full transaction. Reports exact witness bytes, weight, vsize.
  5. Validates every spend with an independent 0xC2 + P2MR interpreter (control block / Merkle root,
     6,000-byte element cap, sigops budget 50 + witness size, per-scheme verify), and runs negative
     tests (tampered signature, cross-leaf replay, wrong key_version, NAEST-sized element, reserved
     flag before activation).

Scheme flag bytes are PROVISIONAL: no BIP assigns 0xC2 flags to SHRINCS, ML-DSA or FAEST/NAEST yet
(only 0x02 = BIP-340 Schnorr is drafted). Flag values do not change any size.

Usage: python3 p2mr23.py --shrincs PATH/shrincs.py --bip360 PATH/bip-0360/ref-impl --pqtool PATH/pqtool
       [--dry]   (--dry: ML-DSA/FAEST replaced by random bytes of the spec length; sizes only, NOT verified)
"""
import argparse, hashlib, importlib.util, json, os, struct, subprocess, sys, time

# ----------------------------------------------------------------------------- utilities
def sha256(b): return hashlib.sha256(b).digest()
def tagged_hash(tag, data):
    t = sha256(tag.encode()); return sha256(t + t + data)
def cs(n):  # CompactSize
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff: return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)
def ser_bytes(b): return cs(len(b)) + b
def push(data):  # minimal push for data > 16 bytes (all our pushes are keys >= 33 bytes)
    n = len(data)
    if n <= 75: return bytes([n]) + data
    if n <= 0xff: return b"\x4c" + bytes([n]) + data
    if n <= 0xffff: return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data

OP_0, OP_2, OP_NUMEQUAL, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD = 0x00, 0x52, 0x9c, 0xac, 0xad, 0xba
LEAF_C2 = 0xc2
SIGHASH_ALL = 0x01
ELEMENT_CAP_C2 = 6000            # CHECKSIGMUX leaf 0xc2 "Resource limits"
MAX_STANDARD_TX_WEIGHT = 400000  # Bitcoin Core policy
MAX_STACK = 1000

# ------------------------------------------------------------------- BIP-341/342 SigMsg
def sigmsg(tx, in_idx, spent, hash_type, ext_flag, annex=None):
    """BIP-341 SigMsg(hash_type, ext_flag). tx: dict(version, locktime, vin[(txid_le,vout,seq)], vout[(amt,spk)])"""
    assert hash_type in (0, 1, 2, 3, 0x81, 0x82, 0x83)
    out_type = hash_type & 3 if hash_type else 1
    acp = hash_type & 0x80
    m = bytes([hash_type]) + struct.pack("<i", tx["version"]) + struct.pack("<I", tx["locktime"])
    if not acp:
        m += sha256(b"".join(t + struct.pack("<I", v) for t, v, _ in tx["vin"]))
        m += sha256(b"".join(struct.pack("<q", a) for a, _ in spent))
        m += sha256(b"".join(ser_bytes(s) for _, s in spent))
        m += sha256(b"".join(struct.pack("<I", q) for _, _, q in tx["vin"]))
    if out_type not in (2, 3):
        m += sha256(b"".join(struct.pack("<q", a) + ser_bytes(s) for a, s in tx["vout"]))
    m += bytes([ext_flag * 2 + (1 if annex is not None else 0)])
    if acp:
        t, v, q = tx["vin"][in_idx]; a, s = spent[in_idx]
        m += t + struct.pack("<I", v) + struct.pack("<q", a) + ser_bytes(s) + struct.pack("<I", q)
    else:
        m += struct.pack("<I", in_idx)
    if annex is not None:
        m += sha256(ser_bytes(annex))
    if out_type == 3:
        a, s = tx["vout"][in_idx]
        m += sha256(struct.pack("<q", a) + ser_bytes(s))
    return m

def tapscript_ext(leaf_hash, key_version, codesep_pos=0xffffffff):
    return leaf_hash + bytes([key_version]) + struct.pack("<I", codesep_pos)

def sighash_c2(tx, in_idx, spent, hash_type, leaf_hash, key_version, annex=None):
    """CHECKSIGMUX: hash_TapSighash(0x00 || SigMsg(hash_type, 1) || ext), key_version = scheme flag."""
    return tagged_hash("TapSighash", b"\x00" + sigmsg(tx, in_idx, spent, hash_type, 1, annex) + tapscript_ext(leaf_hash, key_version))

def parse_tx(raw):
    i = 0
    def rd(n):
        nonlocal i; b = raw[i:i + n]; i += n; return b
    def rcs():
        b = rd(1)[0]
        if b < 0xfd: return b
        return struct.unpack("<" + {0xfd: "H", 0xfe: "I", 0xff: "Q"}[b], rd({0xfd: 2, 0xfe: 4, 0xff: 8}[b]))[0]
    ver = struct.unpack("<i", rd(4))[0]
    nin = rcs(); vin = []
    for _ in range(nin):
        t = rd(32); v = struct.unpack("<I", rd(4))[0]; rd(rcs()); q = struct.unpack("<I", rd(4))[0]; vin.append((t, v, q))
    nout = rcs(); vout = []
    for _ in range(nout):
        a = struct.unpack("<q", rd(8))[0]; vout.append((a, rd(rcs())))
    lt = struct.unpack("<I", rd(4))[0]
    return {"version": ver, "vin": vin, "vout": vout, "locktime": lt}

# ----------------------------------------------------------------- tx serialisation
def ser_tx(tx, witnesses=None):
    b = struct.pack("<i", tx["version"])
    seg = witnesses is not None
    if seg: b += b"\x00\x01"
    b += cs(len(tx["vin"]))
    for t, v, q in tx["vin"]:
        b += t + struct.pack("<I", v) + b"\x00" + struct.pack("<I", q)
    b += cs(len(tx["vout"]))
    for a, s in tx["vout"]:
        b += struct.pack("<q", a) + ser_bytes(s)
    if seg:
        for w in witnesses:
            b += cs(len(w)) + b"".join(ser_bytes(x) for x in w)
    b += struct.pack("<I", tx["locktime"])
    return b

def ser_witness(w): return cs(len(w)) + b"".join(ser_bytes(x) for x in w)

def weight(tx, witnesses):
    base = len(ser_tx(tx)); total = len(ser_tx(tx, witnesses))
    return base, total, base * 3 + total

# ----------------------------------------------------------------- scheme backends
class Shrincs:
    """SHRINCS via the shrincs-bip Python reference implementation. Counts SHA-256 compressions."""
    def __init__(self, path, flag, sf_structure=(0, 31)):
        spec = importlib.util.spec_from_file_location("shrincs_ref", path)
        self.m = importlib.util.module_from_spec(spec); spec.loader.exec_module(self.m)
        self.flag, self.name = flag, "SHRINCS"
        self.sf_structure = bytes(sf_structure)
        self.compressions = 0
        orig = self.m.sha256
        self.compressions_midstate = 0
        def counting(msg):
            c = (len(msg) + 9 + 63) // 64
            self.compressions += c
            # The draft's tables count compressions with the constant first block pk_seed||0^48 of every
            # tweakable hash precomputed once per key (SHA-256 midstate). Count that variant too.
            self.compressions_midstate += c - (1 if len(msg) >= 64 and msg[16:64] == bytes(48) else 0)
            return orig(msg)
        self.m.sha256 = counting
        self.state_ctr = 0  # number of stateful signatures issued (never decremented)
        self.log = []
    def keygen(self, seed):
        self.compressions = 0; self.compressions_midstate = 0; t = time.time()
        r = self.m.shrincs_keygen(seed, self.sf_structure)
        assert not isinstance(r, self.m.Err)
        self.sk, self.pk = r
        self.keygen_compressions, self.keygen_s = (self.compressions, self.compressions_midstate), time.time() - t
        return self.pk
    def sign(self, msg, stateless=False):
        ctr = None if stateless else self.state_ctr
        sig = self.m.shrincs_sign(msg, b"", self.sk, ctr, None)
        assert not isinstance(sig, self.m.Err), sig
        if not stateless:
            self.log.append((self.state_ctr, len(sig))); self.state_ctr += 1
        return sig
    def verify(self, pk, msg, sig):
        self.compressions = 0; self.compressions_midstate = 0
        ok = self.m.shrincs_verify(msg, sig, b"", pk)
        self.last_verify_compressions = (self.compressions, self.compressions_midstate)
        return ok

class PQTool:
    """ML-DSA-44 (liboqs) / FAEST (faest-ref) through the small C helper pqtool."""
    def __init__(self, exe, alg, flag, name, sizes, dry=False):
        self.exe, self.alg, self.flag, self.name, self.dry = exe, alg, flag, name, dry
        self.pk_len, self.sig_len = sizes
    def _run(self, *args):
        r = subprocess.run([self.exe, self.alg] + list(args), capture_output=True, text=True)
        return r.returncode, r.stdout.strip()
    def keygen(self, seed=None):
        if self.dry:
            self.sk = b""; self.pk = os.urandom(self.pk_len); return self.pk
        rc, out = self._run("keygen"); assert rc == 0, out
        pk, sk = out.split()
        self.pk, self.sk = bytes.fromhex(pk), bytes.fromhex(sk)
        return self.pk
    def sign(self, msg, stateless=False):
        if self.dry: return os.urandom(self.sig_len)
        rc, out = self._run("sign", self.sk.hex(), msg.hex()); assert rc == 0, out
        return bytes.fromhex(out)
    def verify(self, pk, msg, sig):
        if self.dry: return True
        rc, out = self._run("verify", pk.hex(), msg.hex(), sig.hex())
        ok = rc == 0 and out == "OK"
        if self.alg == "ml_dsa_44":   # independent second implementation (pure-Python FIPS 204), if installed
            try:
                from dilithium_py.ml_dsa import ML_DSA_44
                ok2 = bool(ML_DSA_44.verify(pk, msg, sig, ctx=b""))
                XCHECK.append({"pk_sha256": sha256(pk).hex()[:16], "liboqs": ok, "dilithium_py": ok2})
                if ok2 != ok: raise SystemExit("ML-DSA implementations disagree")
            except ImportError:
                pass
        return ok

XCHECK = []

# ----------------------------------------------------------------- 0xC2 + P2MR interpreter
class ScriptFail(Exception): pass

def p2mr_validate(witness, spk, tx, in_idx, spent, schemes, costs, element_cap=ELEMENT_CAP_C2, trace=None):
    """BIP-360 v0.13.0 script validation + CHECKSIGMUX 0xc2 execution for the opcode subset we use.
    schemes: {flag: backend}; costs: {flag: sigops cost}. Returns dict with budget accounting."""
    if not (len(spk) == 34 and spk[0] == 0x52 and spk[1] == 0x20): raise ScriptFail("not P2MR")
    q = spk[2:]
    w = list(witness)
    if len(w) < 2: raise ScriptFail("witness < 2 elements")
    annex = None
    if len(w) >= 3 and w[-1][:1] == b"\x50": annex = w.pop()
    s, c = w[-2], w[-1]; stack = w[:-2]
    if len(c) < 1 or (len(c) - 1) % 32 or (len(c) - 1) // 32 > 128: raise ScriptFail("bad control block length")
    if c[0] & 1 != 1: raise ScriptFail("control byte parity bit must be 1")
    v = c[0] & 0xfe
    k = tagged_hash("TapLeaf", bytes([v]) + ser_bytes(s))
    leaf_hash = k
    for j in range((len(c) - 1) // 32):
        e = c[1 + 32 * j: 33 + 32 * j]
        k = tagged_hash("TapBranch", k + e if k < e else e + k)
    if k != q: raise ScriptFail("Merkle root mismatch")
    if v != LEAF_C2: raise ScriptFail("unexpected leaf version (test only covers 0xc2)")
    for x in stack:
        if len(x) > element_cap: raise ScriptFail(f"initial stack element {len(x)} B > cap {element_cap}")
    budget0 = 50 + len(ser_witness(witness))
    budget = budget0
    pc, verified = 0, []
    def cnum(b):
        if not b: return 0
        n = int.from_bytes(b, "little"); neg = b[-1] & 0x80
        if neg: n &= ~(0x80 << (8 * (len(b) - 1))); n = -n
        return n
    def enc(n):
        if n == 0: return b""
        r, a = bytearray(), abs(n)
        while a: r.append(a & 0xff); a >>= 8
        if r[-1] & 0x80: r.append(0x80 if n < 0 else 0)
        elif n < 0: r[-1] |= 0x80
        return bytes(r)
    def sigop(pubkey, sig):
        nonlocal budget
        if len(pubkey) == 0: raise ScriptFail("empty pubkey")
        if len(sig) == 0: return None                     # empty signature: no check, no cost
        flag, pkd = pubkey[0], pubkey[1:]
        if flag not in schemes: return True               # reserved flag: succeeds unconditionally, no cost
        ht = sig[-1]; sd = sig[:-1]
        if ht not in (1, 2, 3, 0x81, 0x82, 0x83): raise ScriptFail("invalid hash_type")
        msg = sighash_c2(tx, in_idx, spent, ht, leaf_hash, flag, annex)
        ok = schemes[flag].verify(pkd, msg, sd)
        budget -= costs[flag]
        verified.append((schemes[flag].name, len(sig), ok, costs[flag]))
        if budget < 0: raise ScriptFail("sigops budget exceeded")
        if not ok: raise ScriptFail(f"{schemes[flag].name} signature invalid")
        return True
    while pc < len(s):
        op = s[pc]; pc += 1
        if 1 <= op <= 0x4e:
            if op <= 75: n = op
            elif op == 0x4c: n = s[pc]; pc += 1
            elif op == 0x4d: n = struct.unpack("<H", s[pc:pc + 2])[0]; pc += 2
            else: n = struct.unpack("<I", s[pc:pc + 4])[0]; pc += 4
            d = s[pc:pc + n]; pc += n
            if len(d) != n: raise ScriptFail("truncated push")
            if n > element_cap: raise ScriptFail(f"push {n} B > cap")
            stack.append(d)
        elif op == OP_0: stack.append(b"")
        elif 0x51 <= op <= 0x60: stack.append(enc(op - 0x50))
        elif op in (OP_CHECKSIG, OP_CHECKSIGVERIFY):
            if len(stack) < 2: raise ScriptFail("stack underflow")
            pk = stack.pop(); sg = stack.pop()
            r = sigop(pk, sg)
            res = b"\x01" if r else b""
            if op == OP_CHECKSIGVERIFY:
                if not r: raise ScriptFail("CHECKSIGVERIFY failed")
            else: stack.append(res)
        elif op == OP_CHECKSIGADD:
            if len(stack) < 3: raise ScriptFail("stack underflow")
            pk = stack.pop(); n = stack.pop(); sg = stack.pop()
            if len(n) > 4: raise ScriptFail("n > 4 bytes")
            r = sigop(pk, sg)
            stack.append(enc(cnum(n) + (1 if r else 0)))
        elif op == OP_NUMEQUAL:
            b_, a_ = stack.pop(), stack.pop(); stack.append(b"\x01" if cnum(a_) == cnum(b_) else b"")
        else:
            raise ScriptFail(f"opcode {op:#x} not in test subset")
        if len(stack) > MAX_STACK: raise ScriptFail("stack size")
    if len(stack) != 1 or not any(stack[0]): raise ScriptFail("final stack not exactly one true element")
    return {"budget_initial": budget0, "budget_left": budget, "verified": verified, "leaf_hash": leaf_hash.hex()}

# ----------------------------------------------------------------- self tests vs official vectors
def selftest(bip360_dir):
    p = os.path.join(bip360_dir, "python", "p2mr.py")
    spec = importlib.util.spec_from_file_location("p2mr_ref", p)
    ref = importlib.util.module_from_spec(spec); spec.loader.exec_module(ref)
    sys.modules["p2mr_ref"] = ref
    data =os.path.join(bip360_dir, "common", "tests", "data")
    n_ok = 0
    for name in ("p2mr_construction.json", "p2mr_pqc_construction.json"):
        for v in json.load(open(os.path.join(data, name)))["test_vectors"]:
            g, e, im = v.get("given", {}), v.get("expected", {}), v.get("intermediary", {})
            if "internalPubkey" in g or g.get("scriptTree") is None: continue
            assert ref.compute_merkle_root(g["scriptTree"]).hex() == im["merkleRoot"]
            assert "5220" + im["merkleRoot"] == e["scriptPubKey"]
            n_ok += 1
    sp = json.load(open(os.path.join(data, "p2mr_spending.json")))
    n_sig, n_val = 0, 0
    for grp in sp["scriptPathSpending"]:
        tx = parse_tx(bytes.fromhex(grp["given"]["rawUnsignedTx"]))
        spent = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in grp["given"]["utxosSpent"]]
        for inp in grp["inputSpending"]:
            gi, ii = inp["given"], inp["intermediary"]
            if ii.get("sigMsg") is None: continue
            annex = bytes.fromhex(gi["annex"]) if gi.get("annex") else None
            mine = sigmsg(tx, gi["txinIndex"], spent, gi["hashType"], 1, annex)
            ext = tapscript_ext(bytes.fromhex(ii["leafHash"]), 0x00)
            assert (b"\x00" + mine + ext).hex() == ii["sigMsg"], ("sigMsg mismatch", gi["txinIndex"])  # vectors include the epoch byte
            assert tagged_hash("TapSighash", b"\x00" + mine + ext).hex() == ii["sigHash"]
            n_sig += 1
            # also check our control-block / Merkle code against the expected witness
            wit = [bytes.fromhex(x) for x in inp["expected"]["witness"]]
            cb = wit[-1] if not (len(wit) >= 3 and wit[-1][:1] == b"\x50") else wit[-2]
            assert cb.hex() == ii["controlBlock"]
            n_val += 1
    return {"construction_vectors_ok": n_ok, "sigmsg_vectors_ok": n_sig, "controlblock_vectors_ok": n_val}

# ----------------------------------------------------------------- main experiment
F_SHR, F_MLD, F_AES = 0x30, 0x31, 0x32   # PROVISIONAL 0xC2 flags (unassigned; 0x02 = BIP-340 Schnorr draft)
AES_SIZES = {"faest_128f": (32, 5170), "faest_128s": (32, 4066), "faest_em_128f": (32, 4170), "faest_em_128s": (32, 3466)}
L = lambda sc: {"leafVersion": LEAF_C2, "script": sc.hex()}

def build_designs(ref, kS, kM, kN):
    leaf_SM = push(kS) + bytes([OP_CHECKSIGVERIFY]) + push(kM) + bytes([OP_CHECKSIG])
    leaf_SN = push(kS) + bytes([OP_CHECKSIGVERIFY]) + push(kN) + bytes([OP_CHECKSIG])
    leaf_NM = push(kN) + bytes([OP_CHECKSIGVERIFY]) + push(kM) + bytes([OP_CHECKSIG])
    leaf_A = (push(kS) + bytes([OP_CHECKSIG]) + push(kN) + bytes([OP_CHECKSIGADD]) + push(kM)
              + bytes([OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]))
    out = {}
    # design B: SM at depth 1 (expected path), SN / NM at depth 2. path bits per BIP-360 ref impl.
    # design A: one leaf, depth 0 (executable since BIP-360 v0.13.0).
    for dname, tree, leaves in (("B", [L(leaf_SM), [L(leaf_SN), L(leaf_NM)]], {"SM": (leaf_SM, 0), "SN": (leaf_SN, 1), "NM": (leaf_NM, 3)}),
                                ("A", L(leaf_A), {"A": (leaf_A, 0)})):
        root = ref.compute_merkle_root(tree)
        out[dname] = {"tree": tree, "leaves": leaves, "root": root, "spk": b"\x52\x20" + root,
                      "addr": ref.encode("bc", 2, list(root))}
    return out

def make_spend(ref, D, dname, lname, signers, backends, stateless, tag, change_spk):
    d = D[dname]; script, path = d["leaves"][lname]
    cb = ref.compute_control_block(path, d["tree"])
    tx = {"version": 2, "locktime": 0, "vin": [(sha256(("p2mr-2of3/prevout/" + tag).encode()), 0, 0xfffffffd)],
          "vout": [(60_000, d["spk"]), (38_000, change_spk)]}   # 1 input, two 34-byte P2MR outputs
    spent = [(100_000, d["spk"])]
    leaf_hash = tagged_hash("TapLeaf", bytes([LEAF_C2]) + ser_bytes(script))
    sigs = {}
    for who in signers:
        be = backends[who]
        msg = sighash_c2(tx, 0, spent, SIGHASH_ALL, leaf_hash, be.flag)
        sigs[who] = be.sign(msg, stateless=(stateless and who == "S")) + bytes([SIGHASH_ALL])
    if dname == "B":
        stack = [sigs[lname[1]], sigs[lname[0]]]          # bottom..top
    else:
        stack = [sigs.get("M", b""), sigs.get("N", b""), sigs.get("S", b"")]
    return {"tx": tx, "spent": spent, "script": script, "cb": cb, "sigs": sigs,
            "witness": stack + [script, cb], "leaf_hash": leaf_hash, "spk": d["spk"]}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shrincs", required=True); ap.add_argument("--bip360", required=True)
    ap.add_argument("--pqtool", default=""); ap.add_argument("--dry", action="store_true")
    ap.add_argument("--aes", default="faest_128f,faest_em_128s"); ap.add_argument("--out", default="out")
    ap.add_argument("--cost", default="", help='json {"SHRINCS":c,"ML-DSA-44":c,"faest_128f":c,...}; default 50 each')
    ap.add_argument("--uxmss", type=int, default=31)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    R = {"dry": a.dry, "python": sys.version.split()[0], "flags": {"SHRINCS": F_SHR, "ML-DSA-44": F_MLD, "AES-leg": F_AES}}
    print("== self-test against official BIP-360 vectors (bitcoin/bips 59520473)")
    R["selftest"] = selftest(a.bip360); print(R["selftest"])
    ref = sys.modules["p2mr_ref"]
    costs_override = json.loads(a.cost) if a.cost else {}
    R["costs"] = costs_override or "50 per verified signature (BIP-342 Schnorr value; no PQ cost is defined yet)"
    M = PQTool(a.pqtool, "ml_dsa_44", F_MLD, "ML-DSA-44", (1312, 2420), a.dry)
    pkM = M.keygen()
    R["keys"] = {"ML-DSA-44": {"pk_len": len(pkM), "pk_sha256": sha256(pkM).hex()}}
    R["runs"] = []; R["negative_tests"] = []
    S = None
    for aes_alg in a.aes.split(","):
        N = PQTool(a.pqtool, aes_alg, F_AES, aes_alg.upper().replace("_", "-"), AES_SIZES[aes_alg], a.dry)
        pkN = N.keygen()
        R["keys"][aes_alg] = {"pk_len": len(pkN), "pk": pkN.hex()}
        for dname in ("B", "A"):
            # one fresh SHRINCS key per (AES leg, design) so each design's first spend is at state_ctr 0
            S = Shrincs(a.shrincs, F_SHR, sf_structure=(0, a.uxmss))
            seed = sha256(("p2mr-2of3/shrincs/" + aes_alg + dname).encode()) + sha256(b"x")[:16]
            pkS = S.keygen(seed)
            print(f"[{aes_alg}/{dname}] SHRINCS keygen UXMSS-{a.uxmss}: {S.keygen_compressions} SHA-256 compressions ({S.keygen_s:.1f}s python ref)")
            kS, kM, kN = bytes([F_SHR]) + pkS, bytes([F_MLD]) + pkM, bytes([F_AES]) + pkN
            D = build_designs(ref, kS, kM, kN)
            backends = {"S": S, "M": M, "N": N}
            schemes = {F_SHR: S, F_MLD: M, F_AES: N}
            costs = {F_SHR: costs_override.get("SHRINCS", 50), F_MLD: costs_override.get("ML-DSA-44", 50),
                     F_AES: costs_override.get(aes_alg, 50)}
            if dname == "B":
                plan = [("SHRINCS+ML-DSA-44", "SM", "SM", False), ("SHRINCS+ML-DSA-44 stateless (seed restore)", "SM", "SM", True),
                        ("SHRINCS+AES", "SN", "SN", False), ("AES+ML-DSA-44", "NM", "NM", False)]
            else:
                plan = [("SHRINCS+ML-DSA-44", "A", "SM", False), ("SHRINCS+ML-DSA-44 stateless (seed restore)", "A", "SM", True),
                        ("SHRINCS+AES", "A", "SN", False), ("AES+ML-DSA-44", "A", "NM", False)]
            first_ctx = None
            for label, lname, signers, stateless in plan:
                ctr_before = S.state_ctr
                sp = make_spend(ref, D, dname, lname, signers, backends, stateless, aes_alg + dname + label, D["B"]["spk"])
                w = sp["witness"]; stack = w[:-2]
                base, total, wu = weight(sp["tx"], [w]); vsize = (wu + 3) // 4
                raw = ser_tx(sp["tx"], [w])
                rec = {"aes_leg": aes_alg, "design": dname, "label": label, "leaf": lname,
                       "shrincs_state_ctr": (None if stateless else ctr_before) if "S" in signers else None,
                       "depth": (len(sp["cb"]) - 1) // 32, "leaf_script_len": len(sp["script"]),
                       "control_block_len": len(sp["cb"]), "control_block": sp["cb"].hex(),
                       "address": D[dname]["addr"], "scriptPubKey": D[dname]["spk"].hex(),
                       "witness_items": [len(x) for x in w], "witness_bytes": len(ser_witness(w)),
                       "base_size": base, "total_size": total, "weight": wu, "vsize": vsize,
                       "txid": sha256(sha256(ser_tx(sp["tx"])))[::-1].hex(), "wtxid": sha256(sha256(raw))[::-1].hex(),
                       "sig_lens_with_hashtype": {k: len(v) for k, v in sp["sigs"].items()},
                       "max_element": max(len(x) for x in stack + [sp["script"]]),
                       "fits_6000_cap": max(len(x) for x in stack) <= ELEMENT_CAP_C2, "fits_400k_WU": wu <= MAX_STANDARD_TX_WEIGHT}
                try:
                    t0 = time.time()
                    res = p2mr_validate(w, sp["spk"], sp["tx"], 0, sp["spent"], schemes, costs)
                    rec.update(valid=True, validation=res, validate_s=round(time.time() - t0, 3))
                    if "S" in signers: rec["shrincs_verify_compressions"] = S.last_verify_compressions
                except ScriptFail as e:
                    rec.update(valid=False, error=str(e))
                fn = f"{aes_alg}_{dname}_{lname}_{signers}_{'stateless' if stateless else 'stateful'}"
                open(os.path.join(a.out, fn + ".tx.hex"), "w").write(raw.hex())
                open(os.path.join(a.out, fn + ".leaf.hex"), "w").write(sp["script"].hex())
                rec["files"] = fn
                R["runs"].append(rec)
                print(f"[{aes_alg}/{dname}] {label:45s} d={rec['depth']} leaf={len(sp['script']):5d} wit={rec['witness_bytes']:6d} "
                      f"WU={wu:6d} vB={vsize:5d} sigs={rec['sig_lens_with_hashtype']} valid={rec['valid']} {rec.get('error','')}")
                if first_ctx is None: first_ctx = sp
            # ---- negative tests on the first (SHRINCS+ML-DSA) spend
            sp = first_ctx; w = sp["witness"]; neg = []
            def expect(name, wit, spk, tx, spent, want_reject=True):
                try:
                    p2mr_validate(wit, spk, tx, 0, spent, schemes, costs); r = "ACCEPTED"
                except ScriptFail as e: r = "rejected: " + str(e)
                ok = r.startswith("rejected") == want_reject
                neg.append({"aes_leg": aes_alg, "design": dname, "test": name, "result": r, "as_expected": ok})
            for idx, item in enumerate(w[:-2]):
                if not item: continue
                bad = list(w); x = bytearray(item); x[len(x) // 2] ^= 1; bad[idx] = bytes(x)
                expect(f"flip one bit in stack item {idx} ({len(x)} B)", bad, sp["spk"], sp["tx"], sp["spent"])
            other = "A" if dname == "B" else "B"
            o_script, o_path = list(D[other]["leaves"].values())[0]
            o_cb = ref.compute_control_block(o_path, D[other]["tree"])
            o_stack = [sp["sigs"]["M"], b"", sp["sigs"]["S"]] if other == "A" else [sp["sigs"]["M"], sp["sigs"]["S"]]
            o_tx = dict(sp["tx"]); o_spent = [(100_000, D[other]["spk"])]
            expect(f"replay these SHRINCS+ML-DSA signatures in design {other}'s leaf (same keys, other tapleaf_hash)",
                   o_stack + [o_script, o_cb], D[other]["spk"], o_tx, o_spent)
            bad = list(w); bad[len(w) - 3] = bad[len(w) - 3][:-1] + b"\x00"
            expect("hash_type byte 0x00 (SIGHASH_DEFAULT is invalid in 0xc2)", bad, sp["spk"], sp["tx"], sp["spent"])
            msg0 = sighash_c2(sp["tx"], 0, sp["spent"], SIGHASH_ALL, sp["leaf_hash"], 0x00)
            bad = list(w); bad[len(w) - 3] = S.sign(msg0) + b"\x01"
            expect("SHRINCS signature made with key_version 0x00 instead of its flag byte", bad, sp["spk"], sp["tx"], sp["spent"])
            bad = list(w); bad[0] = os.urandom(7211)
            expect("NAEST-2AES-128f-sized element (7,210 B estimate + hash_type)", bad, sp["spk"], sp["tx"], sp["spent"])
            bad = list(w); bad[0] = os.urandom(6001)
            expect("6,001-byte element (cap + 1)", bad, sp["spk"], sp["tx"], sp["spent"])
            if dname == "B":
                lr = push(kS) + bytes([OP_CHECKSIGVERIFY]) + push(bytes([0x99]) + pkM) + bytes([OP_CHECKSIG])
                tr = L(lr); rspk = b"\x52\x20" + ref.compute_merkle_root(tr)
                lh = tagged_hash("TapLeaf", bytes([LEAF_C2]) + ser_bytes(lr))
                txr = dict(sp["tx"]); spent_r = [(100_000, rspk)]
                sS = S.sign(sighash_c2(txr, 0, spent_r, SIGHASH_ALL, lh, F_SHR)) + b"\x01"
                expect("ML-DSA key committed under a RESERVED flag (0x99, i.e. before its flag activates): junk bytes as its 'signature'",
                       [b"junk", sS, lr, ref.compute_control_block(0, tr)], rspk, txr, spent_r, want_reject=False)
            for n in neg: print(f"    NEG [{n['as_expected']}] {n['test']}: {n['result']}")
            R["negative_tests"] += neg
    # ---- SHRINCS signature size as the state counter advances (real signatures)
    growth = []
    pkS = S.pk
    for _ in range(8):
        msg = sha256(b"growth" + bytes([S.state_ctr])); ctr = S.state_ctr
        sig = S.sign(msg); assert S.verify(pkS, msg, sig)
        growth.append({"state_ctr": ctr, "sig_len": len(sig), "verify_compressions": S.last_verify_compressions})
    msg = sha256(b"stateless"); sig = S.sign(msg, stateless=True); assert S.verify(pkS, msg, sig)
    growth.append({"state_ctr": None, "sig_len": len(sig), "verify_compressions": S.last_verify_compressions})
    R["shrincs_growth"] = growth
    R["mldsa_crosscheck"] = {"n": len(XCHECK), "agree": all(x["liboqs"] == x["dilithium_py"] for x in XCHECK),
                             "accepted_by_both": sum(x["liboqs"] and x["dilithium_py"] for x in XCHECK),
                             "rejected_by_both": sum((not x["liboqs"]) and (not x["dilithium_py"]) for x in XCHECK)}
    print("ML-DSA-44 cross-check liboqs vs dilithium-py:", R["mldsa_crosscheck"])
    for g in growth: print("SHRINCS growth", g)
    json.dump(R, open(os.path.join(a.out, "results.json"), "w"), indent=1)
    bad = [n for n in R["negative_tests"] if not n["as_expected"]] + [r for r in R["runs"] if not r["valid"]]
    print("SUMMARY: runs", len(R["runs"]), "valid", sum(r["valid"] for r in R["runs"]), "| negative tests",
          len(R["negative_tests"]), "unexpected", len(bad))
    if bad and not a.dry: sys.exit(1)

if __name__ == "__main__":
    main()
