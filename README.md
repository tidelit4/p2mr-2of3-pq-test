# p2mr-2of3-pq-test

End-to-end test of the 2-of-3 post-quantum P2MR design (SHRINCS / AES-based leg / ML-DSA-44)
discussed for Pathways case `signatures` (AIBTC bounty mxe6m686ff7245c02bc5).

Real signatures, not size formulas:

- SHRINCS: the shrincs-bip Python reference implementation (`impl/shrincs.py`, pinned commit).
- ML-DSA-44: liboqs 0.17.0 (FIPS 204, pure, empty context), cross-checked with dilithium-py 1.5.1.
- AES leg: faest-ref v3.0.4 (FAEST-128f, -128s, -EM-128f, -EM-128s). NAEST has no public
  implementation; FAEST-128f is the scheme NAEST nests.

`p2mr23.py` self-tests against the official BIP-360 vectors, builds byte-exact leaf version 0xC2
(CHECKSIGMUX) leaves for design B (three 2-of-2 pair leaves) and design A (one CHECKSIGADD 2-of-3
leaf), signs a 1-input / 2-output transaction with each pair, serialises it, and validates it with an
independent P2MR + 0xC2 interpreter (6,000-byte element cap, sigops budget), plus negative tests.
`bench.py` times every verifier on one core next to libsecp256k1 Schnorr. Everything runs in
`.github/workflows/test.yml`; results are uploaded as the `p2mr-2of3-results` artifact.

Scheme flag bytes (0x30/0x31/0x32) are provisional; no BIP assigns 0xC2 flags to these schemes yet.
