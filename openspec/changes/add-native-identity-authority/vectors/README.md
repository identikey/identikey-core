# Vectors for add-native-identity-authority

Design evidence for the contract in `../design.md`. Nothing here is the
product verifier, and no key here belongs to anyone.

| File | What it is |
|---|---|
| `gen_vectors.py` | The rules of `design.md` as a short reference verifier, the fixture builder, and the scenarios. Standard library only. |
| `native-identity-v2.json` | Its output: identifiers, records, malformed inputs, and the outcome of every step of every scenario. |
| `crosscheck/` | A Rust program that prints what `bc-components` 0.31.1, `blake3`, `ed25519-dalek` and `fips204` 0.4.6 produce for the same test keys, and signs the hybrid records with ML-DSA-87. |
| `crosscheck-expected.txt` | Its output, which `gen_vectors.py` asserts against. |
| `pq-signatures.txt` | The ML-DSA-87 signatures it made (`sig <key label> <sha256 of payload> <signature>`). |

## Check

    python3 gen_vectors.py --check

This recomputes every byte from the test seeds and fails if the JSON
differs. It needs `crosscheck-expected.txt` and `pq-signatures.txt` as
committed.

## Rebuild the Rust half

Build outside the repository so no `target/` lands in it. The versions
are the ones in identikey-core's `Cargo.lock`.

    cp -R crosscheck "$SCRATCH/crosscheck"
    cp ../../../../../Cargo.lock "$SCRATCH/crosscheck/Cargo.lock"
    (cd "$SCRATCH/crosscheck" && cargo build --offline)
    BIN="$SCRATCH/crosscheck/target/debug/native-identity-crosscheck"
    "$BIN" > crosscheck-expected.txt
    python3 gen_vectors.py --pq-requests | "$BIN" sign > pq-signatures.txt
    python3 gen_vectors.py && python3 gen_vectors.py --check

Key generation and signing are seeded, so both files come out
byte-identical.

## What the Python does not check

It has no ML-DSA. It accepts an ML-DSA-87 signature only when the bytes
equal the signature `crosscheck` made and verified for that key and
payload. A hybrid scenario therefore shows the rules, and the ML-DSA
verification itself is the Rust program's. The product verifier
(identikey-core-quf.4) has to verify those signatures itself and reach
the same outcomes.

Independent Sol rebuild, 2026-12-03: offline Rust build passed; every prior
identifier matched byte for byte and `XIDDocument::new` matched `XID::new`.
Recomputed ML-DSA signatures matched the stored file byte for byte. The
reconciled fixture passes 52 scenarios / 42 records, including a committed
handoff refusal and atomic pending-pin failures. This is architecture evidence,
not product verification or oqs/fips204 interoperability evidence.

Round-1 review refinements add explicit first-contact/holder commitment
limits, raw-byte role alias rejection, immutable pin installation outcomes,
and matching-pin runs with a bad signature or commitment. Both failed runs
leave head sequence zero and no authority; targeted assertions passed.
