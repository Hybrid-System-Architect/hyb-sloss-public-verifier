# HYB-Sloss public verifier 4.0.0

Version 4.0.0 identifies the public artifact and supported evidence/specification version, not a claim about a separately licensed engine release.

CPython 3.12+, no third-party packages. Verify scorecard signatures, evidence files and recomputed scores; quorum-attested portable seals; and selective Merkle multiproofs. No adapter execution or publishing. Test vectors are synthetic reference measurements and local quorum evidence, not production certifications. The included pins are sample trust anchors, not independent authentication of arbitrary inputs.

Run from the extracted kit directory:

```sh
python3 -B verify_hyb_sloss.py --selftest
python3 -B verify_hyb_sloss.py scorecard vectors/valid_scorecard/certificate.json --public-key vectors/valid_scorecard/issuer.pub
python3 -B verify_hyb_sloss.py seal vectors/valid_portable_seal.json --source-root vectors/source_root.json --source-root-sha256 f806658152093856646eed95ba7a901a8934006322a8f83c1e25d73bd68cfc37 --seal-sha256 ee137c0224ff5b92dd35c6122c3c952d884b50ec951fa87a5680d7d22deb9490
python3 -B verify_hyb_sloss.py multiproof vectors/valid_multiproof.json --witness-policy vectors/witness_policy.json --policy-sha256 9c4e2d875da8bfbd6520ac2c658585d5f3d7ed6b2060f98b66be58596c9a018a --checkpoint-sha256 4d71ac40a4b0364bb5f63fd0176e8ea96be95de2239b449b3388dde8253d39bf
```

Exit 0 means verification succeeded, exit 1 means invalid evidence or I/O failure. Selftest returns 0 only if all positive and negative controls behave as specified. `sha256sum -c SHA256SUMS` checks exact listed file bytes; the manifest itself requires an independently authenticated hash for authenticity. A portable seal is quorum-attested, not proof of continuous runtime observation. Production verification requires independently obtained, authenticated trust pins and issuer keys; the bundled sample pins are for the bundled test vectors only. Canonical JSON uses [RFC 8785 (JCS)](https://www.rfc-editor.org/rfc/rfc8785); Merkle proofs use [RFC 9162 §2.1 Merkle tree hashing](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1) with domain-separated leaves and internal nodes.

The file `vectors/valid_scorecard/certificate.md` is an unchanged, signed original artifact of the closed HYB-Sloss engine; its embedded instructions therefore refer to `sloss_bench.py`, `hyb-sloss` and `decay`, while public verification uses `verify_hyb_sloss.py`. The `acceptance`, `continuity` and `manifest_validation` modules provide read-only verification logic for manifest-bound and composed v3 scorecards.

Repository: https://github.com/Hybrid-System-Architect/hyb-sloss-public-verifier

The corresponding closed HYB Systems engines are licensed separately through hybridarchitect@proton.me.
