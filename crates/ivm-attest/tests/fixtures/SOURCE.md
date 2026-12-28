# Test vectors

Public test data. All secret keys in here are published by NIST for testing.

| File | Source |
| --- | --- |
| `nist_acvp_mldsa_sigver_fips204.json` | NIST ACVP-Server, `ML-DSA-sigVer-FIPS204`. URL and digest are in the file. Copied from `incierge-oss`. |
| `nist_acvp_mldsa65_keygen_siggen_fips204.json` | NIST ACVP-Server, `ML-DSA-keyGen-FIPS204` and `ML-DSA-sigGen-FIPS204`. URLs, digests and the selection are in the file. |
| `wycheproof_mldsa_65_verify_test.json` | Project Wycheproof, `testvectors_v1/mldsa_65_verify_test.json` at commit `c0cfeee0654850a5f407628a00381e6e685227cd`, unmodified. Apache License 2.0, see `wycheproof_LICENSE-Apache-2.0`. |
| `hybrid_vectors.json` | `incierge-oss`, `tests/fixtures/hybrid_vectors.json`. Made with other implementations of both algorithms. |
