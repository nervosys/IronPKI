# IronPKI

The IronSecurity stack's certificate layer: one X.509 path validator and
issuer, built on IronCrypto.

The stack is IronCrypto, IronProof, IronEvidence, IronKeys, IronPKI,
IronPrivacyGuard and IronSocketLayer. IronWall and IronFortress are consumers
of the stack, not members of it.

**Status: released; see [CHANGELOG.md](CHANGELOG.md).** `ironpki::x509` is IronSocketLayer
0.3.4's certificate code, moved here with its tests: parsing, path
validation, name matching, CRLs, OCSP responses, issuance and, since 0.3,
PKCS#10 certificate requests. It validates
for a `Purpose`, including a TPM endorsement key, code signing and
S/MIME, within the caller's
`Limits`, against the caller's `TrustAnchor`s. IronSocketLayer moves onto it
in its 0.4.0.

It has not been independently reviewed, and neither it nor IronCrypto is
FIPS 140-3 validated.

## Why it exists

The stack has two path validators today: IronSocketLayer's, used for TLS, and
IronPrivacyGuard's, used for TPM endorsement-key certificates. Certificate
encoding and issuance are in IronCrypto's `ic-pkix`. IronPKI is where they
become one implementation.

## What is here

| Item | Purpose |
| --- | --- |
| `Purpose` | What a path is validated for: TLS server, TLS client, TPM endorsement key, code signing or S/MIME (email protection), with its extended-key-usage OID |
| `IssuancePolicy` | The rules an issuance is held to: general, which warns of a CA key below P-384 or RSA-3072, or CNSA, which refuses it and anything outside the CNSA policy |
| `TrustAnchor` | A caller-chosen anchor: a certificate, or a key-form anchor with its name constraints |
| `Limits` | Hard bounds on path length, candidates, anchors, signature checks and certificate size, with `DEFAULT` (offline) and `ONLINE` (handshake) presets |
| `Revocation` | Whether revocation is not checked, checked if supplied, or required |

The crate is `no_std` with `alloc` without its default `std` feature, forbids
unsafe code, and depends only on IronCrypto (`ic-core`, `ic-sig`, `ic-pkix`,
`ic-hash`, 0.4.0 or later). Signatures are verified by `ic-sig`, and the tests
sign with its `SoftwareSigner`; nothing here implements a primitive.

## Post-quantum certificates and the CNSA policy

NSA's press release of 2026-12-02, [NSA Advises Immediate Transition to
Post-Quantum Cryptography to Protect National Security Systems][nsa], says
"NSS owners and operators must prioritize implementation of Commercial
National Security Algorithm Suite 2.0 (CNSA 2.0)". Among the actions it then
tells organizations to prioritize are "Inventory cryptographic dependencies,
including public-key algorithms, digital signatures, and firmware validation
mechanisms" and "Prioritize quantum-resistant firmware signatures and
hardware roots of trust". Its companion is NSA's Cybersecurity Advisory
PP-26-4956, "Immediate Actions to Push Toward Post-Quantum" (December 2026).
[SECURITY.md](SECURITY.md#government-advisories-and-research-results-2026-11-30-to-2026-12-03)
maps both, the ONCD/NSA/CISA joint statement, the CISA alert and
coordination guide, the formal-math lattice papers and CIRG's assessment to
what IronPKI does and what is left to the operator, action by action.

This is what IronPKI does and does not do, on IronCrypto 0.4.0. It is a
statement of support, not of validation: neither IronPKI nor IronCrypto is
FIPS 140-3 validated, and nothing here is approved by NSA.

| Algorithm | In certificates, CRLs and OCSP responses |
| --- | --- |
| ML-DSA-44, -65, -87 (FIPS 204, RFC 9881) | Keys and signatures: parsed, issued and verified. All three are in the default allowlist, `sign::VERIFY_ALGORITHMS`. |
| Composite ML-DSA (draft-ietf-lamps-pq-composite-sigs) | Not supported. IronCrypto 0.4.0 verifies the ML-DSA + Ed25519/Ed448 composites, which are outside both CNSA suites, but IronPKI refuses such a key or signature algorithm as `unsupported-certificate`. The ML-DSA-87 + ECDSA P-384 composite the CNSA policy needs is not in IronCrypto yet. |
| SLH-DSA (FIPS 205, all twelve parameter sets) | Not supported in certificates, for the same reason. |
| HSS/LMS (RFC 8554, SP 800-208) | Not supported in certificates, for the same reason. IronCrypto 0.4.0 reads an HSS/LMS key in an X.509 `SubjectPublicKeyInfo` (RFC 9802 is the X.509 profile for HSS and XMSS; RFC 9708 is the CMS profile, and RFC 9802 points to it for the HSS identifier) and verifies a signature; IronPKI does not use either. |
| XMSS | Not in IronCrypto 0.4.0; XMSS verification is available from the next IronCrypto release. |
| ML-KEM-1024 | A certificate with an ML-KEM-1024 key is recognised by its algorithm and passes `x509::check_cnsa2_keys`; its key is not read. |

### Gaps against CNSA 2.0

- **Firmware and code signing.** CNSA 2.0 names LMS (HSS) and XMSS for
  firmware and code signing, per NIST SP 800-208, in NSA's Cybersecurity
  Advisory "Announcing the Commercial National Security Algorithm Suite 2.0"
  (September 2022, U/OO/194427-22); the 2026-12-02 press release is not the
  source of that. IronPKI validates a code-signing certificate path
  (`Purpose::CodeSigning`), but does not verify a firmware image or a code
  signature, and does not validate an HSS/LMS certificate. A firmware
  verifier would call IronCrypto's `ic-lms` directly; IronPKI would be needed
  only where the signing key is certified in X.509, and it cannot do that
  today. Treat LMS/HSS firmware keys as outside this crate.
- **Hardware roots of trust.** IronPKI validates a TPM endorsement-key
  certificate path (`Purpose`); it does not attest firmware or a device's
  update mechanism. Whether a root can be replaced in the field is for the
  device's owner to establish.
- **The TLS handshake.** Proof of possession and key-exchange negotiation
  (ML-KEM-1024 under CNSA 2.0) belong to the TLS implementation, not here.
- **Trust anchors.** `verify_cnsa_chain` refuses a path that ends at an
  anchor without a P-384 key, but a trust store is the caller's: provision
  only the anchors the policy allows.
- **Hybrids.** Composite certificates are the usual way to hold a classical and
  a post-quantum key in one certificate. They are not available here until
  IronCrypto provides ML-DSA-87 + ECDSA P-384. Until then the hybrid is two
  chains, both required (`verify_cnsa_dual`), with separate trust stores for
  each cohort.

### The CNSA policy: hybrid with P-384, never lattice-alone

The stack's national-security profiles are hybrid: signatures need ML-DSA-87
**and** ECDSA P-384, never ML-DSA-87 alone (owner decision, 2026-12-03). That
is a stricter local policy built from CNSA 2.0's ML-DSA-87 and CNSA 1.0's
P-384, not CNSA 2.0 as listed. On IronCrypto 0.4, which has no ML-DSA-87 +
ECDSA P-384 composite, it is:

- `sign::CNSA2_ALGORITHMS`: ECDSA P-384 with SHA-384, alone, as the interim.
  The composite MLDSA87-ECDSA-P384-SHA512 joins it when IronCrypto provides
  it.
- `x509::verify_cnsa_chain`: a path with P-384 keys in every certificate
  offered, ECDSA P-384 on every link, CRL and OCSP response, and a P-384
  anchor. The caller's allowlist is replaced by the policy's.
- `x509::verify_cnsa_dual`: the interim hybrid. The P-384 path above **and**
  an ML-DSA-87 path, for the same subject, both required.
- `x509::issue_with_policy` / `self_signed_with_policy` with
  `IssuancePolicy::Cnsa`: only P-384 keys, signed with ECDSA P-384 by a P-384
  issuer, and no CA key below the advisory's base size for roots.

The policy is exclusive. Nothing outside it is verified, issued or signed
with under it, and a test that enumerates every signature algorithm
IronCrypto names fails if that changes (`REQ-CFG-014`).

```rust
use ironpki::{
    Limits, Purpose, Result,
    sign::VERIFY_ALGORITHMS,
    x509::{self, CnsaChain, DualChainReport, ServerName, VerifyOptions},
};

fn verify_cnsa_server(
    classical: &CnsaChain<'_>,
    post_quantum: &CnsaChain<'_>,
    server_name: &ServerName<'_>,
    now: u64,
) -> Result<DualChainReport> {
    // The allowlist passed here is replaced by each chain's own.
    let mut opts = VerifyOptions::new(now, Purpose::TlsServer, VERIFY_ALGORITHMS, Limits::ONLINE);
    opts.accept_anchor_as_leaf = false;
    let report = x509::verify_cnsa_dual(classical, post_quantum, &opts)?;
    x509::verify_name(classical.end_entity, server_name)?;
    Ok(report)
}
```

`x509::check_cnsa2_keys` remains as the key rule of
draft-jenkins-cnsa2-pkix-profile-05 (ML-DSA-87 or ML-KEM-1024). It admits
lattice keys alone, so it is not the policy.

### CA keys at issuance

NSA's advisory says "Verify the use of RSA 3K or P-384 as the base size for
roots", with the footnote "2K may be required for legacy support in certain
instances." Issuance checks every CA key against that: the key a CA
certificate certifies, and the key that signs. Under `IssuancePolicy::Cnsa`
a smaller key is refused. Under `IssuancePolicy::General` it is issued, with
an `IssuanceWarning` in the `Issued` result. Under
`IssuancePolicy::GeneralWithLegacyRsa2048 { reason }`, the footnote's
override, an RSA key from 2048 bits is recorded as legacy, and the reason
must be given. `self_signed` and `issue` are the general policy without the
warnings: use the `_with_policy` forms to see them.

### Planning the migration

Record the deployed leaf and CA key algorithms, the signature schemes on
accepted path links, and which trust anchors and firmware-backed keys must be
replaced. A successful `x509::verify_chain` reports the leaf key type, the
verified link schemes and the identity of the selected anchor in
`ChainReport`. Inventory configured anchors separately, so that a snapshot
includes roots no path used. Prioritize long-lived credentials and hardware
roots of trust. Keep separate trust stores and policies for existing and
post-quantum cohorts.

[nsa]: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/

## Plan

Done: IronSocketLayer's validator moved here and passing its tests.
Done: validation for a `Purpose`, with the TPM endorsement-key leaf rules,
checked against certificates made with PyCA `cryptography`.
Done: `TrustAnchor` and `Limits` in the validator's interface; a report that
names its anchor by subject and key; pinning a leaf as an explicit option.
Done: a traceability matrix, [docs/TRACEABILITY.md](docs/TRACEABILITY.md), of
168 requirements and the tests that verify them, enforced by a test.
Done: name constraints evaluated for rfc822Name, directoryName and URI names
as well as DNS names and addresses; certificate policies processed, with the
caller's own policy inputs; IronSocketLayer 0.4.0 depends on this crate in place
of its own copy.
Next: IronPrivacyGuard does the same.
[docs/REQUIREMENTS.md](docs/REQUIREMENTS.md) lists what it needs before it
can move onto the shared validator.

## Checks

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked --workspace --no-default-features
python scripts/check-first-party-only.py --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
```

After a change to a parser or to either path validator, fuzz it as well: see
[fuzz/README.md](fuzz/README.md).

## Licence

AGPL-3.0-or-later; see [LICENSE](LICENSE). A commercial licence is available
from NERVOSYS: see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
Contributions are accepted under the [CLA](CLA.md); see
[CONTRIBUTING.md](CONTRIBUTING.md).
