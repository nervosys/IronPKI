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
for a `Purpose`, including a TPM endorsement key, within the caller's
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
| `Purpose` | What a path is validated for: TLS server, TLS client or TPM endorsement key, with its extended-key-usage OID |
| `TrustAnchor` | A caller-chosen anchor: a certificate, or a key-form anchor with its name constraints |
| `Limits` | Hard bounds on path length, candidates, anchors, signature checks and certificate size, with `DEFAULT` (offline) and `ONLINE` (handshake) presets |
| `Revocation` | Whether revocation is not checked, checked if supplied, or required |

The crate is `no_std` with `alloc` without its default `std` feature, forbids
unsafe code, and depends only on IronCrypto (`ic-core`, `ic-sig`, `ic-pkix`,
`ic-hash`, 0.11.0 or later). Signatures are verified by `ic-sig`, and the tests
sign with its `SoftwareSigner`; nothing here implements a primitive.

## Post-quantum certificates and CNSA 2.0

NSA's press release of 2026-12-02, [NSA Advises Immediate Transition to
Post-Quantum Cryptography to Protect National Security Systems][nsa], says
"NSS owners and operators must prioritize implementation of Commercial
National Security Algorithm Suite 2.0 (CNSA 2.0)". Among the actions it then
tells organizations to prioritize are "Inventory cryptographic dependencies,
including public-key algorithms, digital signatures, and firmware validation
mechanisms" and "Prioritize quantum-resistant firmware signatures and
hardware roots of trust". It is named here as the companion to the NSA
advisory "Immediate Actions to Push Toward Post-Quantum", which has not been
read for this document.

<!-- TODO(advisory-csa): map the actions of the NSA Cybersecurity Advisory
"Immediate Actions to Push Toward Post-Quantum" (2026-12-01) to this section
once the owner supplies the PDF. Nothing here is attributed to it. -->

This is what IronPKI does and does not do, on IronCrypto 0.11.0. It is a
statement of support, not of validation: neither IronPKI nor IronCrypto is
FIPS 140-3 validated, and nothing here is approved by NSA.

| Algorithm | In certificates, CRLs and OCSP responses |
| --- | --- |
| ML-DSA-44, -65, -87 (FIPS 204, RFC 9881) | Keys and signatures: parsed, issued and verified. All three are in the default allowlist, `sign::VERIFY_ALGORITHMS`. |
| Composite ML-DSA (RFC 10073) | Not supported. IronCrypto 0.11.0 verifies the four it implements, ML-DSA-87 with ECDSA P-384 among them, but IronPKI refuses such a key or signature algorithm as `unsupported-certificate`. |
| SLH-DSA (FIPS 205, all twelve parameter sets) | Not supported in certificates, for the same reason. |
| HSS/LMS (RFC 8554, SP 800-208) | Not supported in certificates, for the same reason. IronCrypto 0.11.0 reads an HSS/LMS key in an X.509 `SubjectPublicKeyInfo` (RFC 9802 is the X.509 profile for HSS and XMSS; RFC 9708 is the CMS profile, and RFC 9802 points to it for the HSS identifier) and verifies a signature; IronPKI does not use either. |
| XMSS | Not supported in certificates. IronCrypto 0.11.0 verifies XMSS and XMSS^MT signatures (`ic-xmss`, RFC 8391); IronPKI does not use it. |
| ML-KEM-1024 | A certificate with an ML-KEM-1024 key is recognised by its algorithm and passes `x509::check_cnsa2_keys`; its key is not read. |

### Gaps against CNSA 2.0

- **Firmware and code signing.** CNSA 2.0 names LMS (HSS) and XMSS for
  firmware and code signing, per NIST SP 800-208, in NSA's Cybersecurity
  Advisory "Announcing the Commercial National Security Algorithm Suite 2.0"
  (September 2022, U/OO/194427-22); the 2026-12-02 press release is not the
  source of that. IronPKI does not verify a firmware image or a
  code signature, and does not validate an HSS/LMS certificate. A firmware
  verifier would call IronCrypto's `ic-lms` directly; IronPKI would be needed
  only where the signing key is certified in X.509, and it cannot do that
  today. Treat LMS/HSS firmware keys as outside this crate.
- **Hardware roots of trust.** IronPKI validates a TPM endorsement-key
  certificate path (`Purpose`); it does not attest firmware or a device's
  update mechanism. Whether a root can be replaced in the field is for the
  device's owner to establish.
- **The TLS handshake.** Proof of possession and key-exchange negotiation
  (ML-KEM-1024 under CNSA 2.0) belong to the TLS implementation, not here.
- **Trust anchors.** `check_cnsa2_keys` checks certificates a peer presents.
  A trust store is the caller's: provision only ML-DSA-87 anchors, or run the
  check over them at load time.
- **Hybrids.** Composite certificates are the usual way to hold a classical and
  a post-quantum key in one certificate. They are not available here; use
  separate trust stores and policies for each cohort instead.

### A "CNSA 2.0 only" policy

`sign::CNSA2_ALGORITHMS` is `[ML-DSA-87]`. As
`VerifyOptions::allowed_schemes` it holds every certificate link, CRL and
OCSP response to ML-DSA-87, and refuses ML-DSA-44, ML-DSA-65 and every
classical scheme. It limits signatures only: an ML-DSA-87 CA can still sign
a certificate that carries a classical key. `x509::check_cnsa2_keys` is the
other half, and holds every presented key to ML-DSA-87 or ML-KEM-1024
(draft-jenkins-cnsa2-pkix-profile-05, section 4). Use both:

```rust
use ironpki::{
    Limits, Purpose, Result,
    sign::CNSA2_ALGORITHMS,
    x509::{self, ChainReport, RootStore, ServerName, VerifyOptions},
};

fn verify_cnsa2_server(
    leaf: &[u8],
    intermediates: &[&[u8]],
    roots: &RootStore,
    server_name: &ServerName<'_>,
    now: u64,
) -> Result<ChainReport> {
    x509::check_cnsa2_keys(core::iter::once(leaf).chain(intermediates.iter().copied()))?;
    let mut opts = VerifyOptions::new(now, Purpose::TlsServer, CNSA2_ALGORITHMS, Limits::ONLINE);
    opts.accept_anchor_as_leaf = false;
    let report = x509::verify_chain(leaf, intermediates, roots, &opts)?;
    x509::verify_name(leaf, server_name)?;
    Ok(report)
}
```

Tests: ML-DSA-87 end-entity, intermediate and root certificates validate
under the list; ML-DSA-44 and ML-DSA-65 on a signing link are refused, and a
smaller leaf key is refused by `check_cnsa2_keys`; CRLs and OCSP responses
signed with ML-DSA-87 are accepted and ML-DSA-65 ones refused
(`REQ-CFG-010`); SLH-DSA, HSS/LMS and composite keys and signature
algorithms are refused as unsupported (`REQ-CFG-011`).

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
163 requirements and the tests that verify them, enforced by a test.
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
