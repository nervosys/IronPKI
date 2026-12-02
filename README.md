# IronPKI

The IronSecurity stack's certificate layer: one X.509 path validator and
issuer, built on IronCrypto.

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
`ic-hash`, 0.4.0 or later). Signatures are verified by `ic-sig`, and the tests
sign with its `SoftwareSigner`; nothing here implements a primitive.

## Post-quantum certificate migration

IronPKI can issue and verify X.509 certificates with ML-DSA-44, ML-DSA-65
and ML-DSA-87 keys. Record the deployed leaf and CA key algorithms, the
signature schemes on accepted path links, and which trust anchors and
firmware-backed keys must be replaced. A successful
`x509::verify_chain` reports the leaf key type, verified link schemes and
the identity of the selected anchor in `ChainReport`. Inventory configured
anchors separately so that a snapshot includes roots unused by those paths.
Prioritize long-lived credentials and hardware roots of trust when planning
the transition.

Keep separate trust stores and verification policies for existing and
post-quantum cohorts. For example, an endpoint that requires ML-DSA-87
server authentication can use the following policy with a provisioned
ML-DSA-87 trust store:

```rust
use ironpki::{
    Error, ErrorKind, Limits, Purpose, Result,
    sign::{PublicKey, SignatureAlgorithm},
    x509::{self, Certificate, ChainReport, RootStore, ServerName, VerifyOptions},
};

fn verify_mldsa87_server(
    leaf: &[u8],
    intermediates: &[&[u8]],
    roots: &RootStore,
    server_name: &ServerName<'_>,
    now: u64,
) -> Result<ChainReport> {
    if !matches!(
        Certificate::parse(leaf)?.subject_public_key()?,
        PublicKey::MlDsa87(_)
    ) {
        return Err(Error::new(
            ErrorKind::PolicyViolation,
            "server key must be ML-DSA-87",
        ));
    }

    let mut opts = VerifyOptions::new(
        now,
        Purpose::TlsServer,
        &[SignatureAlgorithm::MlDsa87],
        Limits::ONLINE,
    );
    opts.accept_anchor_as_leaf = false;
    let report = x509::verify_chain(leaf, intermediates, roots, &opts)?;
    x509::verify_name(leaf, server_name)?;
    Ok(report)
}
```

The allowlist covers signatures on path links. Check the leaf public key
separately because an ML-DSA CA can sign a certificate containing a classical
leaf key. The example also requires a path to an issuing anchor. TLS
proof-of-possession and negotiation of a post-quantum key exchange are
enforced by the TLS implementation.
[NSA transition guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## Plan

Done: IronSocketLayer's validator moved here and passing its tests.
Done: validation for a `Purpose`, with the TPM endorsement-key leaf rules,
checked against certificates made with PyCA `cryptography`.
Done: `TrustAnchor` and `Limits` in the validator's interface; a report that
names its anchor by subject and key; pinning a leaf as an explicit option.
Done: a traceability matrix, [docs/TRACEABILITY.md](docs/TRACEABILITY.md), of
160 requirements and the tests that verify them, enforced by a test.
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
