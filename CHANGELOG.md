# Changelog

## Unreleased

### Changed: CNSA 2.0 is the default
The stack's decision of 2026-12-03 ("CNSA first, PQ fallback"): with nothing
chosen, issuance follows NSA's CNSA 2.0 profile. It is not a validated module
and not an NSA-approved configuration.

- **`IssuancePolicy::default()` is `Cnsa`** (new; there was no default).
  Under it only ECDSA P-384 keys are certified and only ECDSA P-384 with
  SHA-384 signs: no P-256, Ed25519 or RSA below 3072 by default.
  **Opting back:** pass `IssuancePolicy::General` (or
  `GeneralWithLegacyRsa2048`) to `issue_with_policy` and
  `self_signed_with_policy`.
- **Migration:** `issue` and `self_signed` are unchanged and still
  `General`, because the caller chose the key. A caller who wants the default
  moves to the `_with_policy` forms with `IssuancePolicy::default()`; one who
  passes a P-256, Ed25519 or small RSA key there will now get
  `policy-violation`. Existing certificates and keys validate as before.
- **`IssuancePolicy::CnsaPostQuantum`**: issues the ML-DSA-87 chain that
  `verify_cnsa_dual` needs beside the P-384 chain (ML-DSA-87 subject keys,
  signed by ML-DSA-87). Never a policy on its own (REQ-CFG-015).
- **Classical paths stay accepted by `verify_chain`, and are now reported**
  (owner decision D6). `ChainReport::cnsa` is a `CnsaStanding`: `Meets`, or an
  `Outside` diagnostic naming the keys and schemes outside the policy, why they
  were accepted and the CNSA option; `CnsaDiagnostic::to_json` renders it.
  `Issued::cnsa_standing` and `x509::certificate_cnsa_standing` do the same for
  a certificate. Validation outcomes are unchanged; `ChainReport` is
  `#[non_exhaustive]`, so the new field breaks no caller (REQ-CFG-016).
  `verify_chain_fixed` does not carry it.
- Not done: the ML-DSA-87 + ECDSA P-384 composite certificate. IronPKI supports
  no composite today; the README's "Composite certificates" lists what it
  would take.

### Added
- A CNSA policy, hybrid with P-384 and never lattice-alone (the stack
  owner's decision of 2026-12-03). `sign::CNSA2_ALGORITHMS` is its signature
  list: ECDSA P-384 with SHA-384, the CNSA 1.0 interim, until IronCrypto
  provides the ML-DSA-87 + ECDSA P-384 composite (REQ-CFG-010).
  `x509::check_cnsa_keys` holds presented keys to P-384, and
  `x509::verify_cnsa_chain` applies both and requires a P-384 anchor
  (REQ-CFG-012). `x509::verify_cnsa_dual`, the interim hybrid, requires that
  path and an ML-DSA-87 path for the same subject (REQ-CFG-013).
- `x509::IssuancePolicy`, with `issue_with_policy` and
  `self_signed_with_policy` returning `Issued` with its `IssuanceWarning`s.
  Every CA key is held to the base size NSA CSA PP-26-4956 gives for roots,
  "RSA 3K or P-384": refused under `Cnsa`, warned of under `General`, and
  recorded as legacy under `GeneralWithLegacyRsa2048 { reason }`, the
  advisory's footnote (REQ-X509-094). `Cnsa` also issues only P-384 keys,
  signed with ECDSA P-384 (REQ-CFG-014).
- `Purpose::CodeSigning` and `Purpose::EmailProtection`, and
  `Purpose::accepts_any_extended_key_usage` (REQ-X509-093).

### Changed
- `sign::CNSA2_ALGORITHMS`, unreleased as `[ML-DSA-87]`, is the hybrid
  policy's list above. ML-DSA-87 alone is refused under the policy.
- `x509::check_cnsa2_keys` is unchanged and documented as the draft's key
  rule, not the policy.

### Verification
- `cnsa_policy_is_exclusive` enumerates every signature algorithm IronCrypto
  names and fails if the policy admits one outside its permitted set, or if a
  chain or an issuance outside it gets through. Adding ECDSA P-256 or
  ML-DSA-87 to the list was seen to fail it.
- Tests for P-384 paths, CRLs and OCSP responses under the policy and the
  refusal of ML-DSA-87 alone; for dual chains, including a mismatched subject;
  for the CA key base size under each issuance policy; and for the two new
  purposes, including anyExtendedKeyUsage and extended-key-usage chaining.
- Tests for the refusal of SLH-DSA, HSS/LMS and composite keys and signature
  algorithms as unsupported (REQ-CFG-011).

### Documentation
- `SECURITY.md` maps the NSA press release, both copies of the ONCD/NSA/CISA
  joint statement, NSA CSA PP-26-4956 action by action, the CISA alert, the
  CISA Defense Critical Infrastructure Community Coordination Guide, the four
  formal-math lattice papers and CIRG's assessment to what IronPKI does and
  what the operator must do. It claims no validation of any kind.
- The README states what IronPKI supports for post-quantum signatures on
  IronCrypto 0.4.0, the CNSA policy, and the gaps: no HSS/LMS, SLH-DSA or
  composite certificates, and no firmware or code-signature verification.

## 0.5.0 (2026-11-10)

Requires IronCrypto 0.4.0, below 0.5. Nothing in IronPKI's own API changed,
but `sign` re-exports IronCrypto's `PublicKey` and `SignatureAlgorithm`, so
those types are now IronCrypto 0.4's, and a caller on 0.3 must move with it.
Hence 0.5.0 and not 0.4.2.

### Changed
- IronCrypto 0.3.1 to 0.4.0. A caret requirement on 0.3 put a second
  IronCrypto beside 0.4 in a workspace that uses both.

### Verification
- `tests/no_encryption.rs` fails if `src/` carries the PBES2, PBKDF2,
  HMAC-SHA-256 or AES-256-CBC object identifiers, dotted or as DER, or if
  the crate depends directly on ic-kdf, ic-cipher or ic-mac. Keys encrypted
  at rest are IronCrypto's (`ic_pkix::pbes2`).

## 0.4.1 (2026-10-17)

A failed IronCrypto module is reported as one. No API removed or changed;
`ErrorKind`, which is non-exhaustive, gains a kind.

### Added
- `ErrorKind::ModuleState` (`module-state`, REQ-ERR-001): IronCrypto
  refused because of the module's state, its error state, failed
  self-tests, or an algorithm not approved in approved mode. It was
  `crypto` where it was reported at all.

### Fixed
- REQ-ERR-001: a module that refused was taken for a bad input in four
  places. Path search noted the refusal as one candidate's failure and went
  on, and could report an earlier candidate's (an expired intermediate's,
  say) in its place; it now stops with module-state. An OCSP response was
  called unsigned, after trying its other responders; a CRL loaded for its
  issuer was called badly signed; and one checked at validation time was
  passed over as if it did not verify. All fail closed before and after:
  nothing was accepted that should not have been. What changes is that the
  caller is told the module failed, not that the peer sent something bad.

### Verification
- `tests/error_state.rs` requires module-state of every refusal, with a
  path whose expired intermediate comes before the good one, and a CRL
  loaded after the module failed. Each of the five changes reverted alone
  fails it. The CRL checked at validation time and a delegated OCSP
  responder's certificate cannot be reached in the error state, since the
  path's or response's own signature refuses first; they are changed alike
  and not separately tested.

## 0.4.0 (2026-10-16)

Moves onto IronCrypto 0.3. Breaking only in that: IronCrypto's types appear
in this crate's interface (`Signer`, `RandomSource`, `SignatureScheme`), so
a caller has to move to IronCrypto 0.3 with it. Nothing else in the
interface changed.

### Changed
- IronCrypto 0.3.1 or later, in place of 0.2.21 or later. Since 0.3.0 its
  hashes refuse once the module is in its error state. A refused hash is
  returned as the error it is: making a key identifier, or the CertID
  hashes of an OCSP response, fails with `crypto`; and an OCSP response is
  not passed over as naming another certificate because its CertID could
  not be hashed.

### Verification
- `tests/error_state.rs`: once IronCrypto is in its error state, no chain
  validates by either validator, no OCSP response is accepted, and no
  certificate or response is issued, with a random source that cannot
  refuse so that what refuses is the signing and hashing. In verification
  the signature is checked first and refuses first, so the hash refusals
  are reached only by issuance; the test holds the outcome, not which check
  gives it.

## 0.3.0 (2026-10-12)

URI alternative names, read and issued, and PKCS#10 certificate requests,
read and made. One breaking change: `CertificateParams` can no longer be
built field by field outside this crate.

### Added
- `Certificate::uri_names` (REQ-X509-091): a certificate's
  uniformResourceIdentifier alternative names, as written. Read them from a
  certificate that has been validated; matching one is the caller's.
- `CertificateParams::uris` (REQ-X509-092): URIs to issue as alternative
  names. A URI that is not absolute (a scheme, a colon, then at least one
  printable character, no space) is refused, as RFC 5280 section 4.2.1.6
  requires.
- `CertificateParams::new(subject_cn, not_before, not_after, serial)`: an
  end entity with no alternative names and no extended key usage; set the
  other fields after.
- `x509::request` (REQ-CSR-001 to 004), PKCS#10 (RFC 2986):
  `CertificateRequest::parse` holds a request to DER and RFC 2986, and its
  requested extensions to the rules for a certificate's;
  `CertificateRequest::verify` checks the request was signed by the key it
  names, under an algorithm the caller allows; the subject, key and
  requested DNS, IP and URI names and extensions are readable; `build` makes
  a request for a key. Nothing requested is issued unless the CA puts it in
  the certificate: build `CertificateParams` from what is accepted and pass
  `CertificateRequest::spki_der` to `issue`.

### Changed
- `CertificateParams` is `#[non_exhaustive]`, so that a field can be added
  without breaking callers again. Use `CertificateParams::new`.

### Not covered
- Only a request's `extensionRequest` attribute is read. Others, such as a
  challenge password, are checked for their shape and passed over.
- ECDSA is verified with each curve's own hash only, in requests as in
  certificates: P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512.
  OpenSSL signs a request with SHA-256 unless told otherwise, so a P-384 or
  P-521 request it makes needs `-sha384` or `-sha512`; one without is
  refused as unsupported.

### Verification
- Against OpenSSL 3.5.7, in `tests/openssl_interop.rs`: this crate reads
  and verifies the requests OpenSSL makes, for ECDSA P-256, P-384 and P-521,
  Ed25519, RSA and ML-DSA keys, with and without a challenge password beside
  the requested extensions, and refuses one with a changed signature;
  OpenSSL verifies the requests this crate makes, for every key kind it
  makes them with, and reads their names; and URI names agree both ways,
  in a certificate OpenSSL issues from its request and in one this crate
  issues from the same request, which OpenSSL validates.
- The `pki` fuzz target parses its input as a certificate request too, and
  reads URI names; a request is among its seeds.

## 0.2.2 (2026-10-12)

NIST's PKITS policy cases join the tests. No change to the library.

### Verification
- NIST's PKITS, sections 4.8 to 4.12 (certificate policies,
  requireExplicitPolicy, policy mappings, inhibitPolicyMapping,
  inhibitAnyPolicy): 88 cases with the suite's inputs and expected results,
  run through both validators in `tests/pkits.rs`. The 80 that reach policy
  processing get the suite's verdict and, where policies are named, its
  user-constrained-policy-set. In six the last certificate is a CA
  certificate, which this crate never accepts as an end entity; two of
  them the suite accepts. Two more are refused as the suite says, but at
  parse. The certificates are NIST's, unchanged; the cases were extracted
  from BoringSSL's encoding of the suite and checked against the PKITS
  document in four places. Of 30 deliberate breaks of the policy rules
  these cases catch 18: none of them maps a policy under anyPolicy.

## 0.2.1 (2026-10-11)

Two defects in how certificate policy processing bounds its work, both in
0.1.3 and 0.2.0. Neither accepted a path it should not have. No API
change.

### Fixed
- Paths RFC 5280 accepts were refused as too involved. The work was
  counted in evaluations, 8,192 to a path, and ordinary paths needed
  more: five certificates listing 30 policies each, with a caller naming
  64 policies, and no mappings or anyPolicy anywhere. Work is now counted
  by list entries examined, a million to a path; a policy the caller names
  that the path never mentions is dismissed for the cost of looking.
  Eight certificates of 100 policies each with 64 named take a tenth of
  the budget. A path whose mappings fan in at level after
  level can still exhaust it and be refused: nothing is remembered
  between questions, so such a path multiplies them.
- The bound did not bound the time. Scans for anyPolicy were not counted,
  and a certificate could list one policy 256 times, so a path under a
  trusted anchor could be made to take 170 ms for one evaluation at the
  default path length, and 1.2 s at 64 certificates. Whether a level has
  an anyPolicy node is now worked out once for the path, every scan is
  counted by its length, and exhausting the budget takes about 15 ms on
  the same machine.

### Changed
- A certificate that lists a policy twice no longer parses (RFC 5280
  section 4.2.1.4: a policy appears once), and neither does one whose
  policy qualifiers are not each an identifier and one value. Both were
  accepted before (REQ-X509-089).

### Verification
- These were found by a second reading of `src/x509_policy.rs` against
  RFC 5280's text, made by another instance of the model that wrote it and
  given the code and the RFC only. It is not an independent review. It
  wrote a reference of its own, compared 18 million paths drawn at random
  and found no wrong verdict; it found the two defects above and that the
  parser accepted what is now refused.
- The paths it found refused are tests, with the steps each takes; the
  work for a path is exposed to the tests, and one path's cost is pinned
  to the step.
- The comparison with the tree in the tests draws wider paths, as that
  reading asked: up to eight certificates over six policies, lists in any
  order, and a caller's list with duplicates, policies no certificate has
  and anyPolicy. 400,000 paths; those that exhaust the budget are counted
  and held to fewer than one in a thousand.

## 0.1.4 (2026-10-12, from branch release-0.1.x)

0.2.1's fixes, backported to the 0.1 line for IronSocketLayer 0.4 and
those who reach IronPKI through it. See that branch's changelog.

## 0.2.0 (2026-10-11)

A caller can say which certificate policies it accepts. One breaking
change: `VerifyOptions`, `ChainReport` and `FixedChainReport` can no
longer be built or matched field by field outside this crate.

### Added
- `VerifyOptions::policy`, a `PolicyOptions` (REQ-X509-090): the inputs of
  RFC 5280 section 6.1.1. `acceptable` names up to 64 policies the caller
  accepts, by the contents of their identifiers; `require_explicit`
  requires a valid policy from the start of the path; `inhibit_mapping`
  and `inhibit_any` inhibit policy mapping and anyPolicy from the start.
  `VerifyOptions::new` sets `PolicyOptions::any()`, RFC 5280's defaults,
  under which nothing changes from 0.1.3.
- `PolicyOptions::require(&[..])`, for a caller that means "only these
  policies". Naming policies requires none by itself, as the RFC has it: a
  path without policies is still accepted unless one is required.
- `ChainReport::policy` and `FixedChainReport::policy`, a `PolicyOutcome`:
  whether a policy was required of the path, and which of the caller's
  policies are valid for it, one bit for each.
- The caller's policies are compared in the trust anchor's own domain
  (RFC 5280 section 6.1.5 (g)): under a policy mapping, the policy to name
  is the one the anchor's side knows, not the one the leaf lists.

### Changed
- `VerifyOptions`, `ChainReport` and `FixedChainReport` are
  `#[non_exhaustive]`, so that a field can be added without breaking
  callers again. Build options with `VerifyOptions::new` and set fields
  after; read reports by field.
- Policy inputs that cannot be evaluated are `invalid-config`, before
  anything is parsed: more than 64 policies, or one that is not an object
  identifier's contents.

### Verification
- The reference in the tests, RFC 5280's policy tree written out, gains
  the caller's inputs and the intersection of section 6.1.5 (g). The
  comparison over 300,000 paths draws inputs for half of them and compares
  the whole outcome: accepted or refused, whether a policy was required,
  and which of the caller's policies are valid.
- 20 more OpenSSL-issued paths are judged with a caller's inputs, given to
  OpenSSL as `-policy`, `-explicit_policy`, `-inhibit_map` and
  `-inhibit_any`: 46 in all, the same verdict from OpenSSL and from both
  validators on each.
- Fuzzing under AddressSanitizer, without a finding: both targets for 301
  s each with the caller's policy inputs varied, and `pki` for 1,801 s
  (8,220,571 runs). `pki_differential` also ran 1,801 s on 0.1.3 as
  released (4,467,003 runs).

## 0.1.3 (2026-10-11)

Certificate policies are processed, the CNSA profiles' key rule covers
every certificate presented, and OCSP responses built here use SHA-384
certificate identifiers. Two functions are added; nothing is removed.

### Added
- `x509::check_cnsa1_keys` and `x509::check_cnsa2_keys` (REQ-CFG-009): the
  key of every certificate given, whether a path uses it or not, must be
  one of its CNSA suite: P-384 or RSA of 3072 or 4096 bits (RFC 8603
  section 4.1), or ML-DSA-87 or ML-KEM-1024
  (draft-jenkins-cnsa2-pkix-profile-05 section 4). `check_cnsa1_rsa_keys`
  remains, for the RSA rule alone.

### Changed
- Certificate policies are processed (REQ-X509-088), as RFC 5280 section
  6.1 has it for a caller that accepts any policy and requires none at the
  start. A path is refused with `certificate-usage` when a certificate on
  it requires an explicit policy (`policyConstraints`) and, where that
  takes effect, no policy is valid down to the leaf; `policyMappings`,
  inhibited mapping, `inhibitAnyPolicy` and the exemption of self-issued
  certificates are applied. Two things change for existing callers:
  - a critical `policyConstraints`, `policyMappings` or `inhibitAnyPolicy`
    no longer refuses the path as an unknown critical extension;
  - a path that requires an explicit policy and has none valid is refused,
    where it was accepted if the requirement was not marked critical.
  The trust anchor's own policy extensions are not processed. A caller
  cannot yet name the policies it accepts or require one itself. The work
  is bounded: a path whose policies need more than 8,192 evaluations (a
  bound that 0.2.1 replaces, having refused paths it should not have) is
  refused, as is one of more than 64 certificates.
- The four policy extensions are held to their encodings when a
  certificate is parsed (REQ-X509-089): `certificatePolicies` and
  `policyMappings` are nonempty lists of at most 256 entries, a mapping
  names anyPolicy on neither side, `policyConstraints` holds at least one
  count, and counts are minimal nonnegative integers. `certificatePolicies`
  was not examined before, so a certificate with a malformed one, which
  used to parse, no longer does.
- An OCSP response built here identifies the certificate with SHA-384
  hashes, where it used SHA-256 (REQ-OCSP-035). The CNSA certificate
  profiles allow no shorter hash outside a signature. Verification is
  unchanged: SHA-256, SHA-384 and SHA-512 CertIDs are checked in full,
  SHA-1 by serial and signature. A verifier that looks a certificate up by
  one hash only must now be asked for SHA-384 (`openssl ocsp -sha384`).

### Verification
- The differential fuzz fixtures carry URI and directory-name constraints,
  names of both forms and every policy extension. Both targets ran five
  minutes each with policy processing in place, without a finding. 0.1.2's
  own validator change had not been fuzzed before it was published; it was
  afterwards, three minutes a target, without a finding.

## 0.1.2 (2026-10-10)

directoryName and URI name constraints are evaluated, and the validator is
compared with OpenSSL 3.5. No API change.

### Changed
- directoryName constraints are evaluated (REQ-X509-086), where a path
  under one used to be refused as unsupported. A name is within a subtree
  whose relative distinguished names are the first of its own, in order
  (RFC 5280 §4.2.1.10). The constraint governs a subject that is not empty
  and directoryName alternative names alike, so a permitted subtree binds
  the subject of every certificate below the constraining CA. Printable
  ASCII in a PrintableString or a UTF8String is compared without regard to
  case or spacing. Anything else is the same value only when its encoding
  is: text outside ASCII, other string types, an IA5String that differs in
  case, and a relative distinguished name of several attributes. Where that
  leaves a comparison undecided, a permitted subtree does not cover the
  name and an excluded one refuses the path.
- uniformResourceIdentifier constraints are evaluated (REQ-X509-087),
  likewise. The constraint governs the host of each URI alternative name: a
  host names that host alone, and a domain with a leading dot every host
  below it. A URI with no authority, or with an address for a host, is
  refused wherever a URI constraint applies, as RFC 5280 requires; so is
  every path under a constraint that is neither a host nor a domain.
- One of IronPrivacyGuard's recorded paths is therefore judged differently,
  and named in `tests/pyca_vectors.rs`: a leaf whose subject is the name a
  directoryName constraint permits was recorded as refused, because the
  constraint was not evaluated, and is now accepted. OpenSSL 3.5 accepts
  it too.

### Verification
- Agreement with OpenSSL 3.5 in both directions, in
  `tests/openssl_interop.rs` (ignored unless asked for; they need `openssl`
  on `PATH`). OpenSSL, with `-x509_strict`, verifies the chains this crate
  issues with ECDSA P-256, P-384 and P-521, Ed25519 and ML-DSA-44, -65 and
  -87 keys. Both validators here verify chains OpenSSL issues with those,
  with RSA PKCS#1 v1.5 and with RSA-PSS, and refuse each under another root
  and for another name. Each honours the other's CRL, revoked and not, and
  reads the other's OCSP responses, good and revoked.
- Certificate policies judged beside OpenSSL: 26 OpenSSL-issued paths with
  policies, mappings, requireExplicitPolicy, inhibitPolicyMapping and
  inhibitAnyPolicy get the same verdict from OpenSSL (told
  `-policy anyPolicy`, RFC 5280's default) and from both validators here.
- Policy processing here does not build RFC 5280's policy tree, because
  one of the two validators does not allocate. A test writes the tree out
  as the RFC does and compares verdicts on 300,000 paths of one to five
  certificates drawn from a fixed sequence; they agree on every one.
- Name constraints judged beside OpenSSL: 63 OpenSSL-issued leaves under
  permitted and excluded DNS, address, e-mail, URI and directory-name
  subtrees get the same verdict from OpenSSL and from both validators
  here, and the verdict RFC 5280 gives. One rule is left out as a
  deliberate difference: a wildcard reaching into an excluded DNS subtree
  is refused here and read literally by OpenSSL.
- Two fuzz targets of this crate's own, in `fuzz/`: `pki`, for everything
  read as DER (certificates, CRLs, OCSP responses, trust anchors in both
  forms) under each purpose, and `pki_differential`, which fails if the two
  path validators disagree. The seed corpus includes every PyCA certificate
  in `tests/vectors`.

## 0.1.1 (2026-10-10)

rfc822Name constraints are evaluated, and 93 more independently generated
cases hold the validator. No API change.

### Changed
- rfc822Name constraints are evaluated (REQ-X509-085), where a path under
  one used to be refused as unsupported. A host names every mailbox at that
  host, a domain with a leading dot every mailbox at a host below it, and a
  mailbox that mailbox alone, with the local part compared exactly
  (RFC 5280 §4.2.1.10). The constraint governs rfc822Name alternative names
  and emailAddress attributes of the subject alike. An address or a
  constraint with no rule still refuses the path, and directory-name and
  URI constraints are still not evaluated.

### Verification
- 93 more cases from an independent implementation: IronPrivacyGuard's
  PyCA `cryptography` vectors for TLS server identity (41), path building
  (30) and certificate signatures (22), copied unchanged with their
  generators' provenance. IronPKI's verdict is the recorded one in 89. The
  four where it differs are named in the tests with the rule: a dNSName
  with a trailing dot names the same host; anyExtendedKeyUsage stands for
  the TLS purposes; a wildcard under a DNS constraint is evaluated, and
  `*.example.test` is within a permitted `example.test`; and P-521
  signatures are verified.
- A wildcard dNSName is tested against DNS constraints for the names it can
  match: refused under an excluded subtree it reaches into and under a
  permitted subtree it reaches out of.

## 0.1.0 (2026-10-10)

The first version.

- Scaffolded IronPKI: workspace, licence, CI, dependency policy, the initial
  types and the design notes in `docs/`. Not published.
- Moved IronSocketLayer 0.3.4's certificate code here as `ironpki::x509`,
  with its 217 tests: parsing, path validation, name matching, CRLs, OCSP
  responses and issuance. Signatures are verified by IronCrypto's `ic-sig`
  and issuance signs through any `ic_core::sig::Signer`. Algorithms are
  IronCrypto's `SignatureAlgorithm`; errors are this crate's own. A SHA-1
  signature algorithm is refused as policy when a certificate's algorithm
  is read, since IronCrypto does not name it. The code does not yet use
  `TrustAnchor` or `Limits`.
- Validation is for a `Purpose`, which replaces the validator's own `Usage`,
  and `Purpose::TpmEndorsementKey` is implemented (REQ-X509-080): the leaf
  must name the endorsement-key purpose if it has an extended key usage,
  and anyExtendedKeyUsage does not stand for it; its key usage need not
  allow `digitalSignature`; and a key of a kind no signature is verified
  with, such as one marked RSAES-OAEP, is not read, which the report says
  (`UNEXAMINED_KEY`). The TLS purposes behave as before. Checked against
  ten certificates made with PyCA `cryptography`, from IronPrivacyGuard.
- `VerifyOptions::new` takes `Limits`, and the validator's bounds come from
  it: path length, candidate certificates, trust anchors, signature checks
  and certificate size. A request beyond them is refused before it is
  parsed (REQ-X509-081). There is no default: `Limits::ONLINE` keeps the 24
  signature checks IronSocketLayer used; `Limits::DEFAULT` allows 256.
- `RootStore::add` takes a `TrustAnchor` in either form (REQ-X509-082).
- A report names the anchor a path ended at by its subject and key,
  `anchor_subject` and `anchor_spki`, in both validators (REQ-X509-083).
- Accepting a leaf that is itself a trust anchor, without a path, is an
  option, `VerifyOptions::accept_anchor_as_leaf`: on for the TLS purposes,
  as before, and off for an endorsement key (REQ-X509-084).
- `docs/TRACEABILITY.md` lists the 146 requirements tagged in the source and
  the tests that verify each; `tests/traceability.rs` fails if a tag has no
  row, a row has no tag, or a cited test does not exist. Four of
  IronSocketLayer's certificate hardening tests, which used only this code,
  moved here with it.
- The tests sign with IronCrypto's `ic_sig::SoftwareSigner`; the signing code
  they first brought from IronSocketLayer is gone. IronCrypto 0.2.21 is now
  the minimum.
