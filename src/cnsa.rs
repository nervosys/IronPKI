//! Where a validated path, or an issued certificate, stands against the CNSA
//! policy (owner decision D6, 2026-12-03).
//!
//! The default validator still accepts classical paths that the web PKI and
//! older deployments need: signatures are not open to harvest-now-decrypt-later,
//! so interoperability wins there. The acceptance is not silent. Every
//! [`crate::x509::ChainReport`] carries a [`CnsaStanding`], and a path outside
//! the policy comes with a [`CnsaDiagnostic`] that says what was accepted, why
//! it is outside the policy, and what to use instead. The diagnostic is a
//! report only: it changes no validation outcome and no certificate.
//!
//! The CNSA policy here is the one [`crate::x509::verify_cnsa_chain`] enforces:
//! an ECDSA P-384 key in every certificate and ECDSA P-384 with SHA-384 on
//! every link, with a parallel ML-DSA-87 chain when a post-quantum signature is
//! also required ([`crate::x509::verify_cnsa_dual`]).

use alloc::string::String;
use alloc::vec::Vec;

use crate::sign::{self, SignatureScheme};

/// `PublicKey::kind_id` of an ECDSA P-384 key.
pub(crate) const P384_KIND: &str = "ecdsa-p384";

/// How a path or certificate stands against the CNSA policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CnsaStanding {
    /// Every key is ECDSA P-384 and every link is ECDSA P-384 with SHA-384:
    /// the policy's classical half. A post-quantum chain is a separate
    /// matter, checked by [`crate::x509::verify_cnsa_dual`].
    Meets,
    /// Accepted by the default validator, outside the CNSA policy.
    Outside(CnsaDiagnostic),
}

impl CnsaStanding {
    /// Whether the path or certificate is outside the policy.
    pub fn is_outside(&self) -> bool {
        matches!(self, Self::Outside(_))
    }

    /// The diagnostic, when outside the policy.
    pub fn diagnostic(&self) -> Option<&CnsaDiagnostic> {
        match self {
            Self::Meets => None,
            Self::Outside(d) => Some(d),
        }
    }
}

/// What was accepted outside the CNSA policy, why, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CnsaDiagnostic {
    /// `PublicKey::kind_id` of each key outside the policy (or `unexamined`),
    /// without repeats.
    pub keys: Vec<&'static str>,
    /// `SignatureAlgorithm::id` of each link scheme outside the policy,
    /// without repeats.
    pub schemes: Vec<&'static str>,
    /// Why the default accepted it.
    pub reason: &'static str,
    /// The CNSA option.
    pub recommendation: &'static str,
}

impl CnsaDiagnostic {
    /// The diagnostic as a JSON object with the fields above. Every string
    /// in it is static ASCII with nothing to escape.
    pub fn to_json(&self) -> String {
        fn list(out: &mut String, items: &[&str]) {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(item);
                out.push('"');
            }
            out.push(']');
        }
        let mut out = String::from("{\"standing\":\"outside-cnsa\",\"keys\":");
        list(&mut out, &self.keys);
        out.push_str(",\"schemes\":");
        list(&mut out, &self.schemes);
        out.push_str(",\"reason\":\"");
        out.push_str(self.reason);
        out.push_str("\",\"recommendation\":\"");
        out.push_str(self.recommendation);
        out.push_str("\"}");
        out
    }
}

const REASON: &str = "Accepted for interoperability: the default profile still verifies classical keys and signatures that the web PKI and existing deployments use, because a signature is not open to harvest-now-decrypt-later. The path is outside the CNSA policy, which holds every key to ECDSA P-384 and every link to ECDSA P-384 with SHA-384.";

const RECOMMENDATION: &str = "Issue the path with ECDSA P-384 keys and SHA-384 (IssuancePolicy::Cnsa, the default) and, where a post-quantum signature is also required, a parallel ML-DSA-87 chain (IssuancePolicy::CnsaPostQuantum), then check both with verify_cnsa_dual. The CA can switch by reissuing; IronPKI issues both, as one way to get there. verify_cnsa_chain refuses everything else.";

/// Classify a path by the kind of every key on it and every link scheme.
pub(crate) fn assess(kinds: &[&'static str], schemes: &[SignatureScheme]) -> CnsaStanding {
    let mut keys: Vec<&'static str> = Vec::new();
    for &kind in kinds {
        if kind != P384_KIND && !keys.contains(&kind) {
            keys.push(kind);
        }
    }
    let mut outside: Vec<&'static str> = Vec::new();
    for scheme in schemes {
        if !sign::CNSA2_ALGORITHMS.contains(scheme) && !outside.contains(&scheme.id()) {
            outside.push(scheme.id());
        }
    }
    if keys.is_empty() && outside.is_empty() {
        return CnsaStanding::Meets;
    }
    CnsaStanding::Outside(CnsaDiagnostic {
        keys,
        schemes: outside,
        reason: REASON,
        recommendation: RECOMMENDATION,
    })
}
