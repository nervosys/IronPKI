//! Validation makes no heap allocation for a signature. `REQ-X509-093`.
//!
//! `verify_chain_fixed` holds a path in fixed slots, and a caller that
//! promises no allocation during a handshake (IronSocketLayer's fixed engine)
//! relies on it. With `std`, IronCrypto's default ML-DSA verifier holds its
//! matrix on the heap; IronPKI verifies through `ic_sig::verify_streamed`,
//! which does not. This counts the allocator calls of a whole validation,
//! CRLs and an OCSP response included, for each kind of key.
//!
//! The counting allocator wraps the system's in a few lines of `unsafe`. This
//! file is the one place IronPKI allows it (CONTRIBUTING.md); `src/lib.rs`
//! forbids it in the library.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use ic_core::sig::Signer;
use ic_pkix::{KeyAlgorithm, MlDsaParameterSet, MlDsaPrivateKey, PrivateKeyInfo};
use ic_sig::SoftwareSigner;
use ironpki::sign::VERIFY_ALGORITHMS;
use ironpki::x509::crl::{self, CrlStore};
use ironpki::x509::ocsp::{self, CertStatus};
use ironpki::x509::{
    self, Certificate, CertificateParams, RootStore, VerifyOptions, verify_chain_fixed,
};
use ironpki::{ErrorKind, Limits, Purpose};

struct Counting;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static CALLS: Cell<usize> = const { Cell::new(0) };
}

fn note() {
    // `try_with`: the allocator also runs while a thread's locals are torn down.
    let _ = COUNTING.try_with(|on| {
        if on.get() {
            let _ = CALLS.try_with(|n| n.set(n.get() + 1));
        }
    });
}

// SAFETY: every call is passed to `System` unchanged; only a count is kept.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note();
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note();
        unsafe { System.realloc(ptr, layout, new_size) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// `f`'s result and how many allocator calls this thread made running it.
fn allocations<T>(f: impl FnOnce() -> T) -> (T, usize) {
    CALLS.with(|n| n.set(0));
    COUNTING.with(|on| on.set(true));
    let r = f();
    COUNTING.with(|on| on.set(false));
    (r, CALLS.with(Cell::get))
}

/// Inside every certificate's validity.
const NOW: u64 = 1_800_000_000;

#[derive(Clone, Copy, Debug)]
enum Kind {
    EcdsaP256,
    EcdsaP384,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

const KINDS: [Kind; 5] = [
    Kind::EcdsaP256,
    Kind::EcdsaP384,
    Kind::MlDsa44,
    Kind::MlDsa65,
    Kind::MlDsa87,
];

fn key(kind: Kind, rng: &mut ic_drbg::Rng) -> SoftwareSigner {
    let mut der = [0u8; 256];
    // A random EC scalar is out of range with negligible probability.
    for _ in 0..64 {
        let mut secret = [0u8; 48];
        rng.fill(&mut secret).unwrap();
        let ec = |algorithm, private_key| PrivateKeyInfo::Ec {
            algorithm,
            private_key,
            public_key: None,
        };
        let ml_dsa = |set| MlDsaPrivateKey::Seed {
            set,
            seed: &secret[..32],
        };
        let n = match kind {
            Kind::EcdsaP256 => ec(KeyAlgorithm::EcP256, &secret[..32]).to_der(&mut der),
            Kind::EcdsaP384 => ec(KeyAlgorithm::EcP384, &secret[..48]).to_der(&mut der),
            Kind::MlDsa44 => ml_dsa(MlDsaParameterSet::MlDsa44).to_der(&mut der),
            Kind::MlDsa65 => ml_dsa(MlDsaParameterSet::MlDsa65).to_der(&mut der),
            Kind::MlDsa87 => ml_dsa(MlDsaParameterSet::MlDsa87).to_der(&mut der),
        }
        .unwrap();
        if let Ok(k) = SoftwareSigner::from_pkcs8(&der[..n]) {
            return k;
        }
    }
    panic!("no {kind:?} key");
}

fn params<'a>(cn: &'a str, ca: bool, serial: u8) -> CertificateParams<'a> {
    let mut p = CertificateParams::new(cn, NOW - 86_400, NOW + 86_400, [serial; 16]);
    p.is_ca = ca;
    if !ca {
        p.dns_names = &["example.com"];
        p.usage = &[Purpose::TlsServer];
    }
    p
}

#[test]
fn fixed_validation_with_crls_and_ocsp_makes_no_allocation() {
    let mut rng = ic_drbg::Rng::from_os().unwrap();
    for kind in KINDS {
        // Everything is built and parsed before counting starts.
        let root_key = key(kind, &mut rng);
        let int_key = key(kind, &mut rng);
        let leaf_key = key(kind, &mut rng);
        let root = x509::self_signed(&params("root", true, 1), &root_key, &mut rng).unwrap();
        let int = x509::issue(
            &params("int", true, 2),
            int_key.public_key(),
            &root,
            &root_key,
            &mut rng,
        )
        .unwrap();
        let leaf = x509::issue(
            &params("leaf", false, 3),
            leaf_key.public_key(),
            &int,
            &int_key,
            &mut rng,
        )
        .unwrap();
        let root_crl =
            crl::build(&root, &root_key, &[], NOW - 60, NOW + 3600, 1, &mut rng).unwrap();
        let int_crl = crl::build(&int, &int_key, &[], NOW - 60, NOW + 3600, 1, &mut rng).unwrap();
        let response = ocsp::build_response(
            &leaf,
            &int,
            &int_key,
            CertStatus::Good,
            NOW - 60,
            NOW + 3600,
            &mut rng,
        )
        .unwrap();
        let mut roots = RootStore::new();
        roots.add_der(&root).unwrap();
        // Added without their issuer, so validation verifies their signatures.
        let mut crls = CrlStore::new();
        crls.add_der(&root_crl).unwrap();
        crls.add_der(&int_crl).unwrap();
        let mut opts =
            VerifyOptions::new(NOW, Purpose::TlsServer, VERIFY_ALGORITHMS, Limits::DEFAULT);
        opts.crls = Some(&crls);
        opts.require_crl = true;
        let int_cert = Certificate::parse(&int).unwrap();

        let (report, calls) = allocations(|| {
            verify_chain_fixed(&leaf, &[&int[..]], &roots, &opts).map(|r| r.crl_checked)
        });
        assert!(report.unwrap(), "{kind:?}");
        assert_eq!(calls, 0, "{kind:?}: allocations validating the path");

        // A refusal allocates nothing either.
        let mut damaged = leaf.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        let (refused, calls) = allocations(|| {
            verify_chain_fixed(&damaged, &[&int[..]], &roots, &opts)
                .err()
                .map(|e| e.kind())
        });
        assert_eq!(refused, Some(ErrorKind::BadCertificate), "{kind:?}");
        assert_eq!(calls, 0, "{kind:?}: allocations refusing the path");

        let (status, calls) = allocations(|| {
            ocsp::verify_response(
                &response,
                &leaf,
                int_cert.subject_der(),
                int_key.public_key(),
                NOW,
                VERIFY_ALGORITHMS,
            )
            .map(|v| v.status == CertStatus::Good)
        });
        assert!(status.unwrap(), "{kind:?}");
        assert_eq!(
            calls, 0,
            "{kind:?}: allocations verifying the OCSP response"
        );
    }
}
