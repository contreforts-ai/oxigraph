//! Primitives of the hardened vault routing: the vaulted-graph policy, the
//! keyed term ids and the sealed `vault_terms` record codec.
//!
//! Pure functions, no I/O. See oxnative issue #18 for the design.

use crate::model::{GraphNameRef, TermRef};
use crate::storage::StorageError;
use crate::storage::numeric_encoder::{EncodedTerm, StrHash};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Which graphs are stored in the vault. Fixed when the store is created.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VaultPolicy {
    /// Graphs vaulted by exact IRI.
    pub graphs: BTreeSet<String>,
    /// Graphs vaulted when their IRI starts with one of these strings.
    pub graph_prefixes: BTreeSet<String>,
    /// Whether the default graph is vaulted.
    pub default_graph: bool,
    /// Whether every blank-node graph is vaulted.
    pub blank_node_graphs: bool,
}

impl VaultPolicy {
    /// Total function: does a quad in this graph go to the vault?
    pub fn is_vaulted(&self, _graph_name: GraphNameRef<'_>) -> bool {
        todo!("P2: VaultPolicy::is_vaulted")
    }

    /// Order independent, versioned, length-prefixed serialization.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        todo!("P2: VaultPolicy::to_canonical_bytes")
    }
}

/// Keyed 16-byte term id, the only thing vault index keys hold.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VaultId(pub [u8; 16]);

/// Keyed HMAC-SHA256 state computing [`VaultId`]s.
pub struct VaultHasher {
    #[allow(dead_code)]
    k_id: Zeroizing<[u8; 32]>,
}

impl VaultHasher {
    pub fn new(k_id: [u8; 32]) -> Self {
        Self {
            k_id: Zeroizing::new(k_id),
        }
    }

    /// `HMAC-SHA256(k_id, "oxigraph-vault-term-v1\0" || write_term(t))[..16]`
    pub fn id(&self, _term: &EncodedTerm) -> VaultId {
        todo!("P2: VaultHasher::id")
    }
}

/// A decoded `vault_terms` record.
#[derive(Debug)]
pub struct VaultRecord {
    pub term: EncodedTerm,
    /// The strings of the term in `insert_term` order, hash-verified.
    pub strings: Vec<(StrHash, String)>,
}

/// Builds the `vault_terms` key and (unsealed) value of a term.
pub fn encode_record(
    _hasher: &VaultHasher,
    _term: TermRef<'_>,
    _encoded: &EncodedTerm,
) -> (VaultId, Vec<u8>) {
    todo!("P2: encode_record")
}

/// Decodes a record, re-verifying padding, every string hash and the key.
pub fn decode_record(
    _hasher: &VaultHasher,
    _key: &VaultId,
    _record: &[u8],
) -> Result<VaultRecord, StorageError> {
    todo!("P2: decode_record")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{BlankNode, Literal, NamedNode, Term};
    use crate::storage::binary_encoder::write_term;
    use crate::storage::numeric_encoder::{Decoder, StrLookup, insert_term};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use std::collections::HashMap;

    const K1: [u8; 32] = [7; 32];
    const K2: [u8; 32] = [8; 32];
    const XSD: &str = "http://www.w3.org/2001/XMLSchema#";

    fn nn(iri: &str) -> Term {
        NamedNode::new_unchecked(iri).into()
    }

    fn typed(value: &str, dt: &str) -> Term {
        Literal::new_typed_literal(value, NamedNode::new_unchecked(format!("{XSD}{dt}"))).into()
    }

    /// Every EncodedTerm variant reachable from a Term (small and big forms).
    fn all_terms() -> Vec<Term> {
        let big = "a string clearly longer than sixteen bytes";
        let mut t = vec![
            nn("http://example.com/s"),
            nn("http://example.com/a/very/long/iri/that/is/not/small"),
            BlankNode::new_unchecked("b1").into(),
            BlankNode::new_unchecked("a_long_blank_node_label").into(),
            BlankNode::default().into(),
            Literal::new_simple_literal("").into(),
            Literal::new_simple_literal("small").into(),
            Literal::new_simple_literal(big).into(),
            Literal::new_language_tagged_literal("small", "en")
                .unwrap()
                .into(),
            Literal::new_language_tagged_literal(big, "en")
                .unwrap()
                .into(),
            Literal::new_language_tagged_literal("small", "en-x-abcdefgh-ijklmnop")
                .unwrap()
                .into(),
            Literal::new_language_tagged_literal(big, "en-x-abcdefgh-ijklmnop")
                .unwrap()
                .into(),
            typed("custom", "unknownType"),
            Literal::new_typed_literal(big, NamedNode::new_unchecked("http://example.com/dt"))
                .into(),
            typed("true", "boolean"),
            typed("1.5", "float"),
            typed("1.5", "double"),
            typed("1.5", "decimal"),
            typed("42", "integer"),
            typed("2024-01-02", "date"),
            typed("2024-01-02T03:04:05Z", "dateTime"),
            typed("03:04:05", "time"),
            typed("2024", "gYear"),
            typed("2024-01", "gYearMonth"),
            typed("--01", "gMonth"),
            typed("--01-02", "gMonthDay"),
            typed("---02", "gDay"),
            typed("P1Y2M", "yearMonthDuration"),
            typed("P1DT2H", "dayTimeDuration"),
            typed("P1Y2M3DT4H", "duration"),
        ];
        #[cfg(feature = "rdf-12")]
        {
            use crate::model::{BaseDirection, Triple};
            for dir in [BaseDirection::Ltr, BaseDirection::Rtl] {
                for (v, l) in [
                    ("small", "ar"),
                    (big, "ar"),
                    ("small", "ar-x-abcdefgh-ijklmnop"),
                    (big, "ar-x-abcdefgh-ijklmnop"),
                ] {
                    t.push(
                        Literal::new_directional_language_tagged_literal(v, l, dir)
                            .unwrap()
                            .into(),
                    );
                }
            }
            let inner = Triple::new(
                NamedNode::new_unchecked("http://example.com/s"),
                NamedNode::new_unchecked("http://example.com/p"),
                Literal::new_simple_literal(big),
            );
            t.push(Term::Triple(Box::new(inner.clone())));
            t.push(Term::Triple(Box::new(Triple::new(
                BlankNode::new_unchecked("b1"),
                NamedNode::new_unchecked("http://example.com/p"),
                Term::Triple(Box::new(inner)),
            ))));
        }
        t
    }

    fn plain(encoded: &EncodedTerm) -> Vec<u8> {
        let mut v = Vec::new();
        write_term(&mut v, encoded);
        v
    }

    fn insert_strings(term: &Term) -> Vec<(StrHash, String)> {
        let encoded = EncodedTerm::from(term.as_ref());
        let mut out = Vec::new();
        insert_term(term.as_ref(), &encoded, &mut |h, s| {
            out.push((*h, s.to_owned()))
        });
        out
    }

    struct Strings(HashMap<StrHash, String>);
    impl StrLookup for Strings {
        fn get_str(&self, key: &StrHash) -> Result<Option<String>, StorageError> {
            Ok(self.0.get(key).cloned())
        }
    }

    fn enc(hasher: &VaultHasher, term: &Term) -> (VaultId, Vec<u8>) {
        encode_record(hasher, term.as_ref(), &EncodedTerm::from(term.as_ref()))
    }

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn policy_exact_prefix_default_bnode_matching() {
        let p = VaultPolicy {
            graphs: set(&["http://e/exact"]),
            graph_prefixes: set(&["http://e/pre/"]),
            default_graph: false,
            blank_node_graphs: false,
        };
        let named = |s: &str| NamedNode::new_unchecked(s);
        let v = |s: &str| p.is_vaulted(GraphNameRef::NamedNode(named(s).as_ref()));
        assert!(v("http://e/exact"));
        assert!(!v("http://e/exact/"), "exact match is not a prefix match");
        assert!(!v("http://e/exac"));
        assert!(!v("HTTP://E/EXACT"), "no normalization");
        assert!(v("http://e/pre/"));
        assert!(v("http://e/pre/anything"));
        assert!(!v("http://e/pre"));
        assert!(!v("http://e/other"));
        let b = BlankNode::new_unchecked("g");
        assert!(!p.is_vaulted(GraphNameRef::BlankNode(b.as_ref())));
        assert!(!p.is_vaulted(GraphNameRef::DefaultGraph));

        let p2 = VaultPolicy {
            default_graph: true,
            blank_node_graphs: true,
            ..VaultPolicy::default()
        };
        assert!(p2.is_vaulted(GraphNameRef::BlankNode(b.as_ref())));
        assert!(p2.is_vaulted(GraphNameRef::DefaultGraph));
        assert!(!p2.is_vaulted(GraphNameRef::NamedNode(named("http://e/exact").as_ref())));

        // empty prefix vaults every named graph, and nothing else
        let p3 = VaultPolicy {
            graph_prefixes: set(&[""]),
            ..VaultPolicy::default()
        };
        assert!(p3.is_vaulted(GraphNameRef::NamedNode(named("http://x").as_ref())));
        assert!(!p3.is_vaulted(GraphNameRef::DefaultGraph));
        assert!(!p3.is_vaulted(GraphNameRef::BlankNode(b.as_ref())));
    }

    #[test]
    fn policy_canonical_bytes_order_independent() {
        let a = VaultPolicy {
            graphs: set(&["g1", "g2", "g3"]),
            graph_prefixes: set(&["p1", "p2"]),
            default_graph: true,
            blank_node_graphs: false,
        };
        let mut b = VaultPolicy::default();
        for g in ["g3", "g1", "g2"] {
            b.graphs.insert(g.into());
        }
        for p in ["p2", "p1"] {
            b.graph_prefixes.insert(p.into());
        }
        b.default_graph = true;
        assert_eq!(a.to_canonical_bytes(), b.to_canonical_bytes());
        assert_eq!(a.to_canonical_bytes(), a.clone().to_canonical_bytes());
        assert_eq!(a.to_canonical_bytes()[0], 1, "leading format version");

        // every field matters
        let mut c = a.clone();
        c.default_graph = false;
        assert_ne!(a.to_canonical_bytes(), c.to_canonical_bytes());
        let mut c = a.clone();
        c.blank_node_graphs = true;
        assert_ne!(a.to_canonical_bytes(), c.to_canonical_bytes());
        // length prefixing: no ambiguity between concatenations
        let x = VaultPolicy {
            graphs: set(&["a", "bc"]),
            ..VaultPolicy::default()
        };
        let y = VaultPolicy {
            graphs: set(&["ab", "c"]),
            ..VaultPolicy::default()
        };
        assert_ne!(x.to_canonical_bytes(), y.to_canonical_bytes());
        // exact graphs and prefixes are different sets
        let z = VaultPolicy {
            graph_prefixes: set(&["a", "bc"]),
            ..VaultPolicy::default()
        };
        assert_ne!(x.to_canonical_bytes(), z.to_canonical_bytes());
    }

    #[test]
    fn vid_is_deterministic() {
        let h1 = VaultHasher::new(K1);
        let h2 = VaultHasher::new(K1);
        for t in all_terms() {
            let e = EncodedTerm::from(t.as_ref());
            assert_eq!(h1.id(&e), h1.id(&e));
            assert_eq!(h1.id(&e), h2.id(&e));
        }
        // and it is exactly the specified HMAC-SHA256 truncation
        let e = EncodedTerm::from(nn("http://example.com/s").as_ref());
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&K1).unwrap();
        mac.update(b"oxigraph-vault-term-v1\0");
        mac.update(&plain(&e));
        let full = mac.finalize().into_bytes();
        assert_eq!(h1.id(&e).0[..], full[..16]);
    }

    #[test]
    fn vid_depends_on_key() {
        let h1 = VaultHasher::new(K1);
        let h2 = VaultHasher::new(K2);
        for t in all_terms() {
            let e = EncodedTerm::from(t.as_ref());
            assert_ne!(h1.id(&e), h2.id(&e), "{t}");
        }
    }

    #[test]
    fn vid_differs_from_strhash_and_plain_bytes() {
        let h = VaultHasher::new(K1);
        let iri = "http://example.com/s";
        let e = EncodedTerm::from(nn(iri).as_ref());
        let id = h.id(&e).0;
        assert_ne!(id, StrHash::new(iri).to_be_bytes());
        let p = plain(&e);
        assert!(
            !p.windows(16).any(|w| w == id),
            "vid must not occur in the plain bytes"
        );
        assert!(!p.is_empty());
        // distinct terms get distinct ids
        let ids: BTreeSet<_> = all_terms()
            .iter()
            .map(|t| h.id(&EncodedTerm::from(t.as_ref())))
            .collect();
        assert_eq!(ids.len(), all_terms().len());
    }

    #[test]
    fn record_roundtrip_every_encodedterm_variant() {
        let h = VaultHasher::new(K1);
        for t in all_terms() {
            let encoded = EncodedTerm::from(t.as_ref());
            let (vid, rec) = enc(&h, &t);
            assert_eq!(vid, h.id(&encoded), "{t}");
            let d = decode_record(&h, &vid, &rec).unwrap_or_else(|e| panic!("{t}: {e}"));
            assert_eq!(d.term, encoded, "{t}");
            assert_eq!(
                d.strings,
                insert_strings(&t),
                "{t}: strings in insert_term order"
            );
            for (hash, s) in &d.strings {
                assert_eq!(*hash, StrHash::new(s));
            }
            // the decoded strings are enough to rebuild the original term
            let lookup = Strings(d.strings.iter().cloned().collect());
            assert_eq!(lookup.decode_term(&d.term).unwrap(), t);
        }
    }

    #[test]
    fn record_preserves_upstream_normalization() {
        let h = VaultHasher::new(K1);
        let a = typed("01", "integer");
        let b = typed("1", "integer");
        let (va, ra) = enc(&h, &a);
        let (vb, rb) = enc(&h, &b);
        assert_eq!(va, vb);
        assert_eq!(ra, rb);
        let d = decode_record(&h, &va, &ra).unwrap();
        assert_eq!(d.term, EncodedTerm::from(b.as_ref()));
        assert!(d.strings.is_empty(), "inlined numerics carry no strings");
    }

    #[test]
    fn record_padding_buckets() {
        let h = VaultHasher::new(K1);
        let lens: Vec<usize> = (0..200)
            .map(|n| {
                let t = Literal::new_simple_literal("x".repeat(n)).into();
                let (_, rec) = enc(&h, &t);
                assert_eq!(rec.len() % 32, 0);
                rec.len()
            })
            .collect();
        assert!(lens.windows(2).all(|w| w[0] <= w[1]), "monotonic buckets");
        assert!(lens.iter().all(|l| *l >= 32));
        // minimal padding: the record is the smallest multiple of 32 holding the content
        let t: Term = Literal::new_simple_literal("x".repeat(100)).into();
        let (_, rec) = enc(&h, &t);
        // version(1) + len(1) + plain(17) + n(1) + len(1) + 100 = 121 -> 128
        assert_eq!(rec.len(), 128);
        assert_eq!(rec[0], 1, "record_version 1");
        assert!(rec[121..].iter().all(|b| *b == 0));
        // a short term fits one bucket
        let (_, small) = enc(&h, &nn("http://e/s"));
        assert_eq!(small.len(), 32);
        // equal-bucket terms are indistinguishable by size
        let (_, other) = enc(&h, &nn("http://e/t"));
        assert_eq!(small.len(), other.len());
    }

    #[test]
    fn record_rejects_bad_padding() {
        let h = VaultHasher::new(K1);
        let t = nn("http://e/s");
        let (vid, rec) = enc(&h, &t);
        assert!(decode_record(&h, &vid, &rec).is_ok());
        let last = rec.len() - 1;
        let mut bad = rec.clone();
        bad[last] = 1;
        assert!(decode_record(&h, &vid, &bad).is_err(), "non-zero padding");
        // not a multiple of 32
        assert!(decode_record(&h, &vid, &rec[..last]).is_err());
        assert!(decode_record(&h, &vid, &[]).is_err());
        let mut bad = rec.clone();
        bad[0] = 2;
        assert!(
            decode_record(&h, &vid, &bad).is_err(),
            "unknown record version"
        );
    }

    #[test]
    fn record_rejects_trailing_garbage() {
        let h = VaultHasher::new(K1);
        let t: Term = Literal::new_simple_literal("a string longer than sixteen bytes").into();
        let (vid, rec) = enc(&h, &t);
        let mut bad = rec.clone();
        bad.push(0xff);
        assert!(decode_record(&h, &vid, &bad).is_err());
        // a whole extra zero block is not minimal padding
        let mut bad = rec.clone();
        bad.extend_from_slice(&[0; 32]);
        assert!(decode_record(&h, &vid, &bad).is_err());
        // garbage block after the content
        let mut bad = rec.clone();
        bad.extend_from_slice(&[0xab; 32]);
        assert!(decode_record(&h, &vid, &bad).is_err());
    }

    #[test]
    fn record_rejects_wrong_strhash() {
        let h = VaultHasher::new(K1);
        let value = "a string clearly longer than sixteen bytes";
        let t: Term = Literal::new_simple_literal(value).into();
        let (vid, rec) = enc(&h, &t);
        let pos = rec
            .windows(value.len())
            .position(|w| w == value.as_bytes())
            .unwrap();
        let mut bad = rec.clone();
        bad[pos] ^= 0x01; // same length, valid UTF-8, wrong hash
        assert!(decode_record(&h, &vid, &bad).is_err());
    }

    #[test]
    fn record_rejects_wrong_vid() {
        let h = VaultHasher::new(K1);
        let t = nn("http://e/s");
        let (vid, rec) = enc(&h, &t);
        let mut other = vid;
        other.0[0] ^= 1;
        assert!(decode_record(&h, &other, &rec).is_err(), "wrong key id");
        let (other_vid, _) = enc(&h, &nn("http://e/t"));
        assert!(decode_record(&h, &other_vid, &rec).is_err());
        // right id, wrong hasher key
        assert!(decode_record(&VaultHasher::new(K2), &vid, &rec).is_err());
        // plain bytes tampered so the record no longer matches its key
        let mut bad = rec.clone();
        let last_plain = 2 + plain(&EncodedTerm::from(t.as_ref())).len() - 1;
        bad[last_plain] ^= 1;
        assert!(decode_record(&h, &vid, &bad).is_err());
    }
}
