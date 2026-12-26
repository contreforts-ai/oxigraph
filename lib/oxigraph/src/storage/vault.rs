//! Primitives of the hardened vault routing: the vaulted-graph policy, the
//! keyed term ids and the sealed `vault_terms` record codec.
//!
//! Pure functions, no I/O. See oxnative issue #18 for the design.

// Not wired into the store yet: the routing lands in the next phases.
#![allow(dead_code)]

use crate::model::{GraphNameRef, TermRef};
use crate::storage::binary_encoder::{TermReader, write_term};
use crate::storage::numeric_encoder::{Decoder, EncodedTerm, StrHash, StrLookup, insert_term};
use crate::storage::{CorruptionError, StorageError};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

const TERM_DOMAIN: &[u8] = b"oxigraph-vault-term-v1\0";
const ENTRY_DOMAIN: &[u8] = b"oxigraph-vault-entry-v1\0";
const ENTRY_TAG_LEN: usize = 16;
const POLICY_VERSION: u8 = 1;
const RECORD_VERSION: u8 = 1;
const RECORD_BLOCK: usize = 32;

#[expect(clippy::cast_possible_truncation)]
fn write_varint(sink: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        sink.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    sink.push(v as u8);
}

fn corrupt(msg: &str) -> StorageError {
    CorruptionError::msg(format!("Invalid vault term record: {msg}")).into()
}

/// Reads a canonical (shortest form) varint.
fn read_varint(buf: &mut &[u8]) -> Result<u64, StorageError> {
    let mut v = 0_u64;
    for i in 0..10 {
        let (&b, rest) = buf
            .split_first()
            .ok_or_else(|| corrupt("truncated varint"))?;
        *buf = rest;
        if i == 9 && b > 1 {
            return Err(corrupt("varint overflow"));
        }
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            if b == 0 && i > 0 {
                return Err(corrupt("non canonical varint"));
            }
            return Ok(v);
        }
    }
    Err(corrupt("varint too long"))
}

fn read_bytes<'a>(buf: &mut &'a [u8], len: u64) -> Result<&'a [u8], StorageError> {
    let len = usize::try_from(len).map_err(|_| corrupt("length overflow"))?;
    if len > buf.len() {
        return Err(corrupt("truncated"));
    }
    let (a, b) = buf.split_at(len);
    *buf = b;
    Ok(a)
}

/// Which graphs are stored in the vault. Fixed when the store is created.
#[derive(Clone, Debug, Eq, PartialEq)]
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

/// Vaults no graph but the blank-node ones.
impl Default for VaultPolicy {
    fn default() -> Self {
        Self {
            graphs: BTreeSet::new(),
            graph_prefixes: BTreeSet::new(),
            default_graph: false,
            blank_node_graphs: true,
        }
    }
}

impl VaultPolicy {
    /// Total function: does a quad in this graph go to the vault?
    pub fn is_vaulted(&self, graph_name: GraphNameRef<'_>) -> bool {
        match graph_name {
            GraphNameRef::DefaultGraph => self.default_graph,
            GraphNameRef::BlankNode(_) => self.blank_node_graphs,
            GraphNameRef::NamedNode(n) => {
                let iri = n.as_str();
                self.graphs.contains(iri)
                    || self
                        .graph_prefixes
                        .iter()
                        .any(|p| iri.starts_with(p.as_str()))
            }
        }
    }

    /// Order independent, versioned, length-prefixed serialization.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = vec![
            POLICY_VERSION,
            u8::from(self.default_graph) | (u8::from(self.blank_node_graphs) << 1),
        ];
        for set in [&self.graphs, &self.graph_prefixes] {
            write_varint(&mut out, set.len() as u64);
            for s in set {
                write_varint(&mut out, s.len() as u64);
                out.extend_from_slice(s.as_bytes());
            }
        }
        out
    }

    /// Strict inverse of [`Self::to_canonical_bytes`]: rejects unknown
    /// versions, reserved flag bits, truncation, trailing bytes, non UTF-8,
    /// unsorted or duplicate entries and non canonical varints.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, StorageError> {
        Self::decode_canonical(bytes)
            .map_err(|e| CorruptionError::msg(format!("Invalid vault policy record: {e}")).into())
    }

    fn decode_canonical(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut buf = bytes;
        let &[version, flags] = read_bytes(&mut buf, 2)? else {
            return Err(corrupt("truncated"));
        };
        if version != POLICY_VERSION {
            return Err(corrupt("unknown policy version"));
        }
        if flags & !0b11 != 0 {
            return Err(corrupt("reserved policy flags are set"));
        }
        let mut sets = [BTreeSet::new(), BTreeSet::new()];
        for set in &mut sets {
            let n = read_varint(&mut buf)?;
            // every entry consumes at least one byte, so a huge count ends in an error
            let mut previous: Option<&str> = None;
            for _ in 0..n {
                let len = read_varint(&mut buf)?;
                let s = std::str::from_utf8(read_bytes(&mut buf, len)?)
                    .map_err(|_| corrupt("string is not UTF-8"))?;
                if previous.is_some_and(|p| p >= s) {
                    return Err(corrupt("entries are not strictly sorted"));
                }
                previous = Some(s);
                set.insert(s.to_owned());
            }
        }
        if !buf.is_empty() {
            return Err(corrupt("trailing bytes"));
        }
        let [graphs, graph_prefixes] = sets;
        Ok(Self {
            graphs,
            graph_prefixes,
            default_graph: flags & 1 != 0,
            blank_node_graphs: flags & 2 != 0,
        })
    }
}

/// Keys of the `vault_meta` column family. Exactly these three records exist.
pub const META_FORMAT_KEY: &[u8] = b"format";
pub const META_K_ID_KEY: &[u8] = b"k_id";
pub const META_POLICY_KEY: &[u8] = b"policy";
/// Number of records of `vault_meta`; any other count is refused.
pub const META_RECORD_COUNT: usize = 3;

/// The `format` record: on-disk vault format, term id algorithm, `vault_terms`
/// record version and padding block. Compared byte for byte: any difference
/// is an unknown format and is refused.
///
/// `checksum=none`: removed index entries are not detected yet. A store with
/// index checksums will have another value here, so neither build opens the
/// stores of the other.
pub const FORMAT_RECORD: &[u8] =
    b"format=1\nid_alg=hmac-sha256-128\nrecord=1\npad=32\nentry_tag=hmac-sha256-128\nchecksum=none\n";

fn corrupt_meta(msg: &str) -> StorageError {
    CorruptionError::msg(format!("Invalid vault_meta: {msg}")).into()
}

/// Fails closed unless `record` is exactly the format this build writes.
pub fn check_format_record(record: &[u8]) -> Result<(), StorageError> {
    if record == FORMAT_RECORD {
        Ok(())
    } else {
        Err(corrupt_meta("unknown or unsupported vault format record"))
    }
}

/// Keyed 16-byte term id, the only thing vault index keys hold.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct VaultId(pub [u8; 16]);

/// Keyed HMAC-SHA256 state computing [`VaultId`]s.
pub struct VaultHasher {
    k_id: Zeroizing<[u8; 32]>,
}

impl VaultHasher {
    pub fn new(k_id: [u8; 32]) -> Self {
        Self {
            k_id: Zeroizing::new(k_id),
        }
    }

    /// `HMAC-SHA256(k_id, "oxigraph-vault-term-v1\0" || write_term(t))[..16]`
    pub fn id(&self, term: &EncodedTerm) -> VaultId {
        let mut plain = Vec::new();
        write_term(&mut plain, term);
        self.id_of_plain(&plain)
    }

    #[expect(clippy::expect_used)]
    fn mac(&self, plain: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k_id[..])
            .expect("HMAC accepts any key length");
        mac.update(TERM_DOMAIN);
        mac.update(plain);
        mac
    }

    fn id_of_plain(&self, plain: &[u8]) -> VaultId {
        let full = self.mac(plain).finalize().into_bytes();
        let mut id = [0; 16];
        id.copy_from_slice(&full[..16]);
        VaultId(id)
    }

    /// Key of an entry of the vault index `index`: `ids`, then the tag
    /// `HMAC-SHA256(k_id, "oxigraph-vault-entry-v1\0" || len(index) || index || ids)[..16]`.
    /// The tag is last, so that prefix scans on the ids work, and depends only
    /// on the entry, so that a removal can compute the key.
    pub fn entry_key(&self, index: &str, ids: &[u8]) -> Vec<u8> {
        let mut key = Vec::with_capacity(ids.len() + ENTRY_TAG_LEN);
        key.extend_from_slice(ids);
        let tag = self.entry_mac(index, ids).finalize().into_bytes();
        key.extend_from_slice(&tag[..ENTRY_TAG_LEN]);
        key
    }

    /// The ids of an entry read from the vault index `index`, or an error if
    /// this store did not write it there. The check is constant-time.
    pub fn check_entry<'a>(&self, index: &str, key: &'a [u8]) -> Result<&'a [u8], StorageError> {
        key.split_last_chunk::<ENTRY_TAG_LEN>()
            .filter(|(ids, tag)| {
                self.entry_mac(index, ids)
                    .verify_truncated_left(&tag[..])
                    .is_ok()
            })
            .map(|(ids, _)| ids)
            .ok_or_else(|| {
                CorruptionError::msg(format!("Invalid entry in the vault index {index}")).into()
            })
    }

    #[expect(clippy::expect_used)]
    fn entry_mac(&self, index: &str, ids: &[u8]) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.k_id[..])
            .expect("HMAC accepts any key length");
        mac.update(ENTRY_DOMAIN);
        mac.update(&[u8::try_from(index.len()).expect("index names are short")]);
        mac.update(index.as_bytes());
        mac.update(ids);
        mac
    }

    /// Constant-time check of a key against the plain term bytes.
    fn verify(&self, key: &VaultId, plain: &[u8]) -> bool {
        self.mac(plain).verify_truncated_left(&key.0).is_ok()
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
    hasher: &VaultHasher,
    term: TermRef<'_>,
    encoded: &EncodedTerm,
) -> (VaultId, Vec<u8>) {
    let mut plain = Vec::new();
    write_term(&mut plain, encoded);
    let vid = hasher.id_of_plain(&plain);
    let mut strings: Vec<(StrHash, String)> = Vec::new();
    insert_term(term, encoded, &mut |h, s| strings.push((*h, s.to_owned())));
    let mut rec = vec![RECORD_VERSION];
    write_varint(&mut rec, plain.len() as u64);
    rec.extend_from_slice(&plain);
    write_varint(&mut rec, strings.len() as u64);
    for (_, s) in &strings {
        write_varint(&mut rec, s.len() as u64);
        rec.extend_from_slice(s.as_bytes());
    }
    rec.resize(rec.len().div_ceil(RECORD_BLOCK).max(1) * RECORD_BLOCK, 0);
    (vid, rec)
}

/// The strings must be exactly those `insert_term` emits for the term, in
/// order: the HMAC only covers the plain bytes, so this binds the strings.
fn check_strings(term: &EncodedTerm, strings: &[(StrHash, String)]) -> Result<(), StorageError> {
    struct Lookup<'a>(&'a [(StrHash, String)]);
    impl StrLookup for Lookup<'_> {
        fn get_str(&self, key: &StrHash) -> Result<Option<String>, StorageError> {
            Ok(self
                .0
                .iter()
                .find(|(h, _)| h == key)
                .map(|(_, s)| s.clone()))
        }
    }
    let decoded = Lookup(strings)
        .decode_term(term)
        .map_err(|_| corrupt("term strings are missing"))?;
    let reencoded = EncodedTerm::from(decoded.as_ref());
    if &reencoded != term {
        return Err(corrupt("term is not canonical"));
    }
    let mut expected = Vec::with_capacity(strings.len());
    insert_term(decoded.as_ref(), &reencoded, &mut |h, s| {
        expected.push((*h, s.to_owned()));
    });
    if expected != strings {
        return Err(corrupt("strings do not match the term"));
    }
    Ok(())
}

/// Decodes a record, re-verifying padding, every string hash and the key.
pub fn decode_record(
    hasher: &VaultHasher,
    key: &VaultId,
    record: &[u8],
) -> Result<VaultRecord, StorageError> {
    if record.is_empty() || !record.len().is_multiple_of(RECORD_BLOCK) {
        return Err(corrupt("length is not a positive multiple of 32"));
    }
    let mut buf = record;
    if read_bytes(&mut buf, 1)?[0] != RECORD_VERSION {
        return Err(corrupt("unknown record version"));
    }
    let plain_len = read_varint(&mut buf)?;
    let plain = read_bytes(&mut buf, plain_len)?;
    if !hasher.verify(key, plain) {
        return Err(corrupt("term does not match its key"));
    }
    let mut reader = plain;
    let term = reader.read_term()?;
    if !reader.is_empty() {
        return Err(corrupt("trailing bytes after term"));
    }
    let n = read_varint(&mut buf)?;
    // every string takes at least one byte: bounds the allocation
    let n = usize::try_from(n)
        .ok()
        .filter(|n| *n <= buf.len())
        .ok_or_else(|| corrupt("string count exceeds record"))?;
    let mut strings = Vec::with_capacity(n);
    for _ in 0..n {
        let len = read_varint(&mut buf)?;
        let bytes = read_bytes(&mut buf, len)?;
        let s = std::str::from_utf8(bytes).map_err(|_| corrupt("string is not UTF-8"))?;
        strings.push((StrHash::new(s), s.to_owned()));
    }
    check_strings(&term, &strings)?;
    let content_len = record.len() - buf.len();
    if record.len() != content_len.div_ceil(RECORD_BLOCK).max(1) * RECORD_BLOCK {
        return Err(corrupt("padding is not minimal"));
    }
    if buf.iter().any(|b| *b != 0) {
        return Err(corrupt("non-zero padding"));
    }
    Ok(VaultRecord { term, strings })
}

#[cfg(test)]
#[expect(clippy::panic, clippy::assertions_on_result_states)]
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
        #[cfg_attr(not(feature = "rdf-12"), expect(unused_mut))]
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
    fn blank_node_graphs_are_vaulted_by_default() {
        let policy = VaultPolicy::default();
        assert!(policy.is_vaulted(BlankNode::default().as_ref().into()));
        assert!(!policy.is_vaulted(GraphNameRef::DefaultGraph));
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
            blank_node_graphs: false,
            ..VaultPolicy::default()
        };
        assert!(p3.is_vaulted(GraphNameRef::NamedNode(named("http://x").as_ref())));
        assert!(!p3.is_vaulted(GraphNameRef::DefaultGraph));
        assert!(!p3.is_vaulted(GraphNameRef::BlankNode(b.as_ref())));
    }

    #[test]
    #[expect(clippy::many_single_char_names)]
    fn policy_canonical_bytes_order_independent() {
        let a = VaultPolicy {
            graphs: set(&["g1", "g2", "g3"]),
            graph_prefixes: set(&["p1", "p2"]),
            default_graph: true,
            blank_node_graphs: false,
        };
        let mut b = VaultPolicy {
            blank_node_graphs: false,
            ..VaultPolicy::default()
        };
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
        assert!(lens.is_sorted(), "monotonic buckets");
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

    /// Builds a record with a valid key for arbitrary plain bytes and strings.
    fn forge(h: &VaultHasher, term: &Term, strings: &[&str]) -> (VaultId, Vec<u8>) {
        let p = plain(&EncodedTerm::from(term.as_ref()));
        let mut rec = vec![1];
        write_varint(&mut rec, p.len() as u64);
        rec.extend_from_slice(&p);
        write_varint(&mut rec, strings.len() as u64);
        for s in strings {
            write_varint(&mut rec, s.len() as u64);
            rec.extend_from_slice(s.as_bytes());
        }
        rec.resize(rec.len().div_ceil(32).max(1) * 32, 0);
        (h.id_of_plain(&p), rec)
    }

    #[test]
    fn record_rejects_incomplete_or_duplicate_strings() {
        let h = VaultHasher::new(K1);
        let value = "a string clearly longer than sixteen bytes";
        let t: Term = Literal::new_simple_literal(value).into();
        let (vid, rec) = forge(&h, &t, &[value]);
        assert!(decode_record(&h, &vid, &rec).is_ok(), "forge is faithful");
        let (vid, rec) = forge(&h, &t, &[]);
        assert!(decode_record(&h, &vid, &rec).is_err(), "missing strings");
        let (vid, rec) = forge(&h, &t, &[value, value]);
        assert!(decode_record(&h, &vid, &rec).is_err(), "duplicate strings");
        // a typed literal needs both its value and datatype strings, in order
        let dt = "http://example.com/a/very/long/datatype/iri";
        let t: Term = Literal::new_typed_literal(value, NamedNode::new_unchecked(dt)).into();
        let strings: Vec<String> = insert_strings(&t).into_iter().map(|(_, s)| s).collect();
        assert_eq!(strings.len(), 2);
        let refs: Vec<&str> = strings.iter().map(String::as_str).collect();
        let (vid, rec) = forge(&h, &t, &refs);
        assert!(decode_record(&h, &vid, &rec).is_ok());
        let (vid, rec) = forge(&h, &t, &refs[..1]);
        assert!(decode_record(&h, &vid, &rec).is_err(), "partial strings");
        let rev = [refs[1], refs[0]];
        let (vid, rec) = forge(&h, &t, &rev);
        assert!(decode_record(&h, &vid, &rec).is_err(), "wrong order");
    }

    #[test]
    fn policy_canonical_bytes_prefix_content_matters() {
        let a = VaultPolicy {
            graph_prefixes: set(&["p1"]),
            ..VaultPolicy::default()
        };
        let b = VaultPolicy {
            graph_prefixes: set(&["p2"]),
            ..VaultPolicy::default()
        };
        assert_ne!(a.to_canonical_bytes(), b.to_canonical_bytes());
        let c = VaultPolicy {
            graphs: set(&["g"]),
            graph_prefixes: set(&["p1"]),
            ..VaultPolicy::default()
        };
        let d = VaultPolicy {
            graphs: set(&["g"]),
            graph_prefixes: set(&["p1", "p2"]),
            ..VaultPolicy::default()
        };
        assert_ne!(c.to_canonical_bytes(), d.to_canonical_bytes());
    }

    #[test]
    fn policy_prefix_is_anchored_at_start() {
        let p = VaultPolicy {
            graph_prefixes: set(&["pre/"]),
            ..VaultPolicy::default()
        };
        let v = |s: &str| {
            p.is_vaulted(GraphNameRef::NamedNode(
                NamedNode::new_unchecked(s).as_ref(),
            ))
        };
        assert!(!v("http://e/pre/x"), "prefix in the middle must not match");
        assert!(!v("http://e/pre/"), "prefix at the end must not match");
        assert!(v("pre/x"));
    }

    /// Builds a record with a valid key for raw plain bytes and raw bytes after them.
    fn forge_raw(h: &VaultHasher, plain_bytes: &[u8], rest: &[u8]) -> (VaultId, Vec<u8>) {
        let mut rec = vec![1];
        write_varint(&mut rec, plain_bytes.len() as u64);
        rec.extend_from_slice(plain_bytes);
        rec.extend_from_slice(rest);
        rec.resize(rec.len().div_ceil(32).max(1) * 32, 0);
        (h.id_of_plain(plain_bytes), rec)
    }

    #[test]
    fn record_rejects_trailing_bytes_after_term() {
        let h = VaultHasher::new(K1);
        let mut p = plain(&EncodedTerm::from(nn("http://e/s").as_ref()));
        let mut rest = vec![1, 10];
        rest.extend_from_slice(b"http://e/s");
        let (vid, rec) = forge_raw(&h, &p, &rest);
        assert!(
            decode_record(&h, &vid, &rec).is_ok(),
            "forge_raw is faithful"
        );
        p.push(0);
        let (vid, rec) = forge_raw(&h, &p, &rest);
        assert!(decode_record(&h, &vid, &rec).is_err());
    }

    #[test]
    fn record_rejects_oversized_string_count() {
        let h = VaultHasher::new(K1);
        let p = plain(&EncodedTerm::from(nn("http://e/s").as_ref()));
        for n in [1_u64 << 40, u64::MAX, 40] {
            let mut rest = Vec::new();
            write_varint(&mut rest, n);
            let (vid, rec) = forge_raw(&h, &p, &rest);
            assert!(decode_record(&h, &vid, &rec).is_err(), "n = {n}");
        }
    }

    #[test]
    fn varint_hardening() {
        let read = |mut b: &[u8]| read_varint(&mut b);
        for v in [0, 1, 127, 128, 300, u64::from(u32::MAX), u64::MAX] {
            let mut b = Vec::new();
            write_varint(&mut b, v);
            assert_eq!(read(&b).unwrap(), v);
        }
        assert!(read(&[0x80, 0x00]).is_err(), "non canonical zero");
        assert!(read(&[0x81, 0x00]).is_err(), "non canonical padding");
        assert!(read(&[0xff; 9]).is_err(), "truncated");
        let mut over = vec![0xff; 9];
        over.push(0x02);
        assert!(read(&over).is_err(), "overflow past 64 bits");
        let mut long = vec![0xff; 10];
        long.push(0x01);
        assert!(read(&long).is_err(), "too long");
        let mut max = vec![0xff; 9];
        max.push(0x01);
        assert_eq!(read(&max).unwrap(), u64::MAX);
    }

    #[test]
    fn policy_prefix_semantics() {
        let v = |p: &VaultPolicy, s: &str| {
            p.is_vaulted(GraphNameRef::NamedNode(
                NamedNode::new_unchecked(s).as_ref(),
            ))
        };
        let pre = VaultPolicy {
            graph_prefixes: set(&["pre/"]),
            ..VaultPolicy::default()
        };
        assert!(v(&pre, "pre/"), "prefix equal to the IRI matches");
        assert!(!v(&pre, "pre"));
        let exact = VaultPolicy {
            graphs: set(&["pre/"]),
            ..VaultPolicy::default()
        };
        assert!(v(&exact, "pre/"));
        assert!(!v(&exact, "pre/x"), "exact is not a prefix");
        // documented: an empty prefix matches every named graph IRI
        let empty = VaultPolicy {
            graph_prefixes: set(&[""]),
            ..VaultPolicy::default()
        };
        assert!(v(&empty, ""));
        assert!(v(&empty, "http://anything"));
    }

    #[test]
    fn policy_graphs_prefixes_swap_is_detected() {
        let a = VaultPolicy {
            graphs: set(&["x"]),
            graph_prefixes: set(&["y"]),
            ..VaultPolicy::default()
        };
        let b = VaultPolicy {
            graphs: set(&["y"]),
            graph_prefixes: set(&["x"]),
            ..VaultPolicy::default()
        };
        assert_ne!(a.to_canonical_bytes(), b.to_canonical_bytes());
    }

    #[test]
    fn policy_canonical_bytes_golden() {
        let p = VaultPolicy {
            graphs: set(&["g"]),
            graph_prefixes: set(&["pp"]),
            default_graph: true,
            blank_node_graphs: false,
        };
        // version, flags, graphs (count, len, bytes), prefixes (count, len, bytes)
        assert_eq!(p.to_canonical_bytes(), [1, 1, 1, 1, b'g', 1, 2, b'p', b'p']);
    }
    // ---- P3: policy decoding and the vault_meta format record ----

    fn full_policy() -> VaultPolicy {
        VaultPolicy {
            graphs: set(&["http://a/g1", "http://a/g2"]),
            graph_prefixes: set(&["http://p/", "urn:x:"]),
            default_graph: true,
            blank_node_graphs: true,
        }
    }

    #[test]
    fn policy_from_canonical_bytes_round_trips() {
        for p in [
            VaultPolicy::default(),
            full_policy(),
            VaultPolicy {
                default_graph: true,
                ..VaultPolicy::default()
            },
            VaultPolicy {
                blank_node_graphs: true,
                ..VaultPolicy::default()
            },
            VaultPolicy {
                graphs: set(&["", "\u{e9}\u{4e2d}"]),
                ..VaultPolicy::default()
            },
        ] {
            let bytes = p.to_canonical_bytes();
            assert_eq!(VaultPolicy::from_canonical_bytes(&bytes).unwrap(), p);
        }
    }

    #[test]
    fn policy_decoding_rejects_empty_and_unknown_version() {
        assert!(VaultPolicy::from_canonical_bytes(&[]).is_err());
        let mut b = full_policy().to_canonical_bytes();
        b[0] = 2;
        assert!(VaultPolicy::from_canonical_bytes(&b).is_err());
        b[0] = 0;
        assert!(VaultPolicy::from_canonical_bytes(&b).is_err());
    }

    #[test]
    fn policy_decoding_rejects_reserved_flag_bits() {
        for bit in 2..8 {
            let mut b = full_policy().to_canonical_bytes();
            b[1] |= 1 << bit;
            assert!(VaultPolicy::from_canonical_bytes(&b).is_err(), "bit {bit}");
        }
    }

    #[test]
    fn policy_decoding_rejects_truncation_at_every_length() {
        let b = full_policy().to_canonical_bytes();
        for n in 0..b.len() {
            assert!(VaultPolicy::from_canonical_bytes(&b[..n]).is_err(), "{n}");
        }
    }

    #[test]
    fn policy_decoding_rejects_trailing_bytes() {
        let mut b = full_policy().to_canonical_bytes();
        b.push(0);
        assert!(VaultPolicy::from_canonical_bytes(&b).is_err());
    }

    #[test]
    fn policy_decoding_rejects_unsorted_or_duplicate_entries() {
        // version, flags, graphs: 2 entries "b","a" (not sorted), no prefixes
        assert!(
            VaultPolicy::from_canonical_bytes(&[1, 0, 2, 1, b'b', 1, b'a', 0]).is_err(),
            "unsorted"
        );
        assert!(
            VaultPolicy::from_canonical_bytes(&[1, 0, 2, 1, b'a', 1, b'a', 0]).is_err(),
            "duplicate"
        );
        // sorted control
        assert!(VaultPolicy::from_canonical_bytes(&[1, 0, 2, 1, b'a', 1, b'b', 0]).is_ok());
    }

    #[test]
    fn policy_decoding_rejects_non_utf8_and_oversized_lengths() {
        assert!(VaultPolicy::from_canonical_bytes(&[1, 0, 1, 1, 0xff, 0]).is_err());
        // string length larger than the buffer
        assert!(VaultPolicy::from_canonical_bytes(&[1, 0, 1, 100, b'a', 0]).is_err());
        // entry count larger than the buffer (allocation guard)
        let mut b = vec![1, 0];
        write_varint(&mut b, u64::MAX >> 1);
        assert!(VaultPolicy::from_canonical_bytes(&b).is_err());
    }

    #[test]
    fn policy_decoding_rejects_non_canonical_varints() {
        // count 1 written as 0x81 0x00
        assert!(VaultPolicy::from_canonical_bytes(&[1, 0, 0x81, 0, 1, b'a', 0]).is_err());
    }

    #[test]
    fn format_record_is_pinned_and_checked_exactly() {
        assert_eq!(
            FORMAT_RECORD,
            b"format=1\nid_alg=hmac-sha256-128\nrecord=1\npad=32\nentry_tag=hmac-sha256-128\nchecksum=none\n"
        );
        assert!(check_format_record(FORMAT_RECORD).is_ok());
        assert!(check_format_record(b"").is_err());
        assert!(
            check_format_record(b"format=2\nid_alg=hmac-sha256-128\nrecord=1\npad=32\n").is_err()
        );
        assert!(check_format_record(b"format=1\nid_alg=blake3-128\nrecord=1\npad=32\n").is_err());
        assert!(
            check_format_record(b"format=1\nid_alg=hmac-sha256-128\nrecord=2\npad=32\n").is_err()
        );
        assert!(
            check_format_record(b"format=1\nid_alg=hmac-sha256-128\nrecord=1\npad=64\n").is_err()
        );
        let mut longer = FORMAT_RECORD.to_vec();
        longer.push(b'\n');
        assert!(check_format_record(&longer).is_err());
        assert!(check_format_record(&FORMAT_RECORD[..FORMAT_RECORD.len() - 1]).is_err());
    }

    #[test]
    fn format_record_matches_the_record_constants() {
        assert_eq!(RECORD_BLOCK, 32);
        assert_eq!(RECORD_VERSION, 1);
    }

    #[test]
    fn entry_key_is_the_ids_then_a_keyed_tag() {
        let ids = [3_u8; 48];
        let key = VaultHasher::new(K1).entry_key("vault_dspo", &ids);
        let mut mac = Hmac::<Sha256>::new_from_slice(&K1).unwrap();
        mac.update(b"oxigraph-vault-entry-v1\0\x0avault_dspo");
        mac.update(&ids);
        assert_eq!(key[..48], ids);
        assert_eq!(key[48..], mac.finalize().into_bytes()[..16]);
    }

    #[test]
    fn entry_check_rejects_every_alteration() {
        let hasher = VaultHasher::new(K1);
        let ids = (0..64).collect::<Vec<u8>>();
        let key = hasher.entry_key("vault_spog", &ids);
        assert_eq!(hasher.check_entry("vault_spog", &key).unwrap(), ids);
        for i in 0..key.len() {
            let mut altered = key.clone();
            altered[i] ^= 1;
            assert!(hasher.check_entry("vault_spog", &altered).is_err(), "{i}");
        }
        assert!(hasher.check_entry("vault_posg", &key).is_err(), "moved");
        assert!(
            VaultHasher::new(K2)
                .check_entry("vault_spog", &key)
                .is_err(),
            "other store"
        );
        for len in [0, 15, 16, 64, 79] {
            assert!(hasher.check_entry("vault_spog", &key[..len]).is_err());
        }
        let mut longer = key;
        longer.push(0);
        assert!(hasher.check_entry("vault_spog", &longer).is_err());
    }
}
