#[cfg(feature = "rdf-12")]
use crate::model::vocab::rdf;
#[cfg(feature = "rdf-12")]
use crate::model::{BlankNode, GraphName, Term, Triple};
use crate::model::{GraphNameRef, NamedOrBlankNodeRef, Quad, QuadRef, TermRef};
use crate::storage::binary_encoder::{
    QuadEncoding, TYPE_STAR_TRIPLE, WRITTEN_TERM_MAX_SIZE, decode_term, encode_term,
    encode_term_pair, encode_term_quad, encode_term_triple, write_gosp_quad, write_gpos_quad,
    write_gspo_quad, write_osp_quad, write_ospg_quad, write_pos_quad, write_posg_quad,
    write_spo_quad, write_spog_quad, write_term,
};
pub use crate::storage::error::{CorruptionError, StorageError};
use crate::storage::numeric_encoder::{
    Decoder, EncodedQuad, EncodedTerm, StrHash, StrHashHasher, StrLookup, insert_term,
};
use crate::storage::rocksdb_wrapper::{
    ColumnFamily, ColumnFamilyDefinition, Db, DbOptions, Iter, ReadableTransaction, Reader,
    Transaction,
};
#[cfg(feature = "vault")]
use crate::storage::rocksdb_wrapper::{VaultKey, VaultOptions};
#[cfg(feature = "vault")]
use crate::storage::vault::{
    FORMAT_RECORD, META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY, META_RECORD_COUNT, VaultHasher,
    VaultId, VaultPolicy, check_format_record, encode_record,
};
use crate::storage::{DEFAULT_BULK_LOAD_BATCH_SIZE, map_thread_result};
use rustc_hash::{FxBuildHasher, FxHashSet};
#[cfg(feature = "rdf-12")]
use siphasher::sip128::{Hasher128, SipHasher24};
use spareval::CancellationToken;
use std::collections::{HashMap, VecDeque};
use std::fs::remove_file;
use std::hash::BuildHasherDefault;
#[cfg(feature = "rdf-12")]
use std::hash::Hash;
use std::mem::take;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::{io, thread};
#[cfg(feature = "vault")]
use zeroize::Zeroizing;

const BATCH_SIZE: usize = 100_000;
const LATEST_STORAGE_VERSION: u64 = 2;
const ID2STR_CF: &str = "id2str";
const SPOG_CF: &str = "spog";
const POSG_CF: &str = "posg";
const OSPG_CF: &str = "ospg";
const GSPO_CF: &str = "gspo";
const GPOS_CF: &str = "gpos";
const GOSP_CF: &str = "gosp";
const DSPO_CF: &str = "dspo";
const DPOS_CF: &str = "dpos";
const DOSP_CF: &str = "dosp";
const GRAPHS_CF: &str = "graphs";
const DEFAULT_CF: &str = "default";
// Column families of a vault-enabled store, declared only when a vault key is
// given. The first two are sealed by oxnative, the others are plain: their
// confidentiality comes from keyed ids in the keys.
#[cfg(feature = "vault")]
const VAULT_TERMS_CF: &str = "vault_terms";
#[cfg(feature = "vault")]
const VAULT_META_CF: &str = "vault_meta";
#[cfg(feature = "vault")]
const VAULT_GRAPHS_CF: &str = "vault_graphs";
#[cfg(feature = "vault")]
const VAULT_PLAIN_CFS: [&str; 10] = [
    VAULT_GRAPHS_CF,
    "vault_spog",
    "vault_posg",
    "vault_ospg",
    "vault_gspo",
    "vault_gpos",
    "vault_gosp",
    "vault_dspo",
    "vault_dpos",
    "vault_dosp",
];

/// Exclusive end of a range over all the keys of a vault index. The ids are
/// uniform, so unlike the encoded terms of the plain indexes a key may start
/// with `0xFF`: this is longer than any key, hence greater than all of them.
#[cfg(feature = "vault")]
const VAULT_KEYS_END: [u8; 81] = [u8::MAX; 81];

#[derive(Clone, Copy, Debug, Default)]
pub struct RocksDbStorageOptions {
    pub max_open_files: Option<i32>,
    pub fd_reserve: Option<u32>,
}

impl From<RocksDbStorageOptions> for DbOptions {
    fn from(value: RocksDbStorageOptions) -> Self {
        Self {
            max_open_files: value.max_open_files,
            fd_reserve: value.fd_reserve,
        }
    }
}

/// Low level storage primitives
#[derive(Clone)]
pub struct RocksDbStorage {
    db: Db,
    default_cf: ColumnFamily,
    id2str_cf: ColumnFamily,
    spog_cf: ColumnFamily,
    posg_cf: ColumnFamily,
    ospg_cf: ColumnFamily,
    gspo_cf: ColumnFamily,
    gpos_cf: ColumnFamily,
    gosp_cf: ColumnFamily,
    dspo_cf: ColumnFamily,
    dpos_cf: ColumnFamily,
    dosp_cf: ColumnFamily,
    graphs_cf: ColumnFamily,
    /// Policy and keyed hasher of a vault store, `None` for a plain store.
    #[cfg(feature = "vault")]
    vault: Option<Arc<VaultState>>,
}

/// What `vault_meta` holds, loaded and verified at open, and the column
/// families the quads of vaulted graphs go to.
#[cfg(feature = "vault")]
struct VaultState {
    policy: VaultPolicy,
    hasher: VaultHasher,
    terms_cf: ColumnFamily,
    graphs_cf: ColumnFamily,
    /// Indexes of the named graphs, with the order of their keys.
    quad_indexes: [VaultIndex<4>; 6],
    /// Indexes of the default graph, with the order of their keys.
    triple_indexes: [VaultIndex<3>; 3],
}

#[cfg(feature = "vault")]
#[derive(Clone, Copy)]
enum QuadPosition {
    S,
    P,
    O,
    G,
}

/// An index of the vault. Its keys are ids in the given order, then a tag.
#[cfg(feature = "vault")]
struct VaultIndex<const N: usize> {
    name: &'static str,
    cf: ColumnFamily,
    order: [QuadPosition; N],
}

#[cfg(feature = "vault")]
impl<const N: usize> VaultIndex<N> {
    fn new(db: &Db, name: &'static str, order: [QuadPosition; N]) -> Result<Self, StorageError> {
        Ok(Self {
            name,
            cf: db.column_family(name)?,
            order,
        })
    }
}

#[cfg(feature = "vault")]
impl VaultState {
    fn new(db: &Db, policy: VaultPolicy, hasher: VaultHasher) -> Result<Self, StorageError> {
        use QuadPosition::{G, O, P, S};

        Ok(Self {
            policy,
            hasher,
            terms_cf: db.column_family(VAULT_TERMS_CF)?,
            graphs_cf: db.column_family(VAULT_GRAPHS_CF)?,
            quad_indexes: [
                VaultIndex::new(db, "vault_spog", [S, P, O, G])?,
                VaultIndex::new(db, "vault_posg", [P, O, S, G])?,
                VaultIndex::new(db, "vault_ospg", [O, S, P, G])?,
                VaultIndex::new(db, "vault_gspo", [G, S, P, O])?,
                VaultIndex::new(db, "vault_gpos", [G, P, O, S])?,
                VaultIndex::new(db, "vault_gosp", [G, O, S, P])?,
            ],
            triple_indexes: [
                VaultIndex::new(db, "vault_dspo", [S, P, O])?,
                VaultIndex::new(db, "vault_dpos", [P, O, S])?,
                VaultIndex::new(db, "vault_dosp", [O, S, P])?,
            ],
        })
    }

    fn insert_quad(&self, sink: &mut impl KeySink, quad: QuadRef<'_>) {
        let encoded = EncodedQuad::from(quad);
        let s = self.insert_term(sink, quad.subject.into(), &encoded.subject);
        let p = self.insert_term(sink, quad.predicate.into(), &encoded.predicate);
        let o = self.insert_term(sink, quad.object, &encoded.object);
        let graph_name = match quad.graph_name {
            GraphNameRef::NamedNode(g) => Some(g.into()),
            GraphNameRef::BlankNode(g) => Some(g.into()),
            GraphNameRef::DefaultGraph => None,
        };
        let g = graph_name.map(|g| self.insert_named_graph(sink, g));
        self.for_each_key([s, p, o], g, |cf, key| sink.insert_key(cf, key));
    }

    /// The `vault_terms` records are kept: other quads may use them.
    fn remove_quad(&self, sink: &mut impl KeySink, quad: QuadRef<'_>) {
        let encoded = EncodedQuad::from(quad);
        let g = (!quad.graph_name.is_default_graph()).then(|| self.hasher.id(&encoded.graph_name));
        self.for_each_key(
            [&encoded.subject, &encoded.predicate, &encoded.object].map(|t| self.hasher.id(t)),
            g,
            |cf, key| sink.remove_key(cf, key),
        );
    }

    fn insert_named_graph(
        &self,
        sink: &mut impl KeySink,
        graph_name: NamedOrBlankNodeRef<'_>,
    ) -> VaultId {
        let id = self.insert_term(sink, graph_name.into(), &graph_name.into());
        sink.insert_key(
            &self.graphs_cf,
            &self.hasher.entry_key(VAULT_GRAPHS_CF, &id.0),
        );
        id
    }

    fn insert_term(
        &self,
        sink: &mut impl KeySink,
        term: TermRef<'_>,
        encoded: &EncodedTerm,
    ) -> VaultId {
        let (id, record) = encode_record(&self.hasher, term, encoded);
        sink.insert_value(&self.terms_cf, &id.0, &record);
        id
    }

    /// Calls `visit` with the key of the quad in each index, in the default graph
    /// indexes if there is no graph id.
    fn for_each_key(
        &self,
        [s, p, o]: [VaultId; 3],
        g: Option<VaultId>,
        mut visit: impl FnMut(&ColumnFamily, &[u8]),
    ) {
        if let Some(g) = g {
            for index in &self.quad_indexes {
                let ids = index.order.map(|position| match position {
                    QuadPosition::S => s.0,
                    QuadPosition::P => p.0,
                    QuadPosition::O => o.0,
                    QuadPosition::G => g.0,
                });
                visit(
                    &index.cf,
                    &self.hasher.entry_key(index.name, ids.as_flattened()),
                );
            }
        } else {
            for index in &self.triple_indexes {
                let ids = index.order.map(|position| match position {
                    QuadPosition::S | QuadPosition::G => s.0,
                    QuadPosition::P => p.0,
                    QuadPosition::O => o.0,
                });
                visit(
                    &index.cf,
                    &self.hasher.entry_key(index.name, ids.as_flattened()),
                );
            }
        }
    }
}

impl RocksDbStorage {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        Self::open_with_options(path, RocksDbStorageOptions::default())
    }

    pub fn open_with_options(
        path: &Path,
        options: RocksDbStorageOptions,
    ) -> Result<Self, StorageError> {
        Self::setup(Db::open_read_write(
            path,
            Self::column_families(),
            options.into(),
        )?)
    }

    pub fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        Self::setup(Db::open_read_only(path, Self::column_families())?)
    }

    /// Opens (or creates) a store with the vault column families declared:
    /// `vault_terms` and `vault_meta` sealed by oxnative, the others plain.
    /// Plain quads keep going to the plain column families.
    ///
    /// A new directory is initialised with the `vault_meta` records (format,
    /// random data key, `policy`). An existing one must hold valid records and
    /// the very same `policy` (the policy is immutable after creation). Every
    /// other situation (wrong key, plain store, missing or corrupt records,
    /// outdated version) is an error: the store is never created over
    /// existing data and never migrated.
    #[cfg(feature = "vault")]
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the vault phases"))]
    pub fn open_with_vault(
        path: &Path,
        options: RocksDbStorageOptions,
        key: VaultKey,
        policy: &VaultPolicy,
    ) -> Result<Self, StorageError> {
        let db = Db::open_read_write_with_vault(
            path,
            Self::column_families_with_vault(),
            options.into(),
            VaultOptions {
                key,
                vault_column_families: vec![VAULT_TERMS_CF, VAULT_META_CF],
            },
        )?;
        let vault = Self::load_or_create_vault_state(&db, Some(policy))?;
        Self::setup_with(db, Some(Arc::new(vault)))
    }

    /// Read-only counterpart of [`Self::open_with_vault`]: never creates the
    /// records, and takes the policy from them.
    #[cfg(feature = "vault")]
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the vault phases"))]
    pub fn open_read_only_with_vault(path: &Path, key: VaultKey) -> Result<Self, StorageError> {
        let db = Db::open_read_only_with_vault(
            path,
            Self::column_families_with_vault(),
            VaultOptions {
                key,
                vault_column_families: vec![VAULT_TERMS_CF, VAULT_META_CF],
            },
        )?;
        let vault = Self::load_or_create_vault_state(&db, None)?;
        Self::setup_with(db, Some(Arc::new(vault)))
    }

    /// The vaulted-graph policy, `None` for a plain store.
    #[cfg(feature = "vault")]
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the vault phases"))]
    pub fn vault_policy(&self) -> Option<&VaultPolicy> {
        self.vault.as_deref().map(|v| &v.policy)
    }

    /// The keyed term id hasher, `None` for a plain store.
    #[cfg(feature = "vault")]
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the vault phases"))]
    pub fn vault_hasher(&self) -> Option<&VaultHasher> {
        self.vault.as_deref().map(|v| &v.hasher)
    }

    /// The vault, if the quads of this graph go to it.
    #[cfg(feature = "vault")]
    fn vault_of(&self, graph_name: GraphNameRef<'_>) -> Option<&VaultState> {
        self.vault
            .as_deref()
            .filter(|v| v.policy.is_vaulted(graph_name))
    }

    /// Fail-closed open sequence, run before anything else touches the store
    /// (in particular before `migrate`). `policy` is `Some` for read-write
    /// opens, which may create the store, and `None` for read-only opens.
    #[cfg(feature = "vault")]
    fn load_or_create_vault_state(
        db: &Db,
        policy: Option<&VaultPolicy>,
    ) -> Result<VaultState, StorageError> {
        let meta_cf = db.column_family(VAULT_META_CF)?;
        let default_cf = db.column_family(DEFAULT_CF)?;
        let version = db.get(&default_cf, b"oxversion")?;
        if db.snapshot().is_empty(&meta_cf)? {
            // Only a store with nothing in it at all is new. Anything else lost
            // its records: creating fresh ones would re-key a store whose
            // existing entries are bound to the lost data key.
            if version.is_some() || !Self::is_vault_db_empty(db)? {
                return Err(CorruptionError::msg(
                    "The vault store has no vault_meta records but is not empty: refusing to initialise it",
                )
                .into());
            }
            let Some(policy) = policy else {
                return Err(StorageError::Other(
                    "The vault store is empty: it must be created by a read-write open".into(),
                ));
            };
            let k_id = Zeroizing::new(rand::random::<[u8; 32]>());
            let policy_bytes = policy.to_canonical_bytes();
            let mut t = db.start_transaction()?;
            t.insert(&meta_cf, META_FORMAT_KEY, FORMAT_RECORD);
            t.insert(&meta_cf, META_K_ID_KEY, &k_id[..]);
            t.insert(&meta_cf, META_POLICY_KEY, &policy_bytes);
            t.insert(
                &default_cf,
                b"oxversion",
                &LATEST_STORAGE_VERSION.to_be_bytes(),
            );
            t.commit()?;
            db.flush()?;
            return VaultState::new(db, policy.clone(), VaultHasher::new(*k_id));
        }
        if db.snapshot().len(&meta_cf)? != META_RECORD_COUNT {
            return Err(
                CorruptionError::msg("Invalid vault_meta: unexpected number of records").into(),
            );
        }
        let record = |name: &[u8]| -> Result<Vec<u8>, StorageError> {
            db.get(&meta_cf, name)?
                .map(|v| v.as_ref().to_vec())
                .ok_or_else(|| {
                    CorruptionError::msg(format!(
                        "Invalid vault_meta: missing record {}",
                        String::from_utf8_lossy(name)
                    ))
                    .into()
                })
        };
        check_format_record(&record(META_FORMAT_KEY)?)?;
        let k_id: [u8; 32] = Zeroizing::new(record(META_K_ID_KEY)?)
            .as_slice()
            .try_into()
            .map_err(|_| {
                CorruptionError::msg("Invalid vault_meta: the data key is not 32 bytes")
            })?;
        let stored_policy = VaultPolicy::from_canonical_bytes(&record(META_POLICY_KEY)?)?;
        // The version is checked here, before `migrate` could rewrite it.
        let version = version.ok_or_else(|| {
            CorruptionError::msg("The vault store has vault_meta records but no version")
        })?;
        let version = u64::from_be_bytes(version.as_ref().try_into().map_err(|_| {
            CorruptionError::msg("Error while parsing the version key of the vault store")
        })?);
        if version != LATEST_STORAGE_VERSION {
            return Err(CorruptionError::msg(format!(
                "The vault store uses the encoding version {version}, only {LATEST_STORAGE_VERSION} is supported (vault stores are never migrated, dump and load instead)"
            ))
            .into());
        }
        if let Some(policy) = policy {
            if *policy != stored_policy {
                return Err(StorageError::Other(
                    "The vault policy given does not match the policy of the store, which is immutable after creation (dump and load to change it)".into(),
                ));
            }
        }
        VaultState::new(db, stored_policy, VaultHasher::new(k_id))
    }

    /// True when no column family holds anything.
    #[cfg(feature = "vault")]
    fn is_vault_db_empty(db: &Db) -> Result<bool, StorageError> {
        let reader = db.snapshot();
        for name in Self::column_families_with_vault()
            .iter()
            .map(|cf| cf.name)
            .chain([DEFAULT_CF])
        {
            if !reader.is_empty(&db.column_family(name)?)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[cfg(feature = "vault")]
    fn column_families_with_vault() -> Vec<ColumnFamilyDefinition> {
        let mut column_families = Self::column_families();
        column_families.extend(
            [VAULT_TERMS_CF, VAULT_META_CF]
                .into_iter()
                .chain(VAULT_PLAIN_CFS)
                .map(|name| ColumnFamilyDefinition {
                    name,
                    use_iter: true,
                    min_prefix_size: 0,
                    unordered_writes: false,
                }),
        );
        column_families
    }

    fn column_families() -> Vec<ColumnFamilyDefinition> {
        vec![
            ColumnFamilyDefinition {
                name: ID2STR_CF,
                use_iter: false,
                min_prefix_size: 0,
                unordered_writes: true,
            },
            ColumnFamilyDefinition {
                name: SPOG_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: POSG_CF,
                use_iter: true,
                min_prefix_size: 17, // named node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: OSPG_CF,
                use_iter: true,
                min_prefix_size: 0, // There are small literals...
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: GSPO_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: GPOS_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: GOSP_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: DSPO_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: DPOS_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: DOSP_CF,
                use_iter: true,
                min_prefix_size: 0, // There are small literals...
                unordered_writes: false,
            },
            ColumnFamilyDefinition {
                name: GRAPHS_CF,
                use_iter: true,
                min_prefix_size: 17, // named or blank node start
                unordered_writes: false,
            },
        ]
    }

    fn setup(db: Db) -> Result<Self, StorageError> {
        Self::setup_with(
            db,
            #[cfg(feature = "vault")]
            None,
        )
    }

    fn setup_with(
        db: Db,
        #[cfg(feature = "vault")] vault: Option<Arc<VaultState>>,
    ) -> Result<Self, StorageError> {
        let this = Self {
            default_cf: db.column_family(DEFAULT_CF)?,
            id2str_cf: db.column_family(ID2STR_CF)?,
            spog_cf: db.column_family(SPOG_CF)?,
            posg_cf: db.column_family(POSG_CF)?,
            ospg_cf: db.column_family(OSPG_CF)?,
            gspo_cf: db.column_family(GSPO_CF)?,
            gpos_cf: db.column_family(GPOS_CF)?,
            gosp_cf: db.column_family(GOSP_CF)?,
            dspo_cf: db.column_family(DSPO_CF)?,
            dpos_cf: db.column_family(DPOS_CF)?,
            dosp_cf: db.column_family(DOSP_CF)?,
            graphs_cf: db.column_family(GRAPHS_CF)?,
            db,
            #[cfg(feature = "vault")]
            vault,
        };
        this.migrate()?;
        Ok(this)
    }

    fn migrate(&self) -> Result<(), StorageError> {
        let mut version = self.ensure_version()?;
        if version == 0 {
            // We migrate to v1
            if !self.db.is_writable() {
                return Err(StorageError::Other(
                    "It is not possible to upgrade read-only Oxigraph instances to newer Oxigraph versions, please open in read-write regular mode to upgrade.".into(),
                ));
            }
            let mut graph_names = FxHashSet::default();
            for quad in self.snapshot().quads() {
                let quad = quad?;
                if !quad.graph_name.is_default_graph() {
                    graph_names.insert(quad.graph_name);
                }
            }
            let mut graph_names = graph_names
                .into_iter()
                .map(|g| encode_term(&g))
                .collect::<Vec<_>>();
            graph_names.sort_unstable();
            let mut stt_file = self.db.new_sst_file_for(&self.graphs_cf)?;
            for k in graph_names {
                stt_file.insert_empty(&k)?;
            }
            self.db
                .insert_stt_files(&[(self.graphs_cf.clone(), stt_file.finish()?)])?;
            version = 1;
            self.update_version(version)?;
        }
        if version == 1 {
            // We migrate to v2
            #[cfg(feature = "rdf-12")]
            fn to_rdf12_reified_triple(
                subject: &EncodedTerm,
                predicate: &EncodedTerm,
                object: &EncodedTerm,
                graph_name: &EncodedTerm,
                r: &RocksDbStorageReader<'_>,
                w: &mut RocksDbStorageTransaction<'_>,
            ) -> Result<EncodedTerm, StorageError> {
                let subject = if let EncodedTerm::Triple(t) = subject {
                    to_rdf12_reified_triple(&t.subject, &t.predicate, &t.object, graph_name, r, w)?
                } else {
                    subject.clone()
                };
                let object = if let EncodedTerm::Triple(t) = object {
                    to_rdf12_reified_triple(&t.subject, &t.predicate, &t.object, graph_name, r, w)?
                } else {
                    object.clone()
                };
                // We hash the triple
                let triple = Triple::new(
                    r.decode_named_or_blank_node(&subject)?,
                    r.decode_named_node(predicate)?,
                    r.decode_term(&object)?,
                );
                let mut hasher = SipHasher24::new();
                triple.hash(&mut hasher);
                let reifier = BlankNode::new_from_unique_id(hasher.finish128().as_u128());
                w.insert(QuadRef::new(
                    &reifier,
                    rdf::REIFIES,
                    &Term::from(triple),
                    &if *graph_name == EncodedTerm::DefaultGraph {
                        GraphName::DefaultGraph
                    } else {
                        r.decode_named_or_blank_node(graph_name)?.into()
                    },
                ));
                Ok(reifier.as_ref().into())
            }

            if !self.db.is_writable() {
                return Err(StorageError::Other(
                    "It is not possible to upgrade read-only Oxigraph instances to newer Oxigraph versions, please open in read-write regular mode to upgrade.".into(),
                ));
            }
            let snapshot = self.snapshot();
            #[cfg_attr(not(feature = "rdf-12"), expect(clippy::never_loop))]
            for quad in snapshot
                .dspo_quads(&[TYPE_STAR_TRIPLE])
                .chain(snapshot.spog_quads(&[TYPE_STAR_TRIPLE]))
                .chain(snapshot.dosp_quads(&[TYPE_STAR_TRIPLE]))
                .chain(snapshot.ospg_quads(&[TYPE_STAR_TRIPLE]))
            {
                #[cfg_attr(not(feature = "rdf-12"), expect(unused_variables))]
                let quad = quad?;
                #[cfg(not(feature = "rdf-12"))]
                return Err(CorruptionError::msg(
                    "You need to enable the rdf-12 Cargo feature to read a database with triple terms",
                ).into());

                #[cfg(feature = "rdf-12")]
                {
                    let mut w = self.start_transaction()?;
                    let mut new_quad = quad.clone();
                    if let EncodedTerm::Triple(t) = new_quad.subject {
                        new_quad.subject = to_rdf12_reified_triple(
                            &t.subject,
                            &t.predicate,
                            &t.object,
                            &quad.graph_name,
                            &snapshot,
                            &mut w,
                        )?;
                    }
                    if let EncodedTerm::Triple(t) = new_quad.object {
                        new_quad.object = to_rdf12_reified_triple(
                            &t.subject,
                            &t.predicate,
                            &t.object,
                            &quad.graph_name,
                            &snapshot,
                            &mut w,
                        )?;
                    }
                    w.insert(snapshot.decode_quad(&new_quad)?.as_ref());
                    w.remove_encoded(&quad);
                    w.commit()?;
                }
            }
            version = 2;
            self.update_version(version)?;
        }

        match version {
            _ if version < LATEST_STORAGE_VERSION => Err(CorruptionError::msg(format!(
                "The RocksDB database is using the outdated encoding version {version}. Automated migration is not supported, please dump the store dataset using a compatible Oxigraph version and load it again using the current version"
            )).into()),
            LATEST_STORAGE_VERSION => Ok(()),
            _ => Err(CorruptionError::msg(format!(
                "The RocksDB database is using the too recent version {version}. Upgrade to the latest Oxigraph version to load this database"

            )).into())
        }
    }

    fn ensure_version(&self) -> Result<u64, StorageError> {
        Ok(
            if let Some(version) = self.db.get(&self.default_cf, b"oxversion")? {
                u64::from_be_bytes(version.as_ref().try_into().map_err(|e| {
                    CorruptionError::new(format!("Error while parsing the version key: {e}"))
                })?)
            } else {
                self.update_version(LATEST_STORAGE_VERSION)?;
                LATEST_STORAGE_VERSION
            },
        )
    }

    fn update_version(&self, version: u64) -> Result<(), StorageError> {
        self.db
            .insert(&self.default_cf, b"oxversion", &version.to_be_bytes())?;
        self.db.flush()
    }

    pub fn snapshot(&self) -> RocksDbStorageReader<'static> {
        RocksDbStorageReader {
            reader: self.db.snapshot(),
            storage: self.clone(),
        }
    }

    pub fn start_transaction(&self) -> Result<RocksDbStorageTransaction<'_>, StorageError> {
        Ok(RocksDbStorageTransaction {
            buffer: Vec::new(),
            transaction: self.db.start_transaction()?,
            storage: self,
        })
    }

    pub fn start_readable_transaction(
        &self,
    ) -> Result<RocksDbStorageReadableTransaction<'_>, StorageError> {
        Ok(RocksDbStorageReadableTransaction {
            buffer: Vec::new(),
            transaction: self.db.start_readable_transaction()?,
            storage: self,
        })
    }

    pub fn flush(&self) -> Result<(), StorageError> {
        self.db.flush()
    }

    pub fn compact(&self) -> Result<(), StorageError> {
        self.db.compact(&self.default_cf)?;
        self.db.compact(&self.gspo_cf)?;
        self.db.compact(&self.gpos_cf)?;
        self.db.compact(&self.gosp_cf)?;
        self.db.compact(&self.spog_cf)?;
        self.db.compact(&self.posg_cf)?;
        self.db.compact(&self.ospg_cf)?;
        self.db.compact(&self.dspo_cf)?;
        self.db.compact(&self.dpos_cf)?;
        self.db.compact(&self.dosp_cf)?;
        self.db.compact(&self.graphs_cf)?;
        self.db.compact(&self.id2str_cf)?;
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.vault {
            self.db.compact(&vault.terms_cf)?;
            self.db.compact(&vault.graphs_cf)?;
            for cf in vault
                .quad_indexes
                .iter()
                .map(|index| &index.cf)
                .chain(vault.triple_indexes.iter().map(|index| &index.cf))
            {
                self.db.compact(cf)?;
            }
        }
        Ok(())
    }

    pub fn backup(&self, target_directory: &Path) -> Result<(), StorageError> {
        self.db.backup(target_directory)
    }

    pub fn bulk_loader(&self) -> RocksDbStorageBulkLoader<'_> {
        RocksDbStorageBulkLoader {
            storage: self,
            hooks: Vec::new(),
            threads: VecDeque::new(),
            sst_files: Vec::new(),
            done_counter: Arc::new(Mutex::new(0)),
            done_and_displayed_counter: 0,
            cancellation_token: CancellationToken::new(),
            atomic: true,
        }
    }
}

#[must_use]
pub struct RocksDbStorageReader<'a> {
    reader: Reader<'a>,
    storage: RocksDbStorage,
}

impl<'a> RocksDbStorageReader<'a> {
    /// Vaulted quads cannot be read yet: refuses a read that should return
    /// some, rather than answering as if they did not exist.
    #[cfg_attr(
        not(feature = "vault"),
        expect(clippy::unused_self, clippy::unnecessary_wraps)
    )]
    fn check_readable(&self, graph_name: Option<&EncodedTerm>) -> Result<(), StorageError> {
        #[cfg(not(feature = "vault"))]
        let _: Option<&EncodedTerm> = graph_name;
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            let found = match graph_name {
                Some(EncodedTerm::DefaultGraph) => self.has_vaulted_default_graph_quads(vault)?,
                Some(graph_name) => self.is_vaulted_named_graph(vault, graph_name)?,
                None => {
                    self.has_vaulted_default_graph_quads(vault)?
                        || !self.reader.is_empty(&vault.graphs_cf)?
                }
            };
            if found {
                return Err(vault_unsupported());
            }
        }
        Ok(())
    }

    #[cfg(feature = "vault")]
    fn has_vaulted_default_graph_quads(&self, vault: &VaultState) -> Result<bool, StorageError> {
        Ok(!self.reader.is_empty(&vault.triple_indexes[0].cf)?)
    }

    #[cfg(feature = "vault")]
    fn is_vaulted_named_graph(
        &self,
        vault: &VaultState,
        graph_name: &EncodedTerm,
    ) -> Result<bool, StorageError> {
        let id = vault.hasher.id(graph_name);
        let key = vault.hasher.entry_key(VAULT_GRAPHS_CF, &id.0);
        self.reader.contains_key(&vault.graphs_cf, &key)
    }

    pub fn len(&self) -> Result<usize, StorageError> {
        self.check_readable(None)?;
        Ok(self.reader.len(&self.storage.gspo_cf)? + self.reader.len(&self.storage.dspo_cf)?)
    }

    pub fn is_empty(&self) -> Result<bool, StorageError> {
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            if self.has_vaulted_default_graph_quads(vault)?
                || !self.reader.is_empty(&vault.quad_indexes[0].cf)?
            {
                return Ok(false);
            }
        }
        Ok(self.reader.is_empty(&self.storage.gspo_cf)?
            && self.reader.is_empty(&self.storage.dspo_cf)?)
    }

    pub fn contains(&self, quad: &EncodedQuad) -> Result<bool, StorageError> {
        self.check_readable(Some(&quad.graph_name))?;
        let mut buffer = Vec::with_capacity(4 * WRITTEN_TERM_MAX_SIZE);
        if quad.graph_name.is_default_graph() {
            write_spo_quad(&mut buffer, quad);
            Ok(self.reader.contains_key(&self.storage.dspo_cf, &buffer)?)
        } else {
            write_gspo_quad(&mut buffer, quad);
            Ok(self.reader.contains_key(&self.storage.gspo_cf, &buffer)?)
        }
    }

    pub fn quads_for_pattern(
        &self,
        subject: Option<&EncodedTerm>,
        predicate: Option<&EncodedTerm>,
        object: Option<&EncodedTerm>,
        graph_name: Option<&EncodedTerm>,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        if let Err(e) = self.check_readable(graph_name) {
            return RocksDbChainedDecodingQuadIterator::error(e, self.dspo_quads(&[]));
        }
        match subject {
            Some(subject) => match predicate {
                Some(predicate) => match object {
                    Some(object) => match graph_name {
                        Some(graph_name) => self.quads_for_subject_predicate_object_graph(
                            subject, predicate, object, graph_name,
                        ),
                        None => self.quads_for_subject_predicate_object(subject, predicate, object),
                    },
                    None => match graph_name {
                        Some(graph_name) => {
                            self.quads_for_subject_predicate_graph(subject, predicate, graph_name)
                        }
                        None => self.quads_for_subject_predicate(subject, predicate),
                    },
                },
                None => match object {
                    Some(object) => match graph_name {
                        Some(graph_name) => {
                            self.quads_for_subject_object_graph(subject, object, graph_name)
                        }
                        None => self.quads_for_subject_object(subject, object),
                    },
                    None => match graph_name {
                        Some(graph_name) => self.quads_for_subject_graph(subject, graph_name),
                        None => self.quads_for_subject(subject),
                    },
                },
            },
            None => match predicate {
                Some(predicate) => match object {
                    Some(object) => match graph_name {
                        Some(graph_name) => {
                            self.quads_for_predicate_object_graph(predicate, object, graph_name)
                        }
                        None => self.quads_for_predicate_object(predicate, object),
                    },
                    None => match graph_name {
                        Some(graph_name) => self.quads_for_predicate_graph(predicate, graph_name),
                        None => self.quads_for_predicate(predicate),
                    },
                },
                None => match object {
                    Some(object) => match graph_name {
                        Some(graph_name) => self.quads_for_object_graph(object, graph_name),
                        None => self.quads_for_object(object),
                    },
                    None => match graph_name {
                        Some(graph_name) => self.quads_for_graph(graph_name),
                        None => self.quads(),
                    },
                },
            },
        }
    }

    pub fn quads(&self) -> RocksDbChainedDecodingQuadIterator<'a> {
        if let Err(e) = self.check_readable(None) {
            return RocksDbChainedDecodingQuadIterator::error(e, self.dspo_quads(&[]));
        }
        RocksDbChainedDecodingQuadIterator::pair(self.dspo_quads(&[]), self.gspo_quads(&[]))
    }

    fn quads_for_subject(&self, subject: &EncodedTerm) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dspo_quads(&encode_term(subject)),
            self.spog_quads(&encode_term(subject)),
        )
    }

    fn quads_for_subject_predicate(
        &self,
        subject: &EncodedTerm,
        predicate: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dspo_quads(&encode_term_pair(subject, predicate)),
            self.spog_quads(&encode_term_pair(subject, predicate)),
        )
    }

    fn quads_for_subject_predicate_object(
        &self,
        subject: &EncodedTerm,
        predicate: &EncodedTerm,
        object: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dspo_quads(&encode_term_triple(subject, predicate, object)),
            self.spog_quads(&encode_term_triple(subject, predicate, object)),
        )
    }

    fn quads_for_subject_object(
        &self,
        subject: &EncodedTerm,
        object: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dosp_quads(&encode_term_pair(object, subject)),
            self.ospg_quads(&encode_term_pair(object, subject)),
        )
    }

    fn quads_for_predicate(
        &self,
        predicate: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dpos_quads(&encode_term(predicate)),
            self.posg_quads(&encode_term(predicate)),
        )
    }

    fn quads_for_predicate_object(
        &self,
        predicate: &EncodedTerm,
        object: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dpos_quads(&encode_term_pair(predicate, object)),
            self.posg_quads(&encode_term_pair(predicate, object)),
        )
    }

    fn quads_for_object(&self, object: &EncodedTerm) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::pair(
            self.dosp_quads(&encode_term(object)),
            self.ospg_quads(&encode_term(object)),
        )
    }

    fn quads_for_graph(&self, graph_name: &EncodedTerm) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dspo_quads(&Vec::default())
        } else {
            self.gspo_quads(&encode_term(graph_name))
        })
    }

    fn quads_for_subject_graph(
        &self,
        subject: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dspo_quads(&encode_term(subject))
        } else {
            self.gspo_quads(&encode_term_pair(graph_name, subject))
        })
    }

    fn quads_for_subject_predicate_graph(
        &self,
        subject: &EncodedTerm,
        predicate: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dspo_quads(&encode_term_pair(subject, predicate))
        } else {
            self.gspo_quads(&encode_term_triple(graph_name, subject, predicate))
        })
    }

    fn quads_for_subject_predicate_object_graph(
        &self,
        subject: &EncodedTerm,
        predicate: &EncodedTerm,
        object: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dspo_quads(&encode_term_triple(subject, predicate, object))
        } else {
            self.gspo_quads(&encode_term_quad(graph_name, subject, predicate, object))
        })
    }

    fn quads_for_subject_object_graph(
        &self,
        subject: &EncodedTerm,
        object: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dosp_quads(&encode_term_pair(object, subject))
        } else {
            self.gosp_quads(&encode_term_triple(graph_name, object, subject))
        })
    }

    fn quads_for_predicate_graph(
        &self,
        predicate: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dpos_quads(&encode_term(predicate))
        } else {
            self.gpos_quads(&encode_term_pair(graph_name, predicate))
        })
    }

    fn quads_for_predicate_object_graph(
        &self,
        predicate: &EncodedTerm,
        object: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dpos_quads(&encode_term_pair(predicate, object))
        } else {
            self.gpos_quads(&encode_term_triple(graph_name, predicate, object))
        })
    }

    fn quads_for_object_graph(
        &self,
        object: &EncodedTerm,
        graph_name: &EncodedTerm,
    ) -> RocksDbChainedDecodingQuadIterator<'a> {
        RocksDbChainedDecodingQuadIterator::new(if graph_name.is_default_graph() {
            self.dosp_quads(&encode_term(object))
        } else {
            self.gosp_quads(&encode_term_pair(graph_name, object))
        })
    }

    pub fn named_graphs(&self) -> RocksDbDecodingGraphIterator<'a> {
        #[cfg_attr(not(feature = "vault"), expect(unused_mut))]
        let mut error = None;
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            error = match self.reader.is_empty(&vault.graphs_cf) {
                Ok(true) => None,
                Ok(false) => Some(vault_unsupported()),
                Err(e) => Some(e),
            };
        }
        RocksDbDecodingGraphIterator {
            refused: error.is_some(),
            error,
            iter: self.reader.iter(&self.storage.graphs_cf),
        }
    }

    pub fn contains_named_graph(&self, graph_name: &EncodedTerm) -> Result<bool, StorageError> {
        // Vaulted graphs are only listed in the vault. Saying they do not exist
        // would make `DROP SILENT` and `CLEAR SILENT` succeed without removing them
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            if self.is_vaulted_named_graph(vault, graph_name)? {
                return Ok(true);
            }
        }
        self.reader
            .contains_key(&self.storage.graphs_cf, &encode_term(graph_name))
    }

    fn spog_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.spog_cf, prefix, QuadEncoding::Spog)
    }

    fn posg_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.posg_cf, prefix, QuadEncoding::Posg)
    }

    fn ospg_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.ospg_cf, prefix, QuadEncoding::Ospg)
    }

    fn gspo_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.gspo_cf, prefix, QuadEncoding::Gspo)
    }

    fn gpos_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.gpos_cf, prefix, QuadEncoding::Gpos)
    }

    fn gosp_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.gosp_cf, prefix, QuadEncoding::Gosp)
    }

    fn dspo_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.dspo_cf, prefix, QuadEncoding::Dspo)
    }

    fn dpos_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.dpos_cf, prefix, QuadEncoding::Dpos)
    }

    fn dosp_quads(&self, prefix: &[u8]) -> RocksDbDecodingQuadIterator<'a> {
        self.inner_quads(&self.storage.dosp_cf, prefix, QuadEncoding::Dosp)
    }

    fn inner_quads(
        &self,
        column_family: &ColumnFamily,
        prefix: &[u8],
        encoding: QuadEncoding,
    ) -> RocksDbDecodingQuadIterator<'a> {
        RocksDbDecodingQuadIterator {
            iter: self.reader.scan_prefix(column_family, prefix),
            encoding,
        }
    }

    pub fn contains_str(&self, key: &StrHash) -> Result<bool, StorageError> {
        self.reader
            .contains_key(&self.storage.id2str_cf, &key.to_be_bytes())
    }

    /// Validate that all the storage invariants held in the data
    pub fn validate(&self) -> Result<(), StorageError> {
        // triples
        let dspo_size = self.dspo_quads(&[]).count();
        if dspo_size != self.dpos_quads(&[]).count() || dspo_size != self.dosp_quads(&[]).count() {
            return Err(CorruptionError::new(
                "Not the same number of triples in dspo, dpos and dosp",
            )
            .into());
        }
        for spo in self.dspo_quads(&[]) {
            let spo = spo?;
            self.decode_quad(&spo)?; // We ensure that the quad is readable
            if !self.storage.db.contains_key(
                &self.storage.dpos_cf,
                &encode_term_triple(&spo.predicate, &spo.object, &spo.subject),
            )? {
                return Err(CorruptionError::new("Quad in dspo and not in dpos").into());
            }
            if !self.storage.db.contains_key(
                &self.storage.dosp_cf,
                &encode_term_triple(&spo.object, &spo.subject, &spo.predicate),
            )? {
                return Err(CorruptionError::new("Quad in dspo and not in dosp").into());
            }
        }

        // quads
        let gspo_size = self.gspo_quads(&[]).count();
        if gspo_size != self.gpos_quads(&[]).count()
            || gspo_size != self.gosp_quads(&[]).count()
            || gspo_size != self.spog_quads(&[]).count()
            || gspo_size != self.posg_quads(&[]).count()
            || gspo_size != self.ospg_quads(&[]).count()
        {
            return Err(CorruptionError::new(
                "Not the same number of triples in dspo, dpos and dosp",
            )
            .into());
        }
        for gspo in self.gspo_quads(&[]) {
            let gspo = gspo?;
            self.decode_quad(&gspo)?; // We ensure that the quad is readable
            if !self.storage.db.contains_key(
                &self.storage.gpos_cf,
                &encode_term_quad(
                    &gspo.graph_name,
                    &gspo.predicate,
                    &gspo.object,
                    &gspo.subject,
                ),
            )? {
                return Err(CorruptionError::new("Quad in gspo and not in gpos").into());
            }
            if !self.storage.db.contains_key(
                &self.storage.gosp_cf,
                &encode_term_quad(
                    &gspo.graph_name,
                    &gspo.object,
                    &gspo.subject,
                    &gspo.predicate,
                ),
            )? {
                return Err(CorruptionError::new("Quad in gspo and not in gosp").into());
            }
            if !self.storage.db.contains_key(
                &self.storage.spog_cf,
                &encode_term_quad(
                    &gspo.subject,
                    &gspo.predicate,
                    &gspo.object,
                    &gspo.graph_name,
                ),
            )? {
                return Err(CorruptionError::new("Quad in gspo and not in spog").into());
            }
            if !self.storage.db.contains_key(
                &self.storage.posg_cf,
                &encode_term_quad(
                    &gspo.predicate,
                    &gspo.object,
                    &gspo.subject,
                    &gspo.graph_name,
                ),
            )? {
                return Err(CorruptionError::new("Quad in gspo and not in posg").into());
            }
            if !self.storage.db.contains_key(
                &self.storage.ospg_cf,
                &encode_term_quad(
                    &gspo.object,
                    &gspo.subject,
                    &gspo.predicate,
                    &gspo.graph_name,
                ),
            )? {
                return Err(CorruptionError::new("Quad in gspo and not in ospg").into());
            }
            if !self
                .storage
                .db
                .contains_key(&self.storage.graphs_cf, &encode_term(&gspo.graph_name))?
            {
                return Err(
                    CorruptionError::new("Quad graph name in gspo and not in graphs").into(),
                );
            }
        }
        Ok(())
    }
}

#[must_use]
pub struct RocksDbChainedDecodingQuadIterator<'a> {
    /// Returned instead of any quad.
    error: Option<StorageError>,
    refused: bool,
    first: RocksDbDecodingQuadIterator<'a>,
    second: Option<RocksDbDecodingQuadIterator<'a>>,
}

impl<'a> RocksDbChainedDecodingQuadIterator<'a> {
    fn new(first: RocksDbDecodingQuadIterator<'a>) -> Self {
        Self {
            error: None,
            refused: false,
            first,
            second: None,
        }
    }

    fn pair(
        first: RocksDbDecodingQuadIterator<'a>,
        second: RocksDbDecodingQuadIterator<'a>,
    ) -> Self {
        Self {
            error: None,
            refused: false,
            first,
            second: Some(second),
        }
    }

    /// Yields `error`, then ends. `unread` only fills the place of an iterator.
    fn error(error: StorageError, unread: RocksDbDecodingQuadIterator<'a>) -> Self {
        Self {
            error: Some(error),
            refused: true,
            first: unread,
            second: None,
        }
    }
}

impl Iterator for RocksDbChainedDecodingQuadIterator<'_> {
    type Item = Result<EncodedQuad, StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.refused {
            return self.error.take().map(Err);
        }
        if let Some(result) = self.first.next() {
            Some(result)
        } else if let Some(second) = &mut self.second {
            second.next()
        } else {
            None
        }
    }
}

struct RocksDbDecodingQuadIterator<'a> {
    iter: Iter<'a>,
    encoding: QuadEncoding,
}

impl Iterator for RocksDbDecodingQuadIterator<'_> {
    type Item = Result<EncodedQuad, StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Err(e) = self.iter.status() {
            return Some(Err(e));
        }
        let term = self.encoding.decode(self.iter.key()?);
        self.iter.next();
        Some(term)
    }
}

#[must_use]
pub struct RocksDbDecodingGraphIterator<'a> {
    /// Returned instead of any graph.
    error: Option<StorageError>,
    refused: bool,
    iter: Iter<'a>,
}

impl Iterator for RocksDbDecodingGraphIterator<'_> {
    type Item = Result<EncodedTerm, StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.refused {
            return self.error.take().map(Err);
        }
        if let Err(e) = self.iter.status() {
            return Some(Err(e));
        }
        let term = decode_term(self.iter.key()?);
        self.iter.next();
        Some(term)
    }
}

impl StrLookup for RocksDbStorageReader<'_> {
    fn get_str(&self, key: &StrHash) -> Result<Option<String>, StorageError> {
        Ok(self
            .reader
            .get(&self.storage.id2str_cf, &key.to_be_bytes())?
            .map(|v| String::from_utf8(v.into()))
            .transpose()
            .map_err(CorruptionError::new)?)
    }
}

/// Where the keys of a write end up: both kinds of transaction share the
/// insert/remove logic through it.
trait KeySink {
    fn insert_key(&mut self, column_family: &ColumnFamily, key: &[u8]);
    fn remove_key(&mut self, column_family: &ColumnFamily, key: &[u8]);
    #[cfg(feature = "vault")]
    fn insert_value(&mut self, column_family: &ColumnFamily, key: &[u8], value: &[u8]);
}

impl KeySink for Transaction {
    fn insert_key(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.insert_empty(column_family, key)
    }

    fn remove_key(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.remove(column_family, key)
    }

    #[cfg(feature = "vault")]
    fn insert_value(&mut self, column_family: &ColumnFamily, key: &[u8], value: &[u8]) {
        self.insert(column_family, key, value)
    }
}

impl KeySink for ReadableTransaction<'_> {
    fn insert_key(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.insert_empty(column_family, key)
    }

    fn remove_key(&mut self, column_family: &ColumnFamily, key: &[u8]) {
        self.remove(column_family, key)
    }

    #[cfg(feature = "vault")]
    fn insert_value(&mut self, column_family: &ColumnFamily, key: &[u8], value: &[u8]) {
        self.insert(column_family, key, value)
    }
}

/// The plain quad indexes. Those of the vault are in `VaultState`.
struct IndexSet<'a> {
    storage: &'a RocksDbStorage,
}

impl<'a> IndexSet<'a> {
    fn new(storage: &'a RocksDbStorage) -> Self {
        Self { storage }
    }

    fn insert_quad(&self, sink: &mut impl KeySink, buffer: &mut Vec<u8>, quad: &EncodedQuad) {
        let storage = self.storage;
        buffer.clear();
        if quad.graph_name.is_default_graph() {
            write_spo_quad(buffer, quad);
            sink.insert_key(&storage.dspo_cf, buffer);

            buffer.clear();
            write_pos_quad(buffer, quad);
            sink.insert_key(&storage.dpos_cf, buffer);

            buffer.clear();
            write_osp_quad(buffer, quad);
            sink.insert_key(&storage.dosp_cf, buffer);
        } else {
            write_spog_quad(buffer, quad);
            sink.insert_key(&storage.spog_cf, buffer);

            buffer.clear();
            write_posg_quad(buffer, quad);
            sink.insert_key(&storage.posg_cf, buffer);

            buffer.clear();
            write_ospg_quad(buffer, quad);
            sink.insert_key(&storage.ospg_cf, buffer);

            buffer.clear();
            write_gspo_quad(buffer, quad);
            sink.insert_key(&storage.gspo_cf, buffer);

            buffer.clear();
            write_gpos_quad(buffer, quad);
            sink.insert_key(&storage.gpos_cf, buffer);

            buffer.clear();
            write_gosp_quad(buffer, quad);
            sink.insert_key(&storage.gosp_cf, buffer);
        }
    }

    fn remove_quad(&self, sink: &mut impl KeySink, buffer: &mut Vec<u8>, quad: &EncodedQuad) {
        let storage = self.storage;
        buffer.clear();
        if quad.graph_name.is_default_graph() {
            write_spo_quad(buffer, quad);
            sink.remove_key(&storage.dspo_cf, buffer);

            buffer.clear();
            write_pos_quad(buffer, quad);
            sink.remove_key(&storage.dpos_cf, buffer);

            buffer.clear();
            write_osp_quad(buffer, quad);
            sink.remove_key(&storage.dosp_cf, buffer);
        } else {
            write_spog_quad(buffer, quad);
            sink.remove_key(&storage.spog_cf, buffer);

            buffer.clear();
            write_posg_quad(buffer, quad);
            sink.remove_key(&storage.posg_cf, buffer);

            buffer.clear();
            write_ospg_quad(buffer, quad);
            sink.remove_key(&storage.ospg_cf, buffer);

            buffer.clear();
            write_gspo_quad(buffer, quad);
            sink.remove_key(&storage.gspo_cf, buffer);

            buffer.clear();
            write_gpos_quad(buffer, quad);
            sink.remove_key(&storage.gpos_cf, buffer);

            buffer.clear();
            write_gosp_quad(buffer, quad);
            sink.remove_key(&storage.gosp_cf, buffer);
        }
    }

    fn clear_default_graph(&self, transaction: &mut Transaction) {
        for cf in [
            &self.storage.dspo_cf,
            &self.storage.dpos_cf,
            &self.storage.dosp_cf,
        ] {
            transaction.remove_range(cf, &[], &[u8::MAX]);
        }
    }

    fn clear_all_named_graphs(&self, transaction: &mut Transaction) {
        for cf in [
            &self.storage.gspo_cf,
            &self.storage.gpos_cf,
            &self.storage.gosp_cf,
            &self.storage.spog_cf,
            &self.storage.posg_cf,
            &self.storage.ospg_cf,
        ] {
            transaction.remove_range(cf, &[], &[u8::MAX]);
        }
    }
}

#[must_use]
pub struct RocksDbStorageTransaction<'a> {
    buffer: Vec<u8>,
    transaction: Transaction,
    storage: &'a RocksDbStorage,
}

impl RocksDbStorageTransaction<'_> {
    pub fn insert(&mut self, quad: QuadRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(quad.graph_name) {
            vault.insert_quad(&mut self.transaction, quad);
            return;
        }
        let encoded = quad.into();
        IndexSet::new(self.storage).insert_quad(&mut self.transaction, &mut self.buffer, &encoded);
        self.insert_term(quad.subject.into(), &encoded.subject);
        self.insert_term(quad.predicate.into(), &encoded.predicate);
        self.insert_term(quad.object, &encoded.object);
        if !quad.graph_name.is_default_graph() {
            self.buffer.clear();
            write_term(&mut self.buffer, &encoded.graph_name);
            self.transaction
                .insert_empty(&self.storage.graphs_cf, &self.buffer);
            self.insert_graph_name(quad.graph_name, &encoded.graph_name);
        }
    }

    pub fn insert_named_graph(&mut self, graph_name: NamedOrBlankNodeRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(graph_name.into()) {
            vault.insert_named_graph(&mut self.transaction, graph_name);
            return;
        }
        let encoded_graph_name = graph_name.into();

        self.buffer.clear();
        write_term(&mut self.buffer, &encoded_graph_name);
        self.transaction
            .insert_empty(&self.storage.graphs_cf, &self.buffer);
        self.insert_term(graph_name.into(), &encoded_graph_name);
    }

    fn insert_term(&mut self, term: TermRef<'_>, encoded: &EncodedTerm) {
        insert_term(term, encoded, &mut |key, value| self.insert_str(key, value))
    }

    fn insert_graph_name(&mut self, graph_name: GraphNameRef<'_>, encoded: &EncodedTerm) {
        match graph_name {
            GraphNameRef::NamedNode(graph_name) => self.insert_term(graph_name.into(), encoded),
            GraphNameRef::BlankNode(graph_name) => self.insert_term(graph_name.into(), encoded),
            GraphNameRef::DefaultGraph => (),
        }
    }

    fn insert_str(&mut self, key: &StrHash, value: &str) {
        self.transaction.insert(
            &self.storage.id2str_cf,
            &key.to_be_bytes(),
            value.as_bytes(),
        )
    }

    pub fn remove(&mut self, quad: QuadRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(quad.graph_name) {
            vault.remove_quad(&mut self.transaction, quad);
            return;
        }
        self.remove_encoded(&quad.into())
    }

    /// Removes from the plain indexes: `quad` must have been read from them.
    fn remove_encoded(&mut self, quad: &EncodedQuad) {
        IndexSet::new(self.storage).remove_quad(&mut self.transaction, &mut self.buffer, quad);
    }

    pub fn clear_default_graph(&mut self) {
        IndexSet::new(self.storage).clear_default_graph(&mut self.transaction);
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            for index in &vault.triple_indexes {
                self.transaction
                    .remove_range(&index.cf, &[], &VAULT_KEYS_END);
            }
        }
    }

    pub fn clear_all_named_graphs(&mut self) {
        IndexSet::new(self.storage).clear_all_named_graphs(&mut self.transaction);
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            for index in &vault.quad_indexes {
                self.transaction
                    .remove_range(&index.cf, &[], &VAULT_KEYS_END);
            }
        }
    }

    pub fn clear_all_graphs(&mut self) {
        self.clear_default_graph();
        self.remove_all_named_graphs();
    }

    pub fn remove_all_named_graphs(&mut self) {
        self.clear_all_named_graphs();
        self.transaction
            .remove_range(&self.storage.graphs_cf, &[], &[u8::MAX]);
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            self.transaction
                .remove_range(&vault.graphs_cf, &[], &VAULT_KEYS_END);
        }
    }

    pub fn clear(&mut self) {
        self.clear_default_graph();
        self.remove_all_named_graphs();
        // TODO: clear id2str?
        // Nothing uses the vaulted terms anymore: do not leave secrets behind
        #[cfg(feature = "vault")]
        if let Some(vault) = &self.storage.vault {
            self.transaction
                .remove_range(&vault.terms_cf, &[], &VAULT_KEYS_END);
        }
    }

    pub fn commit(self) -> Result<(), StorageError> {
        self.transaction.commit()
    }
}

#[must_use]
pub struct RocksDbStorageReadableTransaction<'a> {
    buffer: Vec<u8>,
    transaction: ReadableTransaction<'a>,
    storage: &'a RocksDbStorage,
}

impl RocksDbStorageReadableTransaction<'_> {
    pub fn reader(&self) -> RocksDbStorageReader<'_> {
        RocksDbStorageReader {
            reader: self.transaction.reader(),
            storage: self.storage.clone(),
        }
    }

    pub fn insert(&mut self, quad: QuadRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(quad.graph_name) {
            vault.insert_quad(&mut self.transaction, quad);
            return;
        }
        let encoded = quad.into();
        IndexSet::new(self.storage).insert_quad(&mut self.transaction, &mut self.buffer, &encoded);
        self.insert_term(quad.subject.into(), &encoded.subject);
        self.insert_term(quad.predicate.into(), &encoded.predicate);
        self.insert_term(quad.object, &encoded.object);
        if !quad.graph_name.is_default_graph() {
            self.buffer.clear();
            write_term(&mut self.buffer, &encoded.graph_name);
            self.transaction
                .insert_empty(&self.storage.graphs_cf, &self.buffer);
            self.insert_graph_name(quad.graph_name, &encoded.graph_name);
        }
    }

    pub fn insert_named_graph(&mut self, graph_name: NamedOrBlankNodeRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(graph_name.into()) {
            vault.insert_named_graph(&mut self.transaction, graph_name);
            return;
        }
        let encoded_graph_name = graph_name.into();

        self.buffer.clear();
        write_term(&mut self.buffer, &encoded_graph_name);
        self.transaction
            .insert_empty(&self.storage.graphs_cf, &self.buffer);
        self.insert_term(graph_name.into(), &encoded_graph_name)
    }

    fn insert_term(&mut self, term: TermRef<'_>, encoded: &EncodedTerm) {
        insert_term(term, encoded, &mut |key, value| self.insert_str(key, value))
    }

    fn insert_graph_name(&mut self, graph_name: GraphNameRef<'_>, encoded: &EncodedTerm) {
        match graph_name {
            GraphNameRef::NamedNode(graph_name) => self.insert_term(graph_name.into(), encoded),
            GraphNameRef::BlankNode(graph_name) => self.insert_term(graph_name.into(), encoded),
            GraphNameRef::DefaultGraph => (),
        }
    }

    fn insert_str(&mut self, key: &StrHash, value: &str) {
        self.transaction.insert(
            &self.storage.id2str_cf,
            &key.to_be_bytes(),
            value.as_bytes(),
        );
    }

    pub fn remove(&mut self, quad: QuadRef<'_>) {
        #[cfg(feature = "vault")]
        if let Some(vault) = self.storage.vault_of(quad.graph_name) {
            vault.remove_quad(&mut self.transaction, quad);
            return;
        }
        self.remove_encoded(&quad.into())
    }

    /// Removes from the plain indexes: `quad` must have been read from them.
    fn remove_encoded(&mut self, quad: &EncodedQuad) {
        IndexSet::new(self.storage).remove_quad(&mut self.transaction, &mut self.buffer, quad);
    }

    pub fn clear_graph(&mut self, graph_name: GraphNameRef<'_>) -> Result<(), StorageError> {
        #[cfg(feature = "vault")]
        if self.storage.vault_of(graph_name).is_some() {
            return Err(vault_unsupported());
        }
        self.clear_encoded_graph(&graph_name.into())
    }

    fn clear_encoded_graph(&mut self, graph_name: &EncodedTerm) -> Result<(), StorageError> {
        loop {
            let quads = self
                .reader()
                .quads_for_graph(graph_name)
                .take(BATCH_SIZE)
                .collect::<Result<Vec<_>, _>>()?;
            for quad in &quads {
                self.remove_encoded(quad);
            }
            if quads.len() < BATCH_SIZE {
                return Ok(());
            }
        }
    }

    pub fn clear_all_named_graphs(&mut self) -> Result<(), StorageError> {
        #[cfg(feature = "vault")]
        if self.storage.vault.is_some() {
            return Err(vault_unsupported());
        }
        let mut offset = 0;
        loop {
            let graph_names = self
                .reader()
                .named_graphs()
                .skip(offset)
                .take(BATCH_SIZE)
                .collect::<Result<Vec<_>, _>>()?;
            for graph_name in &graph_names {
                self.clear_encoded_graph(graph_name)?;
            }
            if graph_names.len() < BATCH_SIZE {
                return Ok(());
            }
            offset += BATCH_SIZE;
        }
    }

    pub fn clear_all_graphs(&mut self) -> Result<(), StorageError> {
        self.clear_all_named_graphs()?;
        self.clear_graph(GraphNameRef::DefaultGraph)
    }

    pub fn remove_named_graph(
        &mut self,
        graph_name: NamedOrBlankNodeRef<'_>,
    ) -> Result<(), StorageError> {
        #[cfg(feature = "vault")]
        if self.storage.vault_of(graph_name.into()).is_some() {
            return Err(vault_unsupported());
        }
        self.remove_encoded_named_graph(&graph_name.into())
    }

    fn remove_encoded_named_graph(&mut self, graph_name: &EncodedTerm) -> Result<(), StorageError> {
        self.clear_encoded_graph(graph_name)?;
        self.buffer.clear();
        write_term(&mut self.buffer, graph_name);
        self.transaction
            .remove(&self.storage.graphs_cf, &self.buffer);
        Ok(())
    }

    pub fn remove_all_named_graphs(&mut self) -> Result<(), StorageError> {
        #[cfg(feature = "vault")]
        if self.storage.vault.is_some() {
            return Err(vault_unsupported());
        }
        loop {
            let graph_names = self
                .reader()
                .named_graphs()
                .take(BATCH_SIZE)
                .collect::<Result<Vec<_>, _>>()?;
            for graph_name in &graph_names {
                self.remove_encoded_named_graph(graph_name)?;
            }
            if graph_names.len() < BATCH_SIZE {
                return Ok(());
            }
        }
    }

    pub fn clear(&mut self) -> Result<(), StorageError> {
        self.remove_all_named_graphs()?;
        self.clear_graph(GraphNameRef::DefaultGraph)
    }

    pub fn commit(self) -> Result<(), StorageError> {
        self.transaction.commit()
    }
}

#[must_use]
pub struct RocksDbStorageBulkLoader<'a> {
    storage: &'a RocksDbStorage,
    hooks: Vec<Box<dyn Fn(u64) + Send + Sync>>,
    threads: VecDeque<JoinHandle<Result<Vec<(ColumnFamily, PathBuf)>, StorageError>>>,
    sst_files: Vec<(ColumnFamily, PathBuf)>,
    done_counter: Arc<Mutex<u64>>,
    done_and_displayed_counter: u64,
    cancellation_token: CancellationToken,
    atomic: bool,
}

impl Drop for RocksDbStorageBulkLoader<'_> {
    fn drop(&mut self) {
        self.cancellation_token.cancel();
        // Wait for all workers so no files can be created after cleanup.
        while let Some(thread) = self.threads.pop_front() {
            if let Ok(Ok(files)) = thread.join() {
                self.sst_files.extend(files);
            }
        }
        // We clean the created files
        for (_, file) in &self.sst_files {
            #[expect(unused_must_use)] // We already have an error to report...
            remove_file(file);
        }
    }
}

impl RocksDbStorageBulkLoader<'_> {
    pub fn on_progress(mut self, callback: impl Fn(u64) + Send + Sync + 'static) -> Self {
        self.hooks.push(Box::new(callback));
        self
    }

    pub fn without_atomicity(mut self) -> Self {
        self.atomic = false;
        self
    }

    pub fn load_batch(
        &mut self,
        batch: Vec<Quad>,
        max_num_threads: usize,
    ) -> Result<(), StorageError> {
        self.on_possible_progress()?;
        while self.threads.len() >= max_num_threads {
            if let Some(thread) = self.threads.pop_front() {
                self.sst_files
                    .extend(map_thread_result(thread.join()).map_err(StorageError::Io)??);
                self.on_possible_progress()?;
            }
        }
        if !self.atomic {
            self.do_commit()?;
        }
        // TODO: better spawn
        let storage = self.storage.clone();
        let counter = Arc::clone(&self.done_counter);
        let cancellation_token = self.cancellation_token.clone();
        self.threads.push_back(thread::spawn(move || {
            let mut sst_files = Vec::new();
            match FileBulkLoader::new(&storage, batch.len(), cancellation_token).load(
                batch,
                &counter,
                &mut sst_files,
            ) {
                Ok(()) => Ok(sst_files),
                Err(e) => {
                    // We cleanup written files
                    for (_, file) in sst_files {
                        #[expect(unused_must_use)] // We already have an error to report...
                        remove_file(file);
                    }
                    Err(e)
                }
            }
        }));
        Ok(())
    }

    fn on_possible_progress(&mut self) -> Result<(), StorageError> {
        let new_counter = *self
            .done_counter
            .lock()
            .map_err(|_| io::Error::other("Mutex poisoned"))?;
        let display_step = DEFAULT_BULK_LOAD_BATCH_SIZE as u64;
        if new_counter / display_step > self.done_and_displayed_counter / display_step {
            for hook in &self.hooks {
                hook(new_counter);
            }
        }
        self.done_and_displayed_counter = new_counter;
        Ok(())
    }

    fn do_commit(&mut self) -> Result<(), StorageError> {
        if self.sst_files.is_empty() {
            return Ok(());
        }
        self.storage.db.insert_stt_files(&self.sst_files)?;
        for (_, file) in &self.sst_files {
            remove_file(file)?;
        }
        self.sst_files.clear();
        Ok(())
    }

    pub fn commit(mut self) -> Result<(), StorageError> {
        while let Some(thread) = self.threads.pop_front() {
            self.sst_files
                .extend(map_thread_result(thread.join()).map_err(StorageError::Io)??);
            self.on_possible_progress()?;
        }
        self.do_commit()
    }
}

/// Fails closed where vaulted graphs are not handled yet: the operation would
/// otherwise write them in plain or silently skip them.
#[cfg(feature = "vault")]
fn vault_unsupported() -> StorageError {
    StorageError::Other("This operation does not support vaulted graphs yet".into())
}

struct FileBulkLoader<'a> {
    storage: &'a RocksDbStorage,
    id2str: HashMap<StrHash, Box<str>, BuildHasherDefault<StrHashHasher>>,
    quads: FxHashSet<EncodedQuad>,
    triples: FxHashSet<EncodedQuad>,
    graphs: FxHashSet<EncodedTerm>,
    cancellation_token: CancellationToken,
}

impl<'a> FileBulkLoader<'a> {
    fn new(
        storage: &'a RocksDbStorage,
        batch_size: usize,
        cancellation_token: CancellationToken,
    ) -> Self {
        Self {
            storage,
            id2str: HashMap::with_capacity_and_hasher(
                3 * batch_size,
                BuildHasherDefault::default(),
            ),
            quads: FxHashSet::with_capacity_and_hasher(batch_size, FxBuildHasher),
            triples: FxHashSet::with_capacity_and_hasher(batch_size, FxBuildHasher),
            graphs: FxHashSet::default(),
            cancellation_token,
        }
    }

    fn load(
        &mut self,
        quads: Vec<Quad>,
        counter: &Mutex<u64>,
        sst_files: &mut Vec<(ColumnFamily, PathBuf)>,
    ) -> Result<(), StorageError> {
        self.encode(quads)?;
        let size = self.triples.len() + self.quads.len();
        self.build_sst_files(sst_files)?;
        *counter
            .lock()
            .map_err(|_| io::Error::other("Mutex poisoned"))? +=
            size.try_into().unwrap_or(u64::MAX);
        Ok(())
    }

    fn encode(&mut self, quads: Vec<Quad>) -> Result<(), StorageError> {
        for quad in quads {
            #[cfg(feature = "vault")]
            if self.storage.vault_of(quad.graph_name.as_ref()).is_some() {
                return Err(vault_unsupported());
            }
            let encoded = EncodedQuad::from(quad.as_ref());
            if quad.graph_name.is_default_graph() {
                if self.triples.insert(encoded.clone()) {
                    self.insert_term(quad.subject.as_ref().into(), &encoded.subject);
                    self.insert_term(quad.predicate.as_ref().into(), &encoded.predicate);
                    self.insert_term(quad.object.as_ref(), &encoded.object);
                }
            } else if self.quads.insert(encoded.clone()) {
                self.insert_term(quad.subject.as_ref().into(), &encoded.subject);
                self.insert_term(quad.predicate.as_ref().into(), &encoded.predicate);
                self.insert_term(quad.object.as_ref(), &encoded.object);

                if self.graphs.insert(encoded.graph_name.clone()) {
                    self.insert_term(
                        match quad.graph_name.as_ref() {
                            GraphNameRef::NamedNode(n) => n.into(),
                            GraphNameRef::BlankNode(n) => n.into(),
                            GraphNameRef::DefaultGraph => {
                                return Err(CorruptionError::new(
                                    "Default graph this not the default graph",
                                )
                                .into());
                            }
                        },
                        &encoded.graph_name,
                    );
                }
            }
        }
        Ok(())
    }

    fn build_sst_files(
        &mut self,
        sst_files: &mut Vec<(ColumnFamily, PathBuf)>,
    ) -> Result<(), StorageError> {
        // id2str
        if !self.id2str.is_empty() {
            self.fail_if_cancelled()?;
            let mut id2str = take(&mut self.id2str)
                .into_iter()
                .map(|(k, v)| (k.to_be_bytes(), v))
                .collect::<Vec<_>>();
            id2str.sort_unstable();
            let mut id2str_sst = self.storage.db.new_sst_file_for(&self.storage.id2str_cf)?;
            for (k, v) in id2str {
                id2str_sst.insert(&k, v.as_bytes())?;
            }
            sst_files.push((self.storage.id2str_cf.clone(), id2str_sst.finish()?));
        }

        if !self.triples.is_empty() {
            self.fail_if_cancelled()?;
            sst_files.push((
                self.storage.dspo_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.dspo_cf,
                    self.triples.iter().map(|quad| {
                        encode_term_triple(&quad.subject, &quad.predicate, &quad.object)
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.dpos_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.dpos_cf,
                    self.triples.iter().map(|quad| {
                        encode_term_triple(&quad.predicate, &quad.object, &quad.subject)
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.dosp_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.dosp_cf,
                    self.triples.iter().map(|quad| {
                        encode_term_triple(&quad.object, &quad.subject, &quad.predicate)
                    }),
                )?,
            ));
            self.triples.clear();
        }

        if !self.quads.is_empty() {
            self.fail_if_cancelled()?;
            sst_files.push((
                self.storage.graphs_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.graphs_cf,
                    self.graphs.iter().map(encode_term),
                )?,
            ));
            self.graphs.clear();

            sst_files.push((
                self.storage.gspo_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.gspo_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.graph_name,
                            &quad.subject,
                            &quad.predicate,
                            &quad.object,
                        )
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.gpos_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.gpos_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.graph_name,
                            &quad.predicate,
                            &quad.object,
                            &quad.subject,
                        )
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.gosp_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.gosp_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.graph_name,
                            &quad.object,
                            &quad.subject,
                            &quad.predicate,
                        )
                    }),
                )?,
            ));
            self.fail_if_cancelled()?;
            sst_files.push((
                self.storage.spog_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.spog_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.subject,
                            &quad.predicate,
                            &quad.object,
                            &quad.graph_name,
                        )
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.posg_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.posg_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.predicate,
                            &quad.object,
                            &quad.subject,
                            &quad.graph_name,
                        )
                    }),
                )?,
            ));
            sst_files.push((
                self.storage.ospg_cf.clone(),
                self.build_sst_for_keys(
                    &self.storage.ospg_cf,
                    self.quads.iter().map(|quad| {
                        encode_term_quad(
                            &quad.object,
                            &quad.subject,
                            &quad.predicate,
                            &quad.graph_name,
                        )
                    }),
                )?,
            ));
            self.quads.clear();
        }
        self.fail_if_cancelled()
    }

    fn insert_term(&mut self, term: TermRef<'_>, encoded: &EncodedTerm) {
        insert_term(term, encoded, &mut |key, value| {
            self.id2str.entry(*key).or_insert_with(|| value.into());
        })
    }

    fn build_sst_for_keys(
        &self,
        column_family: &ColumnFamily,
        values: impl Iterator<Item = Vec<u8>>,
    ) -> Result<PathBuf, StorageError> {
        let mut values = values.collect::<Vec<_>>();
        values.sort_unstable();
        let mut sst = self.storage.db.new_sst_file_for(column_family)?;
        for value in values {
            sst.insert_empty(&value)?;
        }
        sst.finish()
    }

    fn fail_if_cancelled(&self) -> Result<(), StorageError> {
        if self.cancellation_token.is_cancelled() {
            Err(StorageError::Other("Cancelled".into()))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxrdf::NamedNodeRef;
    use tempfile::TempDir;

    #[test]
    fn test_send_sync() {
        fn is_send_sync<T: Send + Sync>() {}
        is_send_sync::<RocksDbStorage>();
        is_send_sync::<RocksDbStorageReader<'static>>();
        is_send_sync::<RocksDbStorageReadableTransaction<'_>>();
        is_send_sync::<RocksDbStorageBulkLoader<'_>>();
    }

    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn test_transaction() -> Result<(), StorageError> {
        let example = NamedNodeRef::new_unchecked("http://example.com/1");
        let example2 = NamedNodeRef::new_unchecked("http://example.com/2");
        let encoded_example = EncodedTerm::from(example);
        let encoded_example2 = EncodedTerm::from(example2);
        let default_quad = QuadRef::new(example, example, example, GraphNameRef::DefaultGraph);
        let encoded_default_quad = EncodedQuad::from(default_quad);
        let named_graph_quad = QuadRef::new(example, example, example, example);
        let encoded_named_graph_quad = EncodedQuad::from(named_graph_quad);

        let path = TempDir::new()?;
        let storage = RocksDbStorage::open(path.as_ref())?;

        // We start with a graph
        let snapshot = storage.snapshot();
        let mut transaction = storage.start_transaction()?;
        transaction.insert_named_graph(example.into());
        transaction.commit()?;
        assert!(!snapshot.contains_named_graph(&encoded_example)?);
        assert!(storage.snapshot().contains_named_graph(&encoded_example)?);
        storage.snapshot().validate()?;

        // We add two quads
        let snapshot = storage.snapshot();
        let mut transaction = storage.start_transaction()?;
        transaction.insert(default_quad);
        transaction.insert(named_graph_quad);
        transaction.commit()?;
        assert!(!snapshot.contains(&encoded_default_quad)?);
        assert!(!snapshot.contains(&encoded_named_graph_quad)?);
        assert!(storage.snapshot().contains(&encoded_default_quad)?);
        assert!(storage.snapshot().contains(&encoded_named_graph_quad)?);
        storage.snapshot().validate()?;

        // We remove the quads
        let snapshot = storage.snapshot();
        let mut transaction = storage.start_readable_transaction()?;
        transaction.remove(default_quad);
        transaction.remove_named_graph(example.into())?;
        transaction.commit()?;
        assert!(snapshot.contains(&encoded_default_quad)?);
        assert!(snapshot.contains(&encoded_named_graph_quad)?);
        assert!(snapshot.contains_named_graph(&encoded_example)?);
        assert!(!storage.snapshot().contains(&encoded_default_quad)?);
        assert!(!storage.snapshot().contains(&encoded_named_graph_quad)?);
        assert!(!storage.snapshot().contains_named_graph(&encoded_example)?);
        storage.snapshot().validate()?;

        // We add the quads again but rollback
        let snapshot = storage.snapshot();
        let mut transaction = storage.start_transaction()?;
        transaction.insert(default_quad);
        transaction.insert(named_graph_quad);
        transaction.insert_named_graph(example2.into());
        drop(transaction);
        assert!(!snapshot.contains(&encoded_default_quad)?);
        assert!(!snapshot.contains(&encoded_named_graph_quad)?);
        assert!(!snapshot.contains_named_graph(&encoded_example)?);
        assert!(!snapshot.contains_named_graph(&encoded_example2)?);
        assert!(!storage.snapshot().contains(&encoded_default_quad)?);
        assert!(!storage.snapshot().contains(&encoded_named_graph_quad)?);
        assert!(!storage.snapshot().contains_named_graph(&encoded_example)?);
        assert!(!storage.snapshot().contains_named_graph(&encoded_example2)?);
        storage.snapshot().validate()?;

        // We add quads and graph, then clear
        let mut loader = storage.bulk_loader();
        loader.load_batch(
            vec![default_quad.into_owned(), named_graph_quad.into_owned()],
            1,
        )?;
        loader.commit()?;
        let mut transaction = storage.start_transaction()?;
        transaction.insert_named_graph(example2.into());
        transaction.commit()?;
        let mut transaction = storage.start_transaction()?;
        transaction.clear();
        transaction.commit()?;
        assert!(!storage.snapshot().contains(&encoded_default_quad)?);
        assert!(!storage.snapshot().contains(&encoded_named_graph_quad)?);
        assert!(!storage.snapshot().contains_named_graph(&encoded_example)?);
        assert!(!storage.snapshot().contains_named_graph(&encoded_example2)?);
        assert!(storage.snapshot().is_empty()?);
        storage.snapshot().validate()?;

        Ok(())
    }

    #[cfg(feature = "vault")]
    fn vault_key() -> VaultKey {
        VaultKey::new([0x42; 32])
    }

    #[cfg(feature = "vault")]
    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn open_with_vault_declares_the_vault_column_families() -> Result<(), StorageError> {
        let path = TempDir::new()?;
        let storage = RocksDbStorage::open_with_vault(
            path.as_ref(),
            RocksDbStorageOptions::default(),
            vault_key(),
            &VaultPolicy::default(),
        )?;
        for name in [VAULT_TERMS_CF, VAULT_META_CF] {
            assert!(storage.db.column_family(name)?.is_sealed(), "{name}");
        }
        for name in VAULT_PLAIN_CFS {
            assert!(!storage.db.column_family(name)?.is_sealed(), "{name}");
        }
        // The plain column families are not sealed either.
        assert!(!storage.id2str_cf.is_sealed());
        assert!(!storage.spog_cf.is_sealed());
        Ok(())
    }

    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn plain_open_declares_no_vault_column_families() -> Result<(), StorageError> {
        let path = TempDir::new()?;
        let storage = RocksDbStorage::open(path.as_ref())?;
        for name in ["vault_terms", "vault_meta", "vault_graphs", "vault_spog"] {
            assert!(storage.db.column_family(name).is_err(), "{name}");
        }
        Ok(())
    }

    #[cfg(feature = "vault")]
    #[test]
    #[expect(clippy::panic_in_result_fn)]
    fn bulk_load_works_on_db_with_vault_cfs_and_no_vault_quads() -> Result<(), StorageError> {
        let example = NamedNodeRef::new_unchecked("http://example.com/1");
        let example2 = NamedNodeRef::new_unchecked("http://example.com/2");
        let default_quad = QuadRef::new(example, example, example, GraphNameRef::DefaultGraph);
        let named_graph_quad = QuadRef::new(example, example2, example2, example);
        let path = TempDir::new()?;
        {
            let storage = RocksDbStorage::open_with_vault(
                path.as_ref(),
                RocksDbStorageOptions::default(),
                vault_key(),
                &VaultPolicy::default(),
            )?;
            // The vault column families exist, and stay empty: only plain quads are loaded.
            let vault_terms = storage.db.column_family(VAULT_TERMS_CF)?;
            let vault_spog = storage.db.column_family("vault_spog")?;
            let mut loader = storage.bulk_loader();
            loader.load_batch(
                vec![default_quad.into_owned(), named_graph_quad.into_owned()],
                1,
            )?;
            loader.commit()?;
            let snapshot = storage.snapshot();
            assert_eq!(snapshot.len()?, 2);
            assert!(snapshot.contains(&EncodedQuad::from(default_quad))?);
            assert!(snapshot.contains(&EncodedQuad::from(named_graph_quad))?);
            assert!(snapshot.contains_named_graph(&EncodedTerm::from(example))?);
            snapshot.validate()?;
            assert!(storage.db.snapshot().is_empty(&vault_terms)?);
            assert!(storage.db.snapshot().is_empty(&vault_spog)?);
            storage.flush()?;
        }
        let storage = RocksDbStorage::open_read_only_with_vault(path.as_ref(), vault_key())?;
        let snapshot = storage.snapshot();
        assert_eq!(snapshot.len()?, 2);
        assert!(snapshot.contains(&EncodedQuad::from(named_graph_quad))?);
        Ok(())
    }
}

#[cfg(test)]
#[cfg(feature = "vault")]
#[expect(
    clippy::panic,
    clippy::unwrap_used,
    clippy::assertions_on_result_states,
    clippy::needless_pass_by_value
)]
mod vault_open_tests {
    use super::*;
    use crate::model::NamedNodeRef;
    use crate::storage::vault::{
        FORMAT_RECORD, META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY, VaultPolicy,
    };
    use std::collections::BTreeSet;
    use std::path::Path;
    use tempfile::TempDir;

    const SECRET_GRAPH: &str = "http://secret.example/graph-0123456789abcdef";

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn policy() -> VaultPolicy {
        VaultPolicy {
            graphs: set(&[SECRET_GRAPH]),
            graph_prefixes: set(&["http://secret.example/p/"]),
            default_graph: false,
            blank_node_graphs: true,
        }
    }

    fn key(byte: u8) -> VaultKey {
        VaultKey::new([byte; 32])
    }

    fn create(path: &Path) -> RocksDbStorage {
        RocksDbStorage::open_with_vault(path, RocksDbStorageOptions::default(), key(1), &policy())
            .unwrap()
    }

    fn open_rw(path: &Path, k: u8, p: VaultPolicy) -> Result<RocksDbStorage, StorageError> {
        RocksDbStorage::open_with_vault(path, RocksDbStorageOptions::default(), key(k), &p)
    }

    fn open_ro(path: &Path, k: u8) -> Result<RocksDbStorage, StorageError> {
        RocksDbStorage::open_read_only_with_vault(path, key(k))
    }

    fn rejected<T>(r: Result<T, StorageError>, what: &str) -> StorageError {
        match r {
            Ok(_) => panic!("{what}: expected an error, the store opened"),
            Err(e) => e,
        }
    }

    /// Both read-write and read-only open refuse the directory.
    fn assert_refused(path: &Path, what: &str) {
        rejected(open_rw(path, 1, policy()), &format!("{what} (rw)"));
        rejected(open_ro(path, 1), &format!("{what} (ro)"));
    }

    /// Opens the raw database (no meta check) for tampering.
    fn tamper(path: &Path, f: impl FnOnce(&Db)) {
        let db = Db::open_read_write_with_vault(
            path,
            RocksDbStorage::column_families_with_vault(),
            RocksDbStorageOptions::default().into(),
            VaultOptions {
                key: key(1),
                vault_column_families: vec![VAULT_TERMS_CF, VAULT_META_CF],
            },
        )
        .unwrap();
        f(&db);
        db.flush().unwrap();
    }

    fn meta_get(db: &Db, name: &[u8]) -> Option<Vec<u8>> {
        let cf = db.column_family(VAULT_META_CF).unwrap();
        db.get(&cf, name).unwrap().map(|v| v.as_ref().to_vec())
    }

    fn meta_put(db: &Db, name: &[u8], value: &[u8]) {
        let cf = db.column_family(VAULT_META_CF).unwrap();
        db.insert(&cf, name, value).unwrap();
    }

    fn meta_remove(db: &Db, name: &[u8]) {
        let cf = db.column_family(VAULT_META_CF).unwrap();
        let mut t = db.start_transaction().unwrap();
        t.remove(&cf, name);
        t.commit().unwrap();
    }

    fn version_put(db: &Db, value: &[u8]) {
        let cf = db.column_family(DEFAULT_CF).unwrap();
        db.insert(&cf, b"oxversion", value).unwrap();
    }

    fn version_remove(db: &Db) {
        let cf = db.column_family(DEFAULT_CF).unwrap();
        let mut t = db.start_transaction().unwrap();
        t.remove(&cf, b"oxversion");
        t.commit().unwrap();
    }

    fn all_files_contain(dir: &Path, needle: &[u8]) -> bool {
        fn walk(dir: &Path, needle: &[u8]) -> bool {
            std::fs::read_dir(dir).unwrap().any(|e| {
                let p = e.unwrap().path();
                if p.is_dir() {
                    walk(&p, needle)
                } else {
                    let b = std::fs::read(&p).unwrap();
                    b.windows(needle.len()).any(|w| w == needle)
                }
            })
        }
        walk(dir, needle)
    }

    // ---- creation ----

    #[test]
    fn creation_writes_exactly_the_three_meta_records_and_the_version() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            assert_eq!(meta_get(db, META_FORMAT_KEY).unwrap(), FORMAT_RECORD);
            assert_eq!(meta_get(db, META_K_ID_KEY).unwrap().len(), 32);
            assert_eq!(
                meta_get(db, META_POLICY_KEY).unwrap(),
                policy().to_canonical_bytes()
            );
            let meta = db.column_family(VAULT_META_CF).unwrap();
            assert_eq!(db.snapshot().len(&meta).unwrap(), 3);
            let default = db.column_family(DEFAULT_CF).unwrap();
            assert_eq!(
                db.get(&default, b"oxversion").unwrap().unwrap().as_ref(),
                LATEST_STORAGE_VERSION.to_be_bytes()
            );
        });
    }

    #[test]
    fn creation_exposes_the_policy() {
        let dir = TempDir::new().unwrap();
        let s = create(dir.path());
        assert_eq!(s.vault_policy(), Some(&policy()));
    }

    #[test]
    fn plain_store_has_no_vault_policy() {
        let dir = TempDir::new().unwrap();
        let s = RocksDbStorage::open(dir.path()).unwrap();
        assert_eq!(s.vault_policy(), None);
    }

    #[test]
    fn data_key_is_random_per_store() {
        let (a, b) = (TempDir::new().unwrap(), TempDir::new().unwrap());
        drop(create(a.path()));
        drop(create(b.path()));
        let mut ids = Vec::new();
        for d in [&a, &b] {
            tamper(d.path(), |db| {
                ids.push(meta_get(db, META_K_ID_KEY).unwrap())
            });
        }
        assert_ne!(ids[0], ids[1]);
        assert_ne!(ids[0], vec![0; 32]);
    }

    #[test]
    fn meta_is_sealed_on_disk_with_a_positive_control() {
        let plain_dir = TempDir::new().unwrap();
        {
            // control: the same IRI stored in a plain column family is found by the scan
            let s = RocksDbStorage::open(plain_dir.path()).unwrap();
            s.db.insert(&s.default_cf, SECRET_GRAPH.as_bytes(), b"x")
                .unwrap();
            s.flush().unwrap();
        }
        assert!(all_files_contain(plain_dir.path(), SECRET_GRAPH.as_bytes()));

        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        let mut k_id = Vec::new();
        tamper(dir.path(), |db| k_id = meta_get(db, META_K_ID_KEY).unwrap());
        assert_eq!(k_id.len(), 32);
        assert!(!all_files_contain(dir.path(), SECRET_GRAPH.as_bytes()));
        assert!(!all_files_contain(dir.path(), &k_id));
    }

    // ---- reopen ----

    #[test]
    fn reopen_with_the_right_key_and_policy_keeps_policy_and_data_key() {
        let dir = TempDir::new().unwrap();
        let term = EncodedTerm::from(NamedNodeRef::new_unchecked("http://example.com/s"));
        let id = {
            let s = create(dir.path());
            s.vault_hasher().unwrap().id(&term)
        };
        let s = open_rw(dir.path(), 1, policy()).unwrap();
        assert_eq!(s.vault_policy(), Some(&policy()));
        assert_eq!(s.vault_hasher().unwrap().id(&term), id);
        drop(s);
        let s = open_ro(dir.path(), 1).unwrap();
        assert_eq!(s.vault_policy(), Some(&policy()));
        assert_eq!(s.vault_hasher().unwrap().id(&term), id);
        assert!(!s.db.is_writable());
    }

    #[test]
    fn reopen_does_not_regenerate_the_data_key() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        let mut before = None;
        tamper(dir.path(), |db| before = meta_get(db, META_K_ID_KEY));
        drop(open_rw(dir.path(), 1, policy()).unwrap());
        let mut after = None;
        tamper(dir.path(), |db| after = meta_get(db, META_K_ID_KEY));
        assert!(before.is_some());
        assert_eq!(before, after);
    }

    #[test]
    fn plain_quads_survive_a_vault_reopen() {
        let dir = TempDir::new().unwrap();
        let ex = NamedNodeRef::new_unchecked("http://example.com/1");
        let q = QuadRef::new(ex, ex, ex, GraphNameRef::DefaultGraph);
        {
            let s = create(dir.path());
            let mut w = s.start_transaction().unwrap();
            w.insert(q);
            w.commit().unwrap();
            s.flush().unwrap();
        }
        let s = open_rw(dir.path(), 1, policy()).unwrap();
        assert!(s.snapshot().contains(&EncodedQuad::from(q)).unwrap());
    }

    // ---- wrong key ----

    #[test]
    fn wrong_key_is_refused_and_changes_nothing() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        rejected(open_rw(dir.path(), 2, policy()), "rw wrong key");
        rejected(open_ro(dir.path(), 2), "ro wrong key");
        // still opens with the right key, meta intact
        let s = open_rw(dir.path(), 1, policy()).unwrap();
        assert_eq!(s.vault_policy(), Some(&policy()));
    }

    // ---- plain vs vault ----

    #[test]
    fn plain_open_of_a_vault_store_is_refused() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        rejected(RocksDbStorage::open(dir.path()), "plain rw on vault");
        rejected(
            RocksDbStorage::open_read_only(dir.path()),
            "plain ro on vault",
        );
        // the vault store is unharmed
        assert!(open_rw(dir.path(), 1, policy()).is_ok());
    }

    #[test]
    fn vault_open_of_a_plain_store_is_refused_and_never_converts_it() {
        let dir = TempDir::new().unwrap();
        let ex = NamedNodeRef::new_unchecked("http://example.com/1");
        let q = QuadRef::new(ex, ex, ex, GraphNameRef::DefaultGraph);
        {
            let s = RocksDbStorage::open(dir.path()).unwrap();
            let mut w = s.start_transaction().unwrap();
            w.insert(q);
            w.commit().unwrap();
            s.flush().unwrap();
        }
        rejected(open_rw(dir.path(), 1, policy()), "vault rw on plain");
        rejected(open_ro(dir.path(), 1), "vault ro on plain");
        let s = RocksDbStorage::open(dir.path()).unwrap();
        assert!(s.snapshot().contains(&EncodedQuad::from(q)).unwrap());
        assert!(s.db.column_family(VAULT_META_CF).is_err());
    }

    #[test]
    fn vault_open_of_an_empty_plain_store_is_refused() {
        let dir = TempDir::new().unwrap();
        drop(RocksDbStorage::open(dir.path()).unwrap());
        rejected(open_rw(dir.path(), 1, policy()), "vault rw on empty plain");
    }

    #[test]
    fn read_only_vault_open_never_creates_a_store() {
        let dir = TempDir::new().unwrap();
        rejected(open_ro(dir.path(), 1), "ro on empty dir");
        // and nothing was created behind our back: a read-write plain open starts clean
        let s = RocksDbStorage::open(dir.path()).unwrap();
        assert!(s.db.column_family(VAULT_META_CF).is_err());
    }

    // ---- policy mismatch ----

    #[test]
    fn policy_mismatch_on_reopen_is_refused_for_every_field() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        let base = policy();
        let variants = [
            (
                "graphs",
                VaultPolicy {
                    graphs: set(&["http://other/"]),
                    ..base.clone()
                },
            ),
            (
                "graphs superset",
                VaultPolicy {
                    graphs: set(&[SECRET_GRAPH, "http://more/"]),
                    ..base.clone()
                },
            ),
            (
                "graphs empty",
                VaultPolicy {
                    graphs: BTreeSet::new(),
                    ..base.clone()
                },
            ),
            (
                "prefixes",
                VaultPolicy {
                    graph_prefixes: set(&["http://secret.example/q/"]),
                    ..base.clone()
                },
            ),
            (
                "default graph",
                VaultPolicy {
                    default_graph: true,
                    ..base.clone()
                },
            ),
            (
                "blank node graphs",
                VaultPolicy {
                    blank_node_graphs: false,
                    ..base.clone()
                },
            ),
            ("empty policy", VaultPolicy::default()),
        ];
        for (name, p) in variants {
            let e = rejected(open_rw(dir.path(), 1, p), name);
            assert!(e.to_string().contains("policy"), "{name}: {e}");
        }
        // the stored policy was not modified by the failed attempts
        let s = open_rw(dir.path(), 1, policy()).unwrap();
        assert_eq!(s.vault_policy(), Some(&policy()));
    }

    #[test]
    fn policy_order_of_construction_does_not_matter() {
        let dir = TempDir::new().unwrap();
        let a = VaultPolicy {
            graphs: set(&["http://a/", "http://b/"]),
            ..VaultPolicy::default()
        };
        drop(open_rw(dir.path(), 1, a).unwrap());
        let b = VaultPolicy {
            graphs: set(&["http://b/", "http://a/"]),
            ..VaultPolicy::default()
        };
        assert!(open_rw(dir.path(), 1, b).is_ok());
    }

    // ---- missing / corrupt vault_meta ----

    #[test]
    fn missing_vault_meta_record_is_refused_not_recreated() {
        for name in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| meta_remove(db, name));
            assert_refused(
                dir.path(),
                &format!("missing {}", String::from_utf8_lossy(name)),
            );
        }
    }

    #[test]
    fn entirely_empty_vault_meta_on_an_initialised_store_is_refused() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
        });
        let e = rejected(open_rw(dir.path(), 1, policy()), "empty meta");
        // and a second attempt still refuses: no data key was generated
        rejected(open_rw(dir.path(), 1, policy()), "empty meta, again");
        drop(e);
        tamper(dir.path(), |db| {
            assert_eq!(meta_get(db, META_K_ID_KEY), None)
        });
    }

    #[test]
    fn unknown_format_record_is_refused() {
        for bad in [
            &b""[..],
            b"format=2\nid_alg=hmac-sha256-128\nrecord=1\npad=32\n",
            b"format=1\nid_alg=blake3-128\nrecord=1\npad=32\n",
            b"format=1\nid_alg=hmac-sha256-128\nrecord=1\npad=32\nextra=1\n",
        ] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| meta_put(db, META_FORMAT_KEY, bad));
            assert_refused(dir.path(), "bad format");
        }
    }

    #[test]
    fn data_key_of_the_wrong_length_is_refused() {
        for len in [0, 1, 31, 33, 64] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| meta_put(db, META_K_ID_KEY, &vec![9; len]));
            assert_refused(dir.path(), &format!("k_id of {len} bytes"));
        }
    }

    #[test]
    fn corrupt_policy_record_is_refused() {
        let good = policy().to_canonical_bytes();
        let mut reserved = good.clone();
        reserved[1] |= 0x80;
        let mut trailing = good.clone();
        trailing.push(0);
        for bad in [
            vec![],
            vec![0xff; 8],
            good[..good.len() - 1].to_vec(),
            reserved,
            trailing,
        ] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| meta_put(db, META_POLICY_KEY, &bad));
            assert_refused(dir.path(), "corrupt policy");
        }
    }

    #[test]
    fn well_formed_but_different_stored_policy_is_a_mismatch_not_silently_adopted() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        let other = VaultPolicy {
            default_graph: true,
            ..policy()
        };
        tamper(dir.path(), |db| {
            meta_put(db, META_POLICY_KEY, &other.to_canonical_bytes());
        });
        // the caller's policy (the original) no longer matches what is stored
        let e = rejected(open_rw(dir.path(), 1, policy()), "swapped policy");
        assert!(e.to_string().contains("policy"), "{e}");
    }

    #[test]
    fn unknown_extra_meta_record_is_refused() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| meta_put(db, b"surprise", b"1"));
        assert_refused(dir.path(), "extra meta record");
    }

    #[test]
    fn meta_record_moved_under_another_name_is_refused() {
        // sealed values are bound to their key: swap policy and format contents
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            let p = meta_get(db, META_POLICY_KEY).unwrap();
            let f = meta_get(db, META_FORMAT_KEY).unwrap();
            meta_put(db, META_POLICY_KEY, &f);
            meta_put(db, META_FORMAT_KEY, &p);
        });
        assert_refused(dir.path(), "swapped meta contents");
    }

    // ---- format version / fresh-store detection ----

    #[test]
    fn vault_store_below_the_latest_version_is_not_migrated() {
        for v in [0_u64, 1] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| version_put(db, &v.to_be_bytes()));
            assert_refused(dir.path(), &format!("version {v}"));
            tamper(dir.path(), |db| {
                let cf = db.column_family(DEFAULT_CF).unwrap();
                assert_eq!(
                    db.get(&cf, b"oxversion").unwrap().unwrap().as_ref(),
                    v.to_be_bytes(),
                    "a refused open must not rewrite the version"
                );
            });
        }
    }

    #[test]
    fn vault_store_with_a_too_recent_or_malformed_version_is_refused() {
        for v in [
            (LATEST_STORAGE_VERSION + 1).to_be_bytes().to_vec(),
            vec![1, 2, 3],
            vec![],
        ] {
            let dir = TempDir::new().unwrap();
            drop(create(dir.path()));
            tamper(dir.path(), |db| version_put(db, &v));
            assert_refused(dir.path(), "bad version");
        }
    }

    #[test]
    fn meta_without_a_version_is_refused() {
        // creation writes meta and version atomically, so this state is tampering
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), version_remove);
        assert_refused(dir.path(), "meta but no version");
    }

    #[test]
    fn no_version_but_data_in_a_vault_column_family_is_not_treated_as_fresh() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            version_remove(db);
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
            let cf = db.column_family("vault_spog").unwrap();
            db.insert(&cf, &[7; 64], b"").unwrap();
        });
        assert_refused(dir.path(), "leftover vault index data");
    }

    #[test]
    fn no_version_but_data_in_vault_terms_is_not_treated_as_fresh() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            version_remove(db);
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
            let cf = db.column_family(VAULT_TERMS_CF).unwrap();
            db.insert(&cf, &[7; 16], &[0; 32]).unwrap();
        });
        assert_refused(dir.path(), "leftover vault_terms data");
    }

    #[test]
    fn fully_wiped_initialised_vault_db_is_treated_as_fresh_only_when_everything_is_empty() {
        // version and meta gone, nothing else: indistinguishable from a new
        // directory, so creation is allowed and writes a consistent state.
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            version_remove(db);
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
        });
        let s = open_rw(dir.path(), 1, policy()).unwrap();
        assert_eq!(s.vault_policy(), Some(&policy()));
        drop(s);
        assert!(open_ro(dir.path(), 1).is_ok());
    }

    #[test]
    fn no_version_but_an_entry_in_the_default_column_family_is_not_fresh() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            version_remove(db);
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
            let cf = db.column_family(DEFAULT_CF).unwrap();
            db.insert(&cf, &[1; 40], b"").unwrap();
        });
        assert_refused(dir.path(), "leftover default column family data");
    }

    #[test]
    fn creation_writes_meta_and_version_in_one_commit() {
        // load_or_create_vault_state runs before `setup`, which would otherwise
        // write the version itself: after it alone the version must be there.
        let dir = TempDir::new().unwrap();
        let db = Db::open_read_write_with_vault(
            dir.path(),
            RocksDbStorage::column_families_with_vault(),
            RocksDbStorageOptions::default().into(),
            VaultOptions {
                key: key(1),
                vault_column_families: vec![VAULT_TERMS_CF, VAULT_META_CF],
            },
        )
        .unwrap();
        RocksDbStorage::load_or_create_vault_state(&db, Some(&policy())).unwrap();
        let default = db.column_family(DEFAULT_CF).unwrap();
        assert!(db.get(&default, b"oxversion").unwrap().is_some());
        let meta = db.column_family(VAULT_META_CF).unwrap();
        assert_eq!(db.snapshot().len(&meta).unwrap(), 3);
    }

    #[test]
    fn read_only_open_of_an_empty_vault_store_is_refused_and_creates_nothing() {
        let dir = TempDir::new().unwrap();
        drop(create(dir.path()));
        tamper(dir.path(), |db| {
            version_remove(db);
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
        });
        rejected(open_ro(dir.path(), 1), "ro on empty vault store");
        tamper(dir.path(), |db| {
            assert_eq!(meta_get(db, META_K_ID_KEY), None)
        });
    }

    #[test]
    fn existing_store_with_plain_data_but_no_meta_is_refused() {
        // a vault DB whose meta vanished while quads exist must not be re-keyed
        let dir = TempDir::new().unwrap();
        let ex = NamedNodeRef::new_unchecked("http://example.com/1");
        {
            let s = create(dir.path());
            let mut w = s.start_transaction().unwrap();
            w.insert(QuadRef::new(ex, ex, ex, GraphNameRef::DefaultGraph));
            w.commit().unwrap();
            s.flush().unwrap();
        }
        tamper(dir.path(), |db| {
            for n in [META_FORMAT_KEY, META_K_ID_KEY, META_POLICY_KEY] {
                meta_remove(db, n);
            }
        });
        assert_refused(dir.path(), "plain data but no meta");
    }
}

#[cfg(test)]
#[cfg(feature = "vault")]
#[expect(clippy::needless_for_each, clippy::assertions_on_result_states)]
mod vault_write_tests {
    use super::*;
    use crate::io::RdfFormat;
    use crate::model::{BlankNodeRef, GraphName, Literal, NamedNode, NamedNodeRef, Term};
    use crate::sparql::SparqlEvaluator;
    use crate::storage::Storage;
    use crate::storage::vault::{VaultId, decode_record};
    use crate::store::Store;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    const SECRET: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("http://s.example/g");
    const PUBLIC: NamedNodeRef<'_> = NamedNodeRef::new_unchecked("http://p.example/g");
    const PLAIN_CFS: [&str; 11] = [
        ID2STR_CF, SPOG_CF, POSG_CF, OSPG_CF, GSPO_CF, GPOS_CF, GOSP_CF, DSPO_CF, DPOS_CF, DOSP_CF,
        GRAPHS_CF,
    ];
    const MARKER: i64 = 0x5EC2_E7A1_B2C3_D4E5;

    type Entries = Vec<(Vec<u8>, Vec<u8>)>;

    fn create(dir: &TempDir, default_graph: bool, blank_node_graphs: bool) -> RocksDbStorage {
        RocksDbStorage::open_with_vault(
            dir.path(),
            RocksDbStorageOptions::default(),
            VaultKey::new([1; 32]),
            &VaultPolicy {
                graphs: BTreeSet::from([SECRET.as_str().to_owned()]),
                graph_prefixes: BTreeSet::from(["http://s.example/p/".to_owned()]),
                default_graph,
                blank_node_graphs,
            },
        )
        .unwrap()
    }

    /// A quad with short (inlined) terms, a long one and a numeric.
    fn quads(graph: impl Into<GraphName>) -> Vec<Quad> {
        let graph = graph.into();
        let s = NamedNode::new_unchecked("urn:zq-subj");
        [
            Term::from(Literal::new_simple_literal("zq-short")),
            Literal::new_simple_literal("zq-a-long-literal-over-sixteen-bytes").into(),
            Literal::from(MARKER).into(),
        ]
        .into_iter()
        .map(|o| {
            Quad::new(
                s.clone(),
                NamedNode::new_unchecked("urn:zq-pred"),
                o,
                graph.clone(),
            )
        })
        .collect()
    }

    /// Runs `write` through both kinds of transaction, on a store each.
    fn both(
        policy: (bool, bool),
        write: impl Fn(&mut dyn Writer),
        check: impl Fn(&RocksDbStorage),
    ) {
        for readable in [false, true] {
            let dir = TempDir::new().unwrap();
            let storage = create(&dir, policy.0, policy.1);
            if readable {
                let mut t = storage.start_readable_transaction().unwrap();
                write(&mut t);
                t.commit().unwrap();
            } else {
                let mut t = storage.start_transaction().unwrap();
                write(&mut t);
                t.commit().unwrap();
            }
            check(&storage);
        }
    }

    trait Writer {
        fn add(&mut self, quad: &Quad);
        fn delete(&mut self, quad: &Quad);
        fn declare_graph(&mut self, graph: NamedNodeRef<'_>);
    }

    macro_rules! writer {
        ($t:ident) => {
            impl Writer for $t<'_> {
                fn add(&mut self, quad: &Quad) {
                    $t::insert(self, quad.as_ref())
                }
                fn delete(&mut self, quad: &Quad) {
                    $t::remove(self, quad.as_ref())
                }
                fn declare_graph(&mut self, graph: NamedNodeRef<'_>) {
                    $t::insert_named_graph(self, graph.into())
                }
            }
        };
    }
    writer!(RocksDbStorageTransaction);
    writer!(RocksDbStorageReadableTransaction);

    fn entries(storage: &RocksDbStorage, cf: &'static str) -> Entries {
        let cf = storage.db.column_family(cf).unwrap();
        let reader = storage.db.snapshot();
        let mut iter = reader.iter(&cf);
        let mut out = Vec::new();
        while let Some(key) = iter.key() {
            let key = key.to_vec();
            let value = reader.get(&cf, &key).unwrap().unwrap().as_ref().to_vec();
            out.push((key, value));
            iter.next();
        }
        iter.status().unwrap();
        out
    }

    fn keys(storage: &RocksDbStorage, cf: &'static str) -> BTreeSet<Vec<u8>> {
        entries(storage, cf).into_iter().map(|(k, _)| k).collect()
    }

    fn assert_empty(storage: &RocksDbStorage, cfs: &[&'static str], what: &str) {
        for cf in cfs {
            assert!(entries(storage, cf).is_empty(), "{what}: {cf} is not empty");
        }
    }

    fn assert_no_vault_data(storage: &RocksDbStorage, what: &str) {
        assert_empty(storage, &VAULT_PLAIN_CFS, what);
        assert_empty(storage, &[VAULT_TERMS_CF], what);
    }

    fn ids(storage: &RocksDbStorage, quad: &Quad) -> [Vec<u8>; 4] {
        let hasher = storage.vault_hasher().unwrap();
        let quad = EncodedQuad::from(quad.as_ref());
        [
            &quad.subject,
            &quad.predicate,
            &quad.object,
            &quad.graph_name,
        ]
        .map(|t| hasher.id(t).0.to_vec())
    }

    fn contains(entries: &Entries, needle: &[u8]) -> bool {
        entries
            .iter()
            .flat_map(|(k, v)| [k, v])
            .any(|b| b.windows(needle.len()).any(|w| w == needle))
    }

    /// Every form in which the terms of [`quads`] could show up.
    fn needles() -> Vec<Vec<u8>> {
        let mut needles = [
            "zq-subj",
            "zq-pred",
            "zq-short",
            "zq-a-long-literal",
            "s.example",
        ]
        .map(|s| s.as_bytes().to_vec())
        .to_vec();
        needles.push(MARKER.to_be_bytes().to_vec());
        // The unkeyed hash of a long term confirms a guess
        needles.push(
            StrHash::new("zq-a-long-literal-over-sixteen-bytes")
                .to_be_bytes()
                .to_vec(),
        );
        needles
    }

    fn files_contain(dir: &Path, needle: &[u8]) -> bool {
        std::fs::read_dir(dir).unwrap().any(|e| {
            let path = e.unwrap().path();
            if path.is_dir() {
                files_contain(&path, needle)
            } else {
                std::fs::read(&path)
                    .unwrap()
                    .windows(needle.len())
                    .any(|w| w == needle)
            }
        })
    }

    /// A store with quads in the plain graph [`PUBLIC`] and in `graph`, vaulted.
    fn store_with(dir: &TempDir, graph: GraphName) -> Store {
        let storage = create(dir, graph.is_default_graph(), false);
        let mut t = storage.start_transaction().unwrap();
        for quad in quads(PUBLIC).into_iter().chain(quads(graph)) {
            t.insert(quad.as_ref());
        }
        t.commit().unwrap();
        Store::from_storage(Storage::from_rocksdb(storage))
    }

    fn update(store: &Store, update: &str) -> Result<(), String> {
        SparqlEvaluator::new()
            .parse_update(update)
            .map_err(|e| e.to_string())?
            .on_store(store)
            .execute()
            .map_err(|e| e.to_string())
    }

    fn count(store: &Store, graph: GraphNameRef<'_>) -> usize {
        store
            .quads_for_pattern(None, None, None, Some(graph))
            .map(Result::unwrap)
            .count()
    }

    #[test]
    fn updates_reading_vaulted_quads_fail_and_change_nothing() {
        let s = "<http://s.example/g>";
        let p = "<http://p.example/g>";
        for (graph, updates) in [
            (
                GraphName::from(SECRET),
                vec![
                    format!("COPY {s} TO {p}"),
                    format!("COPY SILENT {s} TO {p}"),
                    format!("MOVE {s} TO {p}"),
                    format!("ADD {s} TO {p}"),
                    format!("DELETE WHERE {{ GRAPH {s} {{ ?s ?p ?o }} }}"),
                    format!("WITH {s} DELETE {{ ?s ?p ?o }} WHERE {{ ?s ?p ?o }}"),
                    "DELETE WHERE { GRAPH ?g { ?s ?p ?o } }".to_owned(),
                ],
            ),
            (
                GraphName::DefaultGraph,
                vec![
                    format!("COPY DEFAULT TO {p}"),
                    "DELETE WHERE { ?s ?p ?o }".to_owned(),
                ],
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let store = store_with(&dir, graph);
            for u in updates {
                assert!(update(&store, &u).is_err(), "{u}");
                assert_eq!(count(&store, PUBLIC.into()), 3, "{u}");
            }
            // What does not read the vault still works
            update(
                &store,
                &format!("DELETE WHERE {{ GRAPH {p} {{ ?s ?p ?o }} }}"),
            )
            .unwrap();
            assert_eq!(count(&store, PUBLIC.into()), 0);
        }
    }

    #[test]
    fn reads_that_would_miss_vaulted_quads_fail() {
        for graph in [GraphName::from(SECRET), GraphName::DefaultGraph] {
            let dir = TempDir::new().unwrap();
            let store = store_with(&dir, graph.clone());
            let quad = quads(graph.clone()).remove(0);
            assert!(store.len().is_err());
            assert!(!store.is_empty().unwrap());
            assert!(store.contains(&quad).is_err());
            assert!(store.iter().next().unwrap().is_err());
            assert!(
                store
                    .quads_for_pattern(None, None, None, Some(graph.as_ref()))
                    .next()
                    .unwrap()
                    .is_err()
            );
            assert!(store.dump_to_writer(RdfFormat::NQuads, Vec::new()).is_err());
            if !graph.is_default_graph() {
                assert!(store.named_graphs().next().unwrap().is_err());
            }
            assert_eq!(count(&store, PUBLIC.into()), 3);
        }
    }

    #[test]
    fn a_vaulted_named_graph_exists_and_cannot_be_dropped_yet() {
        let dir = TempDir::new().unwrap();
        let storage = create(&dir, false, false);
        let secret = EncodedTerm::from(SECRET);
        assert!(!storage.snapshot().contains_named_graph(&secret).unwrap());
        let mut t = storage.start_transaction().unwrap();
        t.insert(quads(SECRET)[0].as_ref());
        t.commit().unwrap();
        // DROP and CLEAR do nothing when the graph does not exist: it has to be
        // found, so that the removal is refused instead
        assert!(storage.snapshot().contains_named_graph(&secret).unwrap());
        let mut t = storage.start_readable_transaction().unwrap();
        assert!(t.reader().contains_named_graph(&secret).unwrap());
        assert!(t.remove_named_graph(SECRET.into()).is_err());
        assert!(t.clear_graph(SECRET.into()).is_err());
    }

    #[test]
    fn vaulted_quads_only_reach_the_vault() {
        let vaulted: [(GraphName, (bool, bool)); 4] = [
            (SECRET.into(), (false, false)),
            (
                NamedNodeRef::new_unchecked("http://s.example/p/1").into(),
                (false, false),
            ),
            (GraphName::DefaultGraph, (true, false)),
            (BlankNodeRef::new_unchecked("g").into(), (false, true)),
        ];
        for (graph, policy) in vaulted {
            both(
                policy,
                |t| quads(graph.clone()).iter().for_each(|q| t.add(q)),
                |s| {
                    assert_empty(s, &PLAIN_CFS, &graph.to_string());
                    let is_default = graph.is_default_graph();
                    for cf in VAULT_PLAIN_CFS {
                        let expected = match cf {
                            "vault_graphs" => usize::from(!is_default),
                            "vault_dspo" | "vault_dpos" | "vault_dosp" => {
                                if is_default {
                                    3
                                } else {
                                    0
                                }
                            }
                            _ => {
                                if is_default {
                                    0
                                } else {
                                    3
                                }
                            }
                        };
                        assert_eq!(entries(s, cf).len(), expected, "{cf} for {graph}");
                    }
                },
            );
        }
    }

    #[test]
    fn plain_quads_never_reach_the_vault() {
        for graph in [
            GraphName::from(PUBLIC),
            GraphName::DefaultGraph,
            BlankNodeRef::new_unchecked("g").into(),
        ] {
            both(
                (false, false),
                |t| quads(graph.clone()).iter().for_each(|q| t.add(q)),
                |s| {
                    assert_no_vault_data(s, &graph.to_string());
                    assert_eq!(s.snapshot().len().unwrap(), 3);
                },
            );
        }
    }

    #[test]
    fn index_keys_are_keyed_ids_in_index_order() {
        let named = quads(SECRET).remove(0);
        let default = quads(GraphName::DefaultGraph).remove(0);
        both(
            (true, false),
            |t| {
                t.add(&named);
                t.add(&default);
            },
            |s| {
                for (quad, cfs) in [
                    (&named, &VAULT_PLAIN_CFS[1..7]),
                    (&default, &VAULT_PLAIN_CFS[7..]),
                ] {
                    let ids = ids(s, quad);
                    for cf in cfs {
                        let order = cf.strip_prefix("vault_").unwrap();
                        let order = order.strip_prefix('d').unwrap_or(order);
                        let key = order
                            .chars()
                            .flat_map(|c| ids["spog".find(c).unwrap()].clone())
                            .collect::<Vec<_>>();
                        let key = s.vault_hasher().unwrap().entry_key(cf, &key);
                        assert_eq!(entries(s, cf), [(key, Vec::new())], "{cf}");
                    }
                }
                let [.., g] = ids(s, &named);
                let g = s.vault_hasher().unwrap().entry_key("vault_graphs", &g);
                assert_eq!(entries(s, "vault_graphs"), [(g, Vec::new())]);
            },
        );
    }

    #[test]
    fn every_term_of_a_vaulted_quad_has_a_record() {
        both(
            (false, false),
            |t| quads(SECRET).iter().for_each(|q| t.add(q)),
            |s| {
                let mut expected = BTreeSet::new();
                for quad in quads(SECRET) {
                    expected.extend(ids(s, &quad));
                }
                let mut terms = Vec::new();
                for (key, record) in entries(s, VAULT_TERMS_CF) {
                    assert!(expected.remove(&key), "unexpected record");
                    let key = VaultId(key.try_into().unwrap());
                    terms.push(
                        decode_record(s.vault_hasher().unwrap(), &key, &record)
                            .unwrap()
                            .term,
                    );
                }
                assert!(expected.is_empty(), "missing records");
                assert!(terms.contains(&EncodedTerm::from(SECRET)));
            },
        );
    }

    #[test]
    fn named_graph_declarations_are_routed() {
        both(
            (false, false),
            |t| {
                t.declare_graph(SECRET);
                t.declare_graph(PUBLIC);
            },
            |s| {
                let id = s.vault_hasher().unwrap().id(&SECRET.into());
                assert_eq!(
                    keys(s, "vault_graphs"),
                    BTreeSet::from([s.vault_hasher().unwrap().entry_key("vault_graphs", &id.0)])
                );
                assert_eq!(keys(s, VAULT_TERMS_CF), BTreeSet::from([id.0.to_vec()]));
                assert_eq!(
                    keys(s, GRAPHS_CF),
                    BTreeSet::from([encode_term(&PUBLIC.into())])
                );
            },
        );
    }

    #[test]
    fn removals_only_touch_the_side_of_their_graph() {
        for (removed, kept) in [(SECRET, PUBLIC), (PUBLIC, SECRET)] {
            both(
                (false, false),
                |t| {
                    for quad in quads(removed).iter().chain(&quads(kept)) {
                        t.add(quad);
                    }
                    quads(removed).iter().for_each(|q| t.delete(q));
                },
                |s| {
                    let (vault, plain) = if removed == SECRET { (0, 3) } else { (3, 0) };
                    for cf in &VAULT_PLAIN_CFS[1..7] {
                        assert_eq!(entries(s, cf).len(), vault, "{cf} without {removed}");
                    }
                    for cf in &PLAIN_CFS[1..7] {
                        assert_eq!(entries(s, cf).len(), plain, "{cf} without {removed}");
                    }
                },
            );
        }
    }

    #[test]
    fn vaulted_default_graph_quads_can_be_removed() {
        both(
            (true, false),
            |t| {
                let quads = quads(GraphName::DefaultGraph);
                quads.iter().for_each(|q| t.add(q));
                quads.iter().for_each(|q| t.delete(q));
            },
            |s| assert_empty(s, &VAULT_PLAIN_CFS, "after removal"),
        );
    }

    #[test]
    fn no_term_of_a_vaulted_graph_leaks_with_a_positive_control() {
        for (graph, leaks) in [(SECRET, false), (PUBLIC, true)] {
            let dir = TempDir::new().unwrap();
            let storage = create(&dir, false, false);
            let mut t = storage.start_transaction().unwrap();
            quads(graph).iter().for_each(|q| t.insert(q.as_ref()));
            t.commit().unwrap();

            // What an attacker without the key can decode: every plain column
            // family, whatever the block compression.
            let readable = PLAIN_CFS
                .into_iter()
                .chain(VAULT_PLAIN_CFS)
                .chain([DEFAULT_CF])
                .flat_map(|cf| entries(&storage, cf))
                .collect::<Entries>();
            for needle in needles() {
                if !leaks || needle != b"s.example" {
                    assert_eq!(
                        contains(&readable, &needle),
                        leaks,
                        "{graph}: {:?}",
                        String::from_utf8_lossy(&needle)
                    );
                }
            }
            drop(storage);
            // Raw files, journal included
            for needle in ["zq-a-long-literal", "zq-short", "zq-subj"] {
                assert_eq!(
                    files_contain(dir.path(), needle.as_bytes()),
                    leaks,
                    "{graph}: {needle} in the files"
                );
            }
        }
    }

    // Until their phase lands, the other write paths must refuse vaulted graphs
    // instead of writing them in plain or silently doing nothing.

    #[test]
    fn bulk_loader_refuses_vaulted_graphs() {
        let dir = TempDir::new().unwrap();
        let storage = create(&dir, false, false);
        let mut loader = storage.bulk_loader();
        loader.load_batch(quads(PUBLIC), 1).unwrap();
        loader.commit().unwrap();
        assert_eq!(storage.snapshot().len().unwrap(), 3);

        let mut loader = storage.bulk_loader();
        loader.load_batch(quads(SECRET), 1).unwrap();
        assert!(loader.commit().is_err());
        assert_no_vault_data(&storage, "after a refused bulk load");
        assert_eq!(storage.snapshot().len().unwrap(), 3);
    }

    #[test]
    fn readable_transaction_refuses_to_clear_what_it_cannot_read() {
        let dir = TempDir::new().unwrap();
        let storage = create(&dir, false, false);
        let mut t = storage.start_readable_transaction().unwrap();
        for quad in quads(PUBLIC) {
            t.insert(quad.as_ref());
        }
        t.clear_graph(PUBLIC.into()).unwrap();
        t.remove_named_graph(PUBLIC.into()).unwrap();
        assert!(t.clear_graph(SECRET.into()).is_err());
        assert!(t.remove_named_graph(SECRET.into()).is_err());
        assert!(t.clear_all_named_graphs().is_err());
        assert!(t.remove_all_named_graphs().is_err());
        assert!(t.clear_all_graphs().is_err());
        assert!(t.clear().is_err());
    }

    #[test]
    fn clearing_reaches_the_highest_vault_ids() {
        let dir = TempDir::new().unwrap();
        let storage = create(&dir, true, false);
        let mut t = storage.start_transaction().unwrap();
        for cf in VAULT_PLAIN_CFS {
            let cf = storage.db.column_family(cf).unwrap();
            t.transaction.insert_empty(&cf, &[u8::MAX; 80]);
        }
        t.commit().unwrap();
        let mut t = storage.start_transaction().unwrap();
        t.clear();
        t.commit().unwrap();
        assert_empty(&storage, &VAULT_PLAIN_CFS, "after clear");
    }

    #[test]
    fn write_only_transaction_clears_both_sides() {
        let dir = TempDir::new().unwrap();
        let storage = create(&dir, true, false);
        let fill = || {
            let mut t = storage.start_transaction().unwrap();
            for graph in [SECRET.into(), PUBLIC.into(), GraphName::DefaultGraph] {
                quads(graph).iter().for_each(|q| t.insert(q.as_ref()));
            }
            t.commit().unwrap();
        };
        let counts = || {
            [
                "vault_spog",
                "vault_dspo",
                "vault_graphs",
                SPOG_CF,
                GRAPHS_CF,
            ]
            .map(|cf| entries(&storage, cf).len())
        };
        fill();
        assert_eq!(counts(), [3, 3, 1, 3, 1]);
        let mut t = storage.start_transaction().unwrap();
        t.clear_default_graph();
        t.commit().unwrap();
        assert_eq!(counts(), [3, 0, 1, 3, 1]);
        fill();
        let mut t = storage.start_transaction().unwrap();
        t.clear_all_named_graphs();
        t.commit().unwrap();
        assert_eq!(counts(), [0, 3, 1, 0, 1]);
        fill();
        let mut t = storage.start_transaction().unwrap();
        t.clear();
        t.commit().unwrap();
        assert_no_vault_data(&storage, "after clear");
        assert_empty(&storage, &PLAIN_CFS[1..], "after clear");
    }
}
