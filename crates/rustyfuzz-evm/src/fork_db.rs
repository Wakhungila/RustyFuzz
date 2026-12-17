use crate::rpc_url::{resolve_rpc_url, test_loopback_allowed};
use parking_lot::Mutex;
use revm::database::CacheDB;
use revm::database_interface::{DBErrorMarker, DatabaseRef};
use revm::primitives::{keccak256, Address, StorageKey, StorageValue, B256, U256};
use revm::state::{AccountInfo, Bytecode};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const DEFAULT_FORK_RPC_TIMEOUT_SECS: u64 = 3;
const DEFAULT_FORK_RPC_RETRIES: usize = 1;
const DEFAULT_THREAD_RPC_BUDGET: usize = 16;
const RPC_BUDGET_EXHAUSTED: &str = "fork RPC budget exhausted";
const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

thread_local! {
    static THREAD_RPC_BUDGET: RefCell<Option<usize>> = const { RefCell::new(None) };
}

pub type EvmCacheDb = CacheDB<ForkDb>;

/// Provenance recorded with every persisted fork-cache snapshot (Gate 4).
///
/// Freshness / invalidation rules:
/// 1. A snapshot is valid only for the exact `block_number` it was fetched at
///    (or `block_tag == "latest"` if unnumbered).
/// 2. If `block_hash` was recorded, re-fetching that block must yield the same
///    hash; a mismatch means a reorg and invalidates the cache.
/// 3. Snapshots with `fetched_at_unix` older than the campaign max-age (when
///    configured) are stale for mutable tags (`latest`/`safe`/`finalized`);
///    historically pinned block numbers do not expire by wall-clock time.
/// 4. Missing provenance on an online snapshot is treated as unknown, not as
///    fresh: callers must either re-probe or refuse under fail-closed rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
// Checkpoints use positional postcard encoding: optional fields must never be
// skipped during serialization, or subsequent fields become misaligned.
pub struct ForkCacheProvenance {
    /// Sanitized provider identity (`scheme://host[:port]`), never credentials.
    #[serde(default)]
    pub provider_sanitized: String,
    /// Chain id when known from `eth_chainId`.
    #[serde(default)]
    pub chain_id: Option<u64>,
    /// Numeric fork block when the tag was a quantity; `None` for `latest`.
    #[serde(default)]
    pub block_number: Option<u64>,
    /// Block hash at fetch time (reorg detection).
    #[serde(default)]
    pub block_hash: Option<String>,
    /// Unix seconds when the snapshot was first populated from RPC.
    #[serde(default)]
    pub fetched_at_unix: Option<u64>,
    /// Opaque cache identity (stable hash of provider+block+chain).
    #[serde(default)]
    pub cache_id: Option<String>,
}

/// Why a fork-cache snapshot is unusable under Gate 4 consistency rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheStaleReason {
    BlockNumberMismatch { expected: u64, found: Option<u64> },
    BlockHashMismatch { expected: String, found: String },
    AgeExceeded { age_secs: u64, max_age_secs: u64 },
    MissingProvenance,
    TagNotPinned,
}

impl fmt::Display for CacheStaleReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BlockNumberMismatch { expected, found } => {
                write!(
                    f,
                    "fork cache block mismatch: expected {expected}, snapshot has {found:?}"
                )
            }
            Self::BlockHashMismatch { expected, found } => {
                write!(
                    f,
                    "fork cache reorg detected: expected hash {expected}, chain has {found}"
                )
            }
            Self::AgeExceeded {
                age_secs,
                max_age_secs,
            } => {
                write!(f, "fork cache age {age_secs}s exceeds max {max_age_secs}s")
            }
            Self::MissingProvenance => write!(f, "fork cache missing provenance (fail-closed)"),
            Self::TagNotPinned => {
                write!(f, "fork cache tag is not a pinned block number")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkDbCacheSnapshot {
    pub block_tag: String,
    pub accounts: Vec<ForkAccountCacheEntry>,
    pub code_by_hash: Vec<ForkCodeCacheEntry>,
    pub storage: Vec<ForkStorageCacheEntry>,
    pub block_hashes: Vec<ForkBlockHashCacheEntry>,
    /// Gate 4 provenance; optional for legacy snapshots (treated as unknown).
    #[serde(default)]
    pub provenance: ForkCacheProvenance,
    #[serde(default)]
    pub content_digest: String,
}

impl ForkDbCacheSnapshot {
    pub fn calculate_content_digest(&self) -> Result<String, serde_json::Error> {
        let mut snapshot = self.clone();
        snapshot.content_digest.clear();
        let bytes = serde_json::to_vec(&snapshot)?;
        Ok(format!("sha256:{}", hex::encode(Sha256::digest(bytes))))
    }

    pub fn verify_content_digest(&self) -> Result<(), String> {
        if self.content_digest.is_empty() {
            return Err("fork cache is missing its complete snapshot digest".to_string());
        }
        let expected = self
            .calculate_content_digest()
            .map_err(|error| format!("cannot calculate fork cache digest: {error}"))?;
        if self.content_digest != expected {
            return Err("fork cache complete snapshot digest mismatch".to_string());
        }
        Ok(())
    }

    /// Validates this snapshot against a pinned campaign block under fail-closed
    /// rules. `now_unix` and `max_age_secs` apply only when the caller wants a
    /// freshness bound (pass `None` to skip age checks for historical pins).
    pub fn ensure_consistent(
        &self,
        expected_block: Option<u64>,
        observed_block_hash: Option<&str>,
        now_unix: Option<u64>,
        max_age_secs: Option<u64>,
        require_provenance: bool,
    ) -> Result<(), CacheStaleReason> {
        if require_provenance
            && (self.provenance.provider_sanitized.is_empty()
                || self.provenance.chain_id.is_none()
                || self.provenance.block_number.is_none()
                || self
                    .provenance
                    .block_hash
                    .as_deref()
                    .is_none_or(|hash| validate_block_hash(hash).is_err())
                || self.provenance.fetched_at_unix.is_none()
                || self
                    .provenance
                    .cache_id
                    .as_deref()
                    .is_none_or(str::is_empty))
        {
            return Err(CacheStaleReason::MissingProvenance);
        }

        if let Some(expected) = expected_block {
            match self.provenance.block_number {
                Some(found) if found == expected => {}
                Some(found) => {
                    return Err(CacheStaleReason::BlockNumberMismatch {
                        expected,
                        found: Some(found),
                    });
                }
                None => {
                    // Legacy snapshots only carry block_tag.
                    let tag_num = parse_block_tag_number(&self.block_tag);
                    match tag_num {
                        Some(found) if found == expected => {}
                        other => {
                            return Err(CacheStaleReason::BlockNumberMismatch {
                                expected,
                                found: other,
                            });
                        }
                    }
                }
            }
        }

        if let (Some(expected_hash), Some(observed)) =
            (self.provenance.block_hash.as_deref(), observed_block_hash)
        {
            if !expected_hash.eq_ignore_ascii_case(observed) {
                return Err(CacheStaleReason::BlockHashMismatch {
                    expected: expected_hash.to_string(),
                    found: observed.to_string(),
                });
            }
        }

        if let (Some(now), Some(max_age), Some(fetched)) =
            (now_unix, max_age_secs, self.provenance.fetched_at_unix)
        {
            let is_pinned = self.provenance.block_number.is_some()
                || parse_block_tag_number(&self.block_tag).is_some();
            if !is_pinned {
                // Mutable tags (`latest`, etc.) always honor age limits.
                let age = now.saturating_sub(fetched);
                if age > max_age {
                    return Err(CacheStaleReason::AgeExceeded {
                        age_secs: age,
                        max_age_secs: max_age,
                    });
                }
            } else if now < fetched {
                // Clock skew: treat as stale rather than trusting negative age.
                return Err(CacheStaleReason::AgeExceeded {
                    age_secs: 0,
                    max_age_secs: max_age,
                });
            }
        }

        Ok(())
    }
}

/// Parses a `0x`-prefixed quantity.
///
/// Refuses a bare decimal on purpose: "10" is ambiguous between decimal ten and hex ten,
/// and a silently wrong chain id or block number is worse than a parse failure.
fn parse_quantity_u64(text: &str) -> Option<u64> {
    let hex = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn parse_block_tag_number(tag: &str) -> Option<u64> {
    let t = tag.trim();
    if t == "latest" || t == "safe" || t == "finalized" || t == "pending" || t == "earliest" {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    t.parse().ok()
}

/// Classification of live-RPC failures for fail-closed handling (Gate 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RpcFailureKind {
    RateLimited,
    Timeout,
    ArchiveGap,
    Reorg,
    ProviderError,
    BudgetExhausted,
    Decode,
    Offline,
}

impl RpcFailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RateLimited => "rate_limited",
            Self::Timeout => "timeout",
            Self::ArchiveGap => "archive_gap",
            Self::Reorg => "reorg",
            Self::ProviderError => "provider_error",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Decode => "decode",
            Self::Offline => "offline",
        }
    }
}

/// Classifies a fork RPC error message / HTTP status into a failure kind.
pub fn classify_rpc_failure(message: &str, http_status: Option<u16>) -> RpcFailureKind {
    if message.contains(RPC_BUDGET_EXHAUSTED) {
        return RpcFailureKind::BudgetExhausted;
    }
    if let Some(status) = http_status {
        if status == 429 || status == 503 {
            return RpcFailureKind::RateLimited;
        }
        if status == 408 || status == 504 {
            return RpcFailureKind::Timeout;
        }
    }
    let lower = message.to_ascii_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") || lower.contains("deadline") {
        return RpcFailureKind::Timeout;
    }
    if lower.contains("rate limit")
        || lower.contains("429")
        || lower.contains("-32005")
        || lower.contains("too many requests")
    {
        return RpcFailureKind::RateLimited;
    }
    if lower.contains("missing trie node")
        || lower.contains("no state available")
        || lower.contains("header not found")
        || lower.contains("block not found")
        || lower.contains("historical state")
        || lower.contains("pruned")
        || lower.contains("archive")
    {
        return RpcFailureKind::ArchiveGap;
    }
    if lower.contains("reorg") || lower.contains("reorganized") {
        return RpcFailureKind::Reorg;
    }
    if lower.contains("offline fork") {
        return RpcFailureKind::Offline;
    }
    RpcFailureKind::ProviderError
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkAccountCacheEntry {
    pub address: Address,
    pub info: Option<ForkAccountInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkAccountInfo {
    pub balance: U256,
    pub nonce: u64,
    pub code_hash: B256,
    pub code: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkCodeCacheEntry {
    pub code_hash: B256,
    pub code: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkStorageCacheEntry {
    pub address: Address,
    pub slot: StorageKey,
    pub value: StorageValue,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForkBlockHashCacheEntry {
    pub number: u64,
    pub hash: B256,
}

#[derive(Debug)]
pub enum ForkDbError {
    Rpc(String),
    Decode(String),
    /// Classified live-RPC failure (Gate 4 fail-closed path).
    Classified {
        kind: RpcFailureKind,
        message: String,
    },
}

impl ForkDbError {
    pub fn failure_kind(&self) -> RpcFailureKind {
        match self {
            Self::Classified { kind, .. } => *kind,
            Self::Decode(_) => RpcFailureKind::Decode,
            Self::Rpc(message) => classify_rpc_failure(message, None),
        }
    }
}

impl fmt::Display for ForkDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rpc(message) => write!(f, "fork RPC error: {message}"),
            Self::Decode(message) => write!(f, "fork RPC decode error: {message}"),
            Self::Classified { kind, message } => {
                write!(f, "fork RPC error [{}]: {message}", kind.as_str())
            }
        }
    }
}

impl std::error::Error for ForkDbError {}
impl DBErrorMarker for ForkDbError {}

#[derive(Clone)]
pub struct ForkDb {
    inner: Arc<ForkDbInner>,
}

struct CachedRpcClient {
    rpc_url: String,
    options: Option<(Duration, usize)>,
    api_key_fingerprint: u64,
    resolved: String,
    client: reqwest::blocking::Client,
}

struct ForkDbInner {
    rpc_url: Option<String>,
    block_tag: String,
    allow_loopback: bool,
    rpc_options: Option<(Duration, usize)>,
    http_client: Mutex<Option<CachedRpcClient>>,
    provenance: Mutex<ForkCacheProvenance>,
    /// True only for synthetic in-memory databases (`ForkDb::empty`). Captured
    /// offline snapshots stay strict and fail closed on uncaptured state.
    allow_missing_as_empty: std::sync::atomic::AtomicBool,
    accounts: Mutex<HashMap<Address, Option<AccountInfo>>>,
    code_by_hash: Mutex<HashMap<B256, Bytecode>>,
    storage: Mutex<HashMap<(Address, StorageKey), StorageValue>>,
    block_hashes: Mutex<HashMap<u64, B256>>,
}

impl fmt::Debug for ForkDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ForkDb")
            .field(
                "rpc_url",
                &sanitize_rpc_origin(self.inner.rpc_url.as_deref().unwrap_or("")),
            )
            .field("block_tag", &self.inner.block_tag)
            .finish_non_exhaustive()
    }
}

impl Default for ForkDb {
    fn default() -> Self {
        Self::empty()
    }
}

impl ForkDb {
    pub fn empty() -> Self {
        let db = Self::new_offline("latest");
        db.inner
            .allow_missing_as_empty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        db
    }

    /// Allow missing account/storage reads to mean empty/zero. Use only for
    /// synthetic in-memory or explicitly synthetic benchmark state, never for a
    /// captured offline snapshot.
    pub fn allow_missing_offline_state(&self) {
        self.inner
            .allow_missing_as_empty
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn new_for_test(
        rpc_url: impl Into<String>,
        block_number: u64,
        timeout: Duration,
        max_attempts: usize,
    ) -> Self {
        let mut db = Self::new(rpc_url, block_number);
        let inner = Arc::get_mut(&mut db.inner).expect("fresh fork db must be unique");
        inner.allow_loopback = true;
        inner.rpc_options = Some((timeout, max_attempts.max(1)));
        db
    }

    pub fn new(rpc_url: impl Into<String>, block_number: u64) -> Self {
        let rpc_url: String = rpc_url.into();
        let provider_sanitized = sanitize_rpc_origin(&rpc_url);
        let block_tag = to_quantity(block_number);
        let mut provenance = ForkCacheProvenance {
            provider_sanitized,
            block_number: Some(block_number),
            ..ForkCacheProvenance::default()
        };
        provenance.cache_id = Some(compute_cache_id(
            provenance.provider_sanitized.as_str(),
            provenance.chain_id,
            Some(block_number),
        ));
        Self {
            inner: Arc::new(ForkDbInner {
                rpc_url: Some(rpc_url),
                block_tag,
                allow_loopback: test_loopback_allowed(),
                rpc_options: None,
                http_client: Mutex::new(None),
                provenance: Mutex::new(provenance),
                allow_missing_as_empty: std::sync::atomic::AtomicBool::new(false),
                accounts: Mutex::new(HashMap::new()),
                code_by_hash: Mutex::new(HashMap::new()),
                storage: Mutex::new(HashMap::new()),
                block_hashes: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Deep copy with its own backend maps.
    ///
    /// `Clone` shares the Arc'd backend, so absorbing a snapshot's warm accounts into a
    /// clone would write that snapshot's storage into every other snapshot (and the
    /// root). Compaction of a non-root snapshot must detach first.
    pub fn detached_clone(&self) -> Self {
        let i = &self.inner;
        Self {
            inner: Arc::new(ForkDbInner {
                rpc_url: i.rpc_url.clone(),
                block_tag: i.block_tag.clone(),
                allow_loopback: i.allow_loopback,
                rpc_options: i.rpc_options,
                http_client: Mutex::new(None),
                provenance: Mutex::new(i.provenance.lock().clone()),
                allow_missing_as_empty: std::sync::atomic::AtomicBool::new(
                    i.allow_missing_as_empty
                        .load(std::sync::atomic::Ordering::Relaxed),
                ),
                accounts: Mutex::new(i.accounts.lock().clone()),
                code_by_hash: Mutex::new(i.code_by_hash.lock().clone()),
                storage: Mutex::new(i.storage.lock().clone()),
                block_hashes: Mutex::new(i.block_hashes.lock().clone()),
            }),
        }
    }

    /// Absorb a warm-state `CacheDB` account cache into the `ForkDb` backend
    /// (behind the `Arc<Mutex>` inner). After this + clearing the `CacheDB`
    /// cache, per-input `CacheDB::clone()` is cheap (empty cache + Arc-shared
    /// backend) instead of O(cached accounts × storage slots). This is the
    /// throughput fix for warm-fork fuzzing: the warm state lives in the
    /// Arc-shared backend, not the per-clone BTreeMap cache.
    pub fn absorb_warm_accounts<'a, I>(&self, accounts: I)
    where
        I: IntoIterator<Item = (&'a revm::primitives::Address, &'a revm::database::DbAccount)>,
    {
        let mut acct = self.inner.accounts.lock();
        let mut code = self.inner.code_by_hash.lock();
        let mut storage = self.inner.storage.lock();
        for (address, account) in accounts {
            if let Some(code_bytecode) = &account.info.code {
                let hash = code_bytecode.hash_slow();
                code.insert(hash, code_bytecode.clone());
            }
            acct.insert(*address, Some(account.info.clone()));
            for (slot, value) in &account.storage {
                storage.insert((*address, *slot), *value);
            }
        }
    }

    pub fn new_offline(block_tag: impl Into<String>) -> Self {
        let block_tag = block_tag.into();
        let block_number = parse_block_tag_number(&block_tag);
        Self {
            inner: Arc::new(ForkDbInner {
                rpc_url: None,
                block_tag,
                allow_loopback: false,
                rpc_options: None,
                http_client: Mutex::new(None),
                provenance: Mutex::new(ForkCacheProvenance {
                    provider_sanitized: String::new(),
                    block_number,
                    ..ForkCacheProvenance::default()
                }),
                allow_missing_as_empty: std::sync::atomic::AtomicBool::new(false),
                accounts: Mutex::new(HashMap::new()),
                code_by_hash: Mutex::new(HashMap::new()),
                storage: Mutex::new(HashMap::new()),
                block_hashes: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Records chain id / block hash / fetch time on the live snapshot (Gate 4).
    pub fn set_provenance_chain(
        &self,
        chain_id: u64,
        block_hash: Option<String>,
        fetched_at_unix: u64,
    ) {
        let mut provenance = self.inner.provenance.lock();
        provenance.chain_id = Some(chain_id);
        if block_hash.is_some() {
            provenance.block_hash = block_hash;
        }
        if provenance.fetched_at_unix.is_none() {
            provenance.fetched_at_unix = Some(fetched_at_unix);
        }
        provenance.cache_id = Some(compute_cache_id(
            provenance.provider_sanitized.as_str(),
            provenance.chain_id,
            provenance.block_number,
        ));
    }

    pub fn provenance(&self) -> ForkCacheProvenance {
        self.inner.provenance.lock().clone()
    }

    /// Probes `eth_chainId` and requires a valid block hash for provenance.
    pub fn refresh_remote_provenance(&self) -> Result<ForkCacheProvenance, ForkDbError> {
        if self.inner.rpc_url.is_none() {
            return Err(ForkDbError::Rpc(
                "cannot establish remote provenance for an offline fork".to_string(),
            ));
        }
        let chain_hex: String = self.rpc("eth_chainId", json!([]))?;
        let chain_id = hex_to_u64(&chain_hex)?;
        let block: Option<Value> = self.rpc(
            "eth_getBlockByNumber",
            json!([self.inner.block_tag.clone(), false]),
        )?;
        let block = block.ok_or_else(|| ForkDbError::Classified {
            kind: RpcFailureKind::ArchiveGap,
            message: format!(
                "block {} not found (archive gap or reorg)",
                self.inner.block_tag
            ),
        })?;
        let (_, _) = parse_provenance_block(&block, parse_block_tag_number(&self.inner.block_tag))?;
        let block_hash = block
            .get("hash")
            .and_then(Value::as_str)
            .ok_or_else(|| ForkDbError::Decode("block response is missing a hash".to_string()))?;
        let block_hash = Some(block_hash.to_string());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.set_provenance_chain(chain_id, block_hash, now);
        Ok(self.provenance())
    }

    pub fn from_cache_snapshot(snapshot: ForkDbCacheSnapshot) -> Self {
        let db = Self::new_offline(snapshot.block_tag.clone());
        *db.inner.provenance.lock() = snapshot.provenance;

        {
            let mut accounts = db.inner.accounts.lock();
            for entry in snapshot.accounts {
                let info = entry.info.map(ForkAccountInfo::into_account_info);
                accounts.insert(entry.address, info);
            }
        }

        {
            let mut code_by_hash = db.inner.code_by_hash.lock();
            for entry in snapshot.code_by_hash {
                code_by_hash.insert(entry.code_hash, Bytecode::new_raw(entry.code.into()));
            }
        }

        {
            let mut storage = db.inner.storage.lock();
            for entry in snapshot.storage {
                storage.insert((entry.address, entry.slot), entry.value);
            }
        }

        {
            let mut block_hashes = db.inner.block_hashes.lock();
            for entry in snapshot.block_hashes {
                block_hashes.insert(entry.number, entry.hash);
            }
        }

        db
    }

    pub fn cache_snapshot(&self) -> ForkDbCacheSnapshot {
        let mut accounts: Vec<_> = self
            .inner
            .accounts
            .lock()
            .iter()
            .map(|(address, info)| ForkAccountCacheEntry {
                address: *address,
                info: info.as_ref().map(ForkAccountInfo::from_account_info),
            })
            .collect();
        accounts.sort_by_key(|entry| entry.address);

        let mut code_by_hash: Vec<_> = self
            .inner
            .code_by_hash
            .lock()
            .iter()
            .map(|(code_hash, code)| ForkCodeCacheEntry {
                code_hash: *code_hash,
                code: code.original_byte_slice().to_vec(),
            })
            .collect();
        code_by_hash.sort_by_key(|entry| entry.code_hash);

        let mut storage: Vec<_> = self
            .inner
            .storage
            .lock()
            .iter()
            .map(|((address, slot), value)| ForkStorageCacheEntry {
                address: *address,
                slot: *slot,
                value: *value,
            })
            .collect();
        storage.sort_by_key(|entry| (entry.address, entry.slot));

        let mut block_hashes: Vec<_> = self
            .inner
            .block_hashes
            .lock()
            .iter()
            .map(|(number, hash)| ForkBlockHashCacheEntry {
                number: *number,
                hash: *hash,
            })
            .collect();
        block_hashes.sort_by_key(|entry| entry.number);

        // Stamp first populate time so persisted snapshots carry fetch freshness.
        {
            let mut provenance = self.inner.provenance.lock();
            if provenance.fetched_at_unix.is_none() && self.inner.rpc_url.is_some() {
                provenance.fetched_at_unix = Some(
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                );
            }
        }

        let mut snapshot = ForkDbCacheSnapshot {
            block_tag: self.inner.block_tag.clone(),
            accounts,
            code_by_hash,
            storage,
            block_hashes,
            provenance: self.inner.provenance.lock().clone(),
            content_digest: String::new(),
        };
        snapshot.content_digest = snapshot
            .calculate_content_digest()
            .expect("fork cache snapshot serialization must succeed");
        snapshot
    }

    pub fn cache_account(&self, address: Address, info: AccountInfo) {
        if let Some(code) = &info.code {
            self.inner
                .code_by_hash
                .lock()
                .insert(info.code_hash, code.clone());
        }
        self.inner.accounts.lock().insert(address, Some(info));
    }

    pub fn cache_storage(&self, address: Address, slot: StorageKey, value: StorageValue) {
        self.inner.storage.lock().insert((address, slot), value);
    }

    pub fn cache_code(&self, code_hash: B256, code: Bytecode) {
        self.inner.code_by_hash.lock().insert(code_hash, code);
    }

    pub fn cache_block_hash(&self, number: u64, hash: B256) {
        if hash != B256::ZERO {
            self.inner.block_hashes.lock().insert(number, hash);
        }
    }

    /// Reads `eth_chainId` and records it in this database's provenance.
    ///
    /// Exposed because the capture path needs the chain id to produce a replayable
    /// snapshot, and the offline replay path rejects a snapshot without one. Going through
    /// this method rather than a fresh HTTP client keeps URL validation, the SSRF guard and
    /// the API-key handling in one place.
    pub fn fetch_chain_id(&self) -> Result<u64, ForkDbError> {
        let value: String = self.rpc("eth_chainId", json!([]))?;
        let chain_id = parse_quantity_u64(&value)
            .ok_or_else(|| ForkDbError::Rpc("eth_chainId was not a quantity".to_string()))?;
        self.set_provenance_chain_id(chain_id);
        Ok(chain_id)
    }

    /// Records the chain id and recomputes the cache id, keeping them consistent.
    fn set_provenance_chain_id(&self, chain_id: u64) {
        let mut provenance = self.inner.provenance.lock();
        provenance.chain_id = Some(chain_id);
        provenance.cache_id = Some(compute_cache_id(
            provenance.provider_sanitized.as_str(),
            Some(chain_id),
            provenance.block_number,
        ));
    }

    /// Reads the hash of the pinned block, recording it as provenance.
    ///
    /// A snapshot without a block hash is rejected by the offline path, so a capture that
    /// skipped this would produce an unusable artifact.
    pub fn fetch_pinned_block_hash(&self) -> Result<B256, ForkDbError> {
        let block: Value =
            self.rpc("eth_getBlockByNumber", json!([self.inner.block_tag, false]))?;
        let hash = block
            .get("hash")
            .and_then(|value| value.as_str())
            .ok_or_else(|| {
                ForkDbError::Rpc("pinned block has no hash (is it pending?)".to_string())
            })?;
        let hash: B256 = hash
            .parse()
            .map_err(|_| ForkDbError::Rpc("block hash is not 32 bytes".to_string()))?;
        let number = block
            .get("number")
            .and_then(|value| value.as_str())
            .and_then(parse_quantity_u64);
        if let Some(number) = number {
            self.inner
                .provenance
                .lock()
                .block_number
                .get_or_insert(number);
            self.cache_block_hash(number, hash);
        }
        self.inner.provenance.lock().block_hash = Some(format!("{hash:#x}"));
        Ok(hash)
    }

    pub fn with_thread_rpc_budget<T>(budget: Option<usize>, f: impl FnOnce() -> T) -> T {
        struct BudgetGuard(Option<usize>);
        impl Drop for BudgetGuard {
            fn drop(&mut self) {
                let previous = self.0;
                THREAD_RPC_BUDGET.with(|budget| {
                    *budget.borrow_mut() = previous;
                });
            }
        }

        let previous = THREAD_RPC_BUDGET.with(|current| current.replace(budget));
        let _guard = BudgetGuard(previous);
        f()
    }

    fn rpc<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, ForkDbError> {
        let Some(rpc_url) = &self.inner.rpc_url else {
            return Err(ForkDbError::Rpc("offline fork database miss".to_string()));
        };
        let (_, addresses) = resolve_rpc_url(rpc_url, self.inner.allow_loopback)
            .map_err(|error| ForkDbError::Rpc(format!("invalid RPC URL: {error}")))?;
        reserve_thread_rpc_call()?;

        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let (client, options) = self.cached_rpc_client(rpc_url, &addresses)?;
        let response = rpc_on_blocking_thread(client, rpc_url.clone(), request, options)?;
        if let Some(error) = response.get("error") {
            let kind = classify_rpc_failure(&error.to_string(), None);
            return Err(ForkDbError::Classified {
                kind,
                message: safe_rpc_failure_message(kind),
            });
        }

        serde_json::from_value(
            response
                .get("result")
                .cloned()
                .ok_or_else(|| ForkDbError::Decode("missing JSON-RPC result".to_string()))?,
        )
        .map_err(|_| ForkDbError::Decode("invalid JSON-RPC response".to_string()))
    }

    fn cached_rpc_client(
        &self,
        rpc_url: &str,
        addresses: &[std::net::SocketAddr],
    ) -> Result<(reqwest::blocking::Client, Option<(Duration, usize)>), ForkDbError> {
        use std::hash::{Hash, Hasher};
        let options = self.inner.rpc_options;
        let api_key = std::env::var("RUSTYFUZZ_RPC_API_KEY").ok();
        let mut key_hasher = std::collections::hash_map::DefaultHasher::new();
        api_key.hash(&mut key_hasher);
        let api_key_fingerprint = key_hasher.finish();
        let resolved = format!("{addresses:?}");
        {
            let cached = self.inner.http_client.lock();
            if let Some(cached) = cached.as_ref() {
                if cached.rpc_url == rpc_url
                    && cached.options == options
                    && cached.api_key_fingerprint == api_key_fingerprint
                    && cached.resolved == resolved
                {
                    return Ok((cached.client.clone(), options));
                }
            }
        }
        let client = build_rpc_client(rpc_url, addresses, options, api_key.as_deref())?;
        *self.inner.http_client.lock() = Some(CachedRpcClient {
            rpc_url: rpc_url.to_string(),
            options,
            api_key_fingerprint,
            resolved,
            client: client.clone(),
        });
        Ok((client, options))
    }

    /// Sends several JSON-RPC calls in one HTTP request and returns results in
    /// request order. Ids are matched explicitly so a reordered or partial
    /// response fails closed instead of silently attaching values to the wrong
    /// method.
    fn rpc_batch(&self, calls: &[(&str, Value)]) -> Result<Vec<Value>, ForkDbError> {
        let Some(rpc_url) = &self.inner.rpc_url else {
            return Err(ForkDbError::Rpc("offline fork database miss".to_string()));
        };
        let (_, addresses) = resolve_rpc_url(rpc_url, self.inner.allow_loopback)
            .map_err(|error| ForkDbError::Rpc(format!("invalid RPC URL: {error}")))?;
        reserve_thread_rpc_call()?;
        let requests: Vec<Value> = calls
            .iter()
            .enumerate()
            .map(|(index, (method, params))| {
                json!({
                    "jsonrpc": "2.0",
                    "id": index + 1,
                    "method": method,
                    "params": params,
                })
            })
            .collect();
        let (client, options) = self.cached_rpc_client(rpc_url, &addresses)?;
        let response =
            rpc_on_blocking_thread(client, rpc_url.clone(), Value::Array(requests), options)?;
        let items = response.as_array().ok_or_else(|| {
            ForkDbError::Decode("JSON-RPC batch response is not an array".to_string())
        })?;
        if items.len() != calls.len() {
            return Err(ForkDbError::Decode(format!(
                "JSON-RPC batch returned {} result(s) for {} call(s)",
                items.len(),
                calls.len()
            )));
        }
        let mut results: Vec<Option<Value>> = vec![None; calls.len()];
        for item in items {
            let id = item.get("id").and_then(Value::as_u64).ok_or_else(|| {
                ForkDbError::Decode("JSON-RPC batch item has no numeric id".to_string())
            })?;
            if id == 0 || id as usize > calls.len() {
                return Err(ForkDbError::Decode(
                    "JSON-RPC batch item id is out of range".to_string(),
                ));
            }
            let index = id as usize - 1;
            if results[index].is_some() {
                return Err(ForkDbError::Decode(
                    "JSON-RPC batch returned a duplicate id".to_string(),
                ));
            }
            if let Some(error) = item.get("error") {
                let kind = classify_rpc_failure(&error.to_string(), None);
                return Err(ForkDbError::Classified {
                    kind,
                    message: safe_rpc_failure_message(kind),
                });
            }
            let result = item
                .get("result")
                .cloned()
                .ok_or_else(|| ForkDbError::Decode("missing JSON-RPC result".to_string()))?;
            results[index] = Some(result);
        }
        results
            .into_iter()
            .map(|result| {
                result.ok_or_else(|| {
                    ForkDbError::Decode("JSON-RPC batch response is missing an id".to_string())
                })
            })
            .collect()
    }

    fn known_historical_limit(&self) -> Option<u64> {
        parse_block_tag_number(&self.inner.block_tag)
            .or_else(|| self.inner.provenance.lock().block_number)
    }

    fn offline_cache_miss(&self, number: u64, limit: u64) -> ForkDbError {
        ForkDbError::Rpc(format!(
            "offline fork cache is missing block {number} within known historical range through {limit}"
        ))
    }
}

fn build_rpc_client(
    rpc_url: &str,
    addresses: &[std::net::SocketAddr],
    options: Option<(Duration, usize)>,
    api_key: Option<&str>,
) -> Result<reqwest::blocking::Client, ForkDbError> {
    let (timeout, _) = options.unwrap_or_else(|| (fork_rpc_timeout(), fork_rpc_retries()));
    let host = reqwest::Url::parse(rpc_url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .ok_or_else(|| ForkDbError::Rpc("invalid RPC URL".to_string()))?;
    let mut client_builder = reqwest::blocking::Client::builder()
        .timeout(timeout)
        .pool_max_idle_per_host(8)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(&host, addresses)
        .user_agent("rusty-fuzz-fork-db/0.1");
    if api_key.is_some_and(|value| !value.trim().is_empty()) {
        let allowed_origins = crate::rpc_url::rpc_api_key_allowed_origins()
            .map_err(|error| ForkDbError::Rpc(error.to_string()))?;
        match crate::rpc_url::rpc_api_key_header(rpc_url, api_key, &allowed_origins) {
            Ok(Some(authorization)) => {
                let value =
                    reqwest::header::HeaderValue::from_str(&authorization).map_err(|_| {
                        ForkDbError::Rpc(
                            "RPC API key contains invalid header characters".to_string(),
                        )
                    })?;
                let mut headers = reqwest::header::HeaderMap::new();
                headers.insert(reqwest::header::AUTHORIZATION, value);
                client_builder = client_builder.default_headers(headers);
            }
            Ok(None) => {}
            Err(error) => return Err(ForkDbError::Rpc(error.to_string())),
        }
    }
    client_builder
        .build()
        .map_err(|_| ForkDbError::Rpc("RPC client configuration failed".to_string()))
}

fn rpc_on_blocking_thread(
    client: reqwest::blocking::Client,
    rpc_url: String,
    request: Value,
    options: Option<(Duration, usize)>,
) -> Result<Value, ForkDbError> {
    thread::spawn(move || {
        let (_, max_attempts) = options.unwrap_or_else(|| (fork_rpc_timeout(), fork_rpc_retries()));
        let mut last_rpc_error = None;

        for attempt in 0..max_attempts {
            let mut response = match client.post(&rpc_url).json(&request).send() {
                Ok(response) => response,
                Err(error) => {
                    let kind = classify_reqwest_error(&error, None);
                    last_rpc_error = Some(ForkDbError::Classified {
                        kind,
                        message: safe_rpc_failure_message(kind),
                    });
                    if attempt + 1 < max_attempts {
                        thread::sleep(Duration::from_millis(100 * (attempt + 1) as u64));
                    }
                    continue;
                }
            };

            let status = response.status();
            if !status.is_success() {
                let raw = format!("HTTP {status}");
                let kind = classify_rpc_failure(&raw, Some(status.as_u16()));
                let error = ForkDbError::Classified {
                    kind,
                    message: safe_rpc_failure_message(kind),
                };
                let retryable = matches!(error.failure_kind(), RpcFailureKind::ProviderError);
                if !retryable {
                    return Err(error);
                }
                last_rpc_error = Some(error);
                if attempt + 1 < max_attempts {
                    thread::sleep(Duration::from_millis(100 * (attempt + 1) as u64));
                }
                continue;
            }

            if let Some(content_length) = response.content_length() {
                if content_length > MAX_RPC_RESPONSE_BYTES as u64 {
                    return Err(ForkDbError::Decode(format!(
                        "JSON-RPC response exceeds {MAX_RPC_RESPONSE_BYTES} byte limit"
                    )));
                }
            }
            let mut bytes = Vec::with_capacity(
                response
                    .content_length()
                    .unwrap_or(0)
                    .min(MAX_RPC_RESPONSE_BYTES as u64) as usize,
            );
            let mut chunk = [0u8; 16 * 1024];
            let mut body_failed = false;
            loop {
                let read = match response.read(&mut chunk) {
                    Ok(read) => read,
                    Err(error) => {
                        let kind = classify_rpc_body_error(&error);
                        let classified = ForkDbError::Classified {
                            kind,
                            message: safe_rpc_failure_message(kind),
                        };
                        if !matches!(
                            classified.failure_kind(),
                            RpcFailureKind::Timeout | RpcFailureKind::ProviderError
                        ) || attempt + 1 >= max_attempts
                        {
                            return Err(classified);
                        }
                        last_rpc_error = Some(classified);
                        body_failed = true;
                        thread::sleep(Duration::from_millis(100 * (attempt + 1) as u64));
                        break;
                    }
                };
                if read == 0 {
                    break;
                }
                if bytes.len().saturating_add(read) > MAX_RPC_RESPONSE_BYTES {
                    return Err(ForkDbError::Decode(format!(
                        "JSON-RPC response exceeds {MAX_RPC_RESPONSE_BYTES} byte limit"
                    )));
                }
                bytes.extend_from_slice(&chunk[..read]);
            }
            if body_failed {
                continue;
            }
            return serde_json::from_slice(&bytes)
                .map_err(|_| ForkDbError::Decode("invalid JSON-RPC response".to_string()));
        }

        Err(last_rpc_error
            .unwrap_or_else(|| ForkDbError::Rpc("request failed without error".to_string())))
    })
    .join()
    .map_err(|_| ForkDbError::Rpc("fork RPC worker thread panicked".to_string()))?
}

fn classify_rpc_body_error(error: &std::io::Error) -> RpcFailureKind {
    if error.kind() == std::io::ErrorKind::TimedOut {
        return RpcFailureKind::Timeout;
    }
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("reset") || message.contains("broken pipe") {
        RpcFailureKind::ProviderError
    } else {
        RpcFailureKind::Timeout
    }
}

fn classify_reqwest_error(error: &reqwest::Error, http_status: Option<u16>) -> RpcFailureKind {
    if error.is_timeout() {
        RpcFailureKind::Timeout
    } else {
        classify_rpc_failure(&error.to_string(), http_status)
    }
}

fn sanitize_rpc_origin(rpc_url: &str) -> String {
    match reqwest::Url::parse(rpc_url) {
        Ok(url) => {
            let host = url.host_str().unwrap_or("unknown");
            match url.port() {
                Some(port) => format!("{}://{}:{}", url.scheme(), host, port),
                None => format!("{}://{}", url.scheme(), host),
            }
        }
        Err(_) => "<invalid-rpc-url>".to_string(),
    }
}

fn compute_cache_id(provider: &str, chain_id: Option<u64>, block: Option<u64>) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    provider.hash(&mut hasher);
    chain_id.hash(&mut hasher);
    block.hash(&mut hasher);
    format!("fc_{:016x}", hasher.finish())
}

fn fork_rpc_timeout() -> Duration {
    fork_rpc_timeout_from_value(
        std::env::var("RUSTYFUZZ_FORK_RPC_TIMEOUT_SECS")
            .ok()
            .as_deref(),
    )
}

fn fork_rpc_timeout_from_value(value: Option<&str>) -> Duration {
    value
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(DEFAULT_FORK_RPC_TIMEOUT_SECS))
}

fn fork_rpc_retries() -> usize {
    fork_rpc_retries_from_value(std::env::var("RUSTYFUZZ_FORK_RPC_RETRIES").ok().as_deref())
}

fn fork_rpc_retries_from_value(value: Option<&str>) -> usize {
    value
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_FORK_RPC_RETRIES)
}

pub fn fork_rpc_budget_exhausted(error: &ForkDbError) -> bool {
    matches!(
        error,
        ForkDbError::Classified {
            kind: RpcFailureKind::BudgetExhausted,
            ..
        }
    ) || matches!(error, ForkDbError::Rpc(message) if message.contains(RPC_BUDGET_EXHAUSTED))
}

/// True when the error is a live-RPC failure that must fail closed unless
/// synthetic fallback is explicitly enabled (Gate 4).
pub fn is_live_rpc_failure(error: &ForkDbError) -> bool {
    !matches!(error.failure_kind(), RpcFailureKind::Offline)
        && !matches!(
            error,
            ForkDbError::Classified {
                kind: RpcFailureKind::BudgetExhausted,
                ..
            }
        )
        && !fork_rpc_budget_exhausted(error)
}

pub fn execution_rpc_budget() -> usize {
    std::env::var("RUSTYFUZZ_EXEC_RPC_BUDGET")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_THREAD_RPC_BUDGET)
}

fn reserve_thread_rpc_call() -> Result<(), ForkDbError> {
    THREAD_RPC_BUDGET.with(|budget| {
        let mut budget = budget.borrow_mut();
        match budget.as_mut() {
            Some(remaining) if *remaining == 0 => Err(ForkDbError::Rpc(format!(
                "{RPC_BUDGET_EXHAUSTED}; increase RUSTYFUZZ_EXEC_RPC_BUDGET for deeper live-fork exploration"
            ))),
            Some(remaining) => {
                *remaining -= 1;
                Ok(())
            }
            None => Ok(()),
        }
    })
}

fn safe_rpc_failure_message(kind: RpcFailureKind) -> String {
    let category = match kind {
        RpcFailureKind::RateLimited => "rate limit",
        RpcFailureKind::Timeout => "timeout",
        RpcFailureKind::ArchiveGap => "archive gap",
        RpcFailureKind::Reorg => "reorg",
        RpcFailureKind::BudgetExhausted => RPC_BUDGET_EXHAUSTED,
        RpcFailureKind::ProviderError => "provider error",
        RpcFailureKind::Decode => "decode error",
        RpcFailureKind::Offline => "offline fork",
    };
    format!("JSON-RPC {category}; provider details redacted")
}

impl ForkAccountInfo {
    fn from_account_info(info: &AccountInfo) -> Self {
        Self {
            balance: info.balance,
            nonce: info.nonce,
            code_hash: info.code_hash,
            code: info
                .code
                .as_ref()
                .map(|code| code.original_byte_slice().to_vec())
                .unwrap_or_default(),
        }
    }

    fn into_account_info(self) -> AccountInfo {
        AccountInfo::new(
            self.balance,
            self.nonce,
            self.code_hash,
            Bytecode::new_raw(self.code.into()),
        )
    }
}

impl DatabaseRef for ForkDb {
    type Error = ForkDbError;

    fn basic_ref(&self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(info) = self.inner.accounts.lock().get(&address).cloned() {
            return Ok(info);
        }

        let Some(_) = &self.inner.rpc_url else {
            if self
                .inner
                .allow_missing_as_empty
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Ok(None);
            }
            return Err(ForkDbError::Classified {
                kind: RpcFailureKind::Offline,
                message: format!(
                    "offline fork cache is missing account {address}; refusing to treat an uncaptured account as empty state (fail-closed; re-capture the snapshot)"
                ),
            });
        };

        let block = Value::String(self.inner.block_tag.clone());
        let address_text = address.to_string();
        let batch = self.rpc_batch(&[
            (
                "eth_getBalance",
                json!([address_text.clone(), block.clone()]),
            ),
            (
                "eth_getTransactionCount",
                json!([address_text.clone(), block.clone()]),
            ),
            ("eth_getCode", json!([address_text, block])),
        ])?;
        let balance_hex: String = serde_json::from_value(batch[0].clone())
            .map_err(|_| ForkDbError::Decode("invalid eth_getBalance result".to_string()))?;
        let nonce_hex: String = serde_json::from_value(batch[1].clone()).map_err(|_| {
            ForkDbError::Decode("invalid eth_getTransactionCount result".to_string())
        })?;
        let code_hex: String = serde_json::from_value(batch[2].clone())
            .map_err(|_| ForkDbError::Decode("invalid eth_getCode result".to_string()))?;

        let balance = hex_to_u256(&balance_hex)?;
        let nonce = hex_to_u64(&nonce_hex)?;
        let code_bytes = hex_to_bytes(&code_hex)?;
        let code = Bytecode::new_raw(code_bytes.into());
        let code_hash = code.hash_slow();

        if balance.is_zero() && nonce == 0 && code.is_empty() {
            self.inner.accounts.lock().insert(address, None);
            return Ok(None);
        }

        let info = AccountInfo::new(balance, nonce, code_hash, code.clone());
        self.inner.code_by_hash.lock().insert(code_hash, code);
        self.inner
            .accounts
            .lock()
            .insert(address, Some(info.clone()));
        Ok(Some(info))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        // Fail closed on incompleteness: a digest-verified cache proves
        // integrity, not completeness. A missing non-empty code hash means
        // the fork capture never walked that account's code (e.g. a proxy
        // implementation). Executing as empty code would produce confident,
        // silently-wrong replays instead of a loud, actionable gap.
        match self.inner.code_by_hash.lock().get(&code_hash) {
            Some(code) => Ok(code.clone()),
            None if code_hash == keccak256([]) => Ok(Bytecode::new()),
            None => Err(ForkDbError::Decode(format!(
                "fork cache is missing code for hash {code_hash}; the captured snapshot is incomplete and must be re-captured before replay"
            ))),
        }
    }

    fn storage_ref(
        &self,
        address: Address,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        if let Some(value) = self.inner.storage.lock().get(&(address, index)).copied() {
            return Ok(value);
        }

        let Some(_) = &self.inner.rpc_url else {
            if self
                .inner
                .allow_missing_as_empty
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return Ok(StorageValue::ZERO);
            }
            return Err(ForkDbError::Classified {
                kind: RpcFailureKind::Offline,
                message: format!(
                    "offline fork cache is missing storage slot {index} for account {address}; refusing to treat an uncaptured slot as zero (fail-closed; re-capture the snapshot)"
                ),
            });
        };

        let value_hex: String = self.rpc(
            "eth_getStorageAt",
            json!([
                address.to_string(),
                format!("0x{:x}", index),
                self.inner.block_tag.clone()
            ]),
        )?;
        let value = hex_to_u256(&value_hex)?;
        self.cache_storage(address, index, value);
        Ok(value)
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        if let Some(hash) = self.inner.block_hashes.lock().get(&number).copied() {
            if hash == B256::ZERO {
                if let Some(limit) = self.known_historical_limit() {
                    if number <= limit {
                        return Err(self.offline_cache_miss(number, limit));
                    }
                }
            }
            return Ok(hash);
        }

        let Some(_) = &self.inner.rpc_url else {
            if let Some(limit) = self.known_historical_limit() {
                if number <= limit {
                    return Err(self.offline_cache_miss(number, limit));
                }
            }
            return Ok(B256::ZERO);
        };

        let block: Option<Value> =
            self.rpc("eth_getBlockByNumber", json!([to_quantity(number), false]))?;
        if block.is_none() {
            return match self.known_historical_limit() {
                Some(limit) if number <= limit => Err(ForkDbError::Classified {
                    kind: RpcFailureKind::ArchiveGap,
                    message: format!(
                        "block {number} not found within known historical range through {limit}"
                    ),
                }),
                _ => Ok(B256::ZERO),
            };
        }
        let hash = parse_block_hash_response(block, number)?;
        if hash != B256::ZERO {
            self.inner.block_hashes.lock().insert(number, hash);
        }
        Ok(hash)
    }
}

fn parse_provenance_block(
    block: &Value,
    requested_block: Option<u64>,
) -> Result<(B256, Option<u64>), ForkDbError> {
    let hash = block
        .get("hash")
        .and_then(Value::as_str)
        .ok_or_else(|| ForkDbError::Decode("block response is missing a hash".to_string()))?;
    let hash = validate_block_hash(hash)?;
    if hash == B256::ZERO {
        return Err(ForkDbError::Decode(
            "block response returned the forbidden zero hash".to_string(),
        ));
    }
    let number = block
        .get("number")
        .and_then(Value::as_str)
        .map(hex_to_u64)
        .transpose()?;
    if let (Some(requested), Some(returned)) = (requested_block, number) {
        if requested != returned {
            return Err(ForkDbError::Decode(format!(
                "block response returned number {returned}, requested {requested}"
            )));
        }
    } else if requested_block.is_some() {
        return Err(ForkDbError::Decode(
            "block response is missing a number".to_string(),
        ));
    }
    Ok((hash, number))
}

fn parse_block_hash_response(
    block: Option<Value>,
    requested_number: u64,
) -> Result<B256, ForkDbError> {
    let Some(block) = block else {
        return Ok(B256::ZERO);
    };
    Ok(parse_provenance_block(&block, Some(requested_number))?.0)
}

fn to_quantity(value: u64) -> String {
    format!("0x{value:x}")
}

fn strip_0x(value: &str) -> &str {
    value.strip_prefix("0x").unwrap_or(value)
}

fn hex_to_bytes(value: &str) -> Result<Vec<u8>, ForkDbError> {
    let hex = strip_0x(value);
    if hex.is_empty() {
        return Ok(Vec::new());
    }
    let padded = if hex.len().is_multiple_of(2) {
        hex.to_string()
    } else {
        format!("0{hex}")
    };
    hex::decode(padded).map_err(|err| ForkDbError::Decode(err.to_string()))
}

fn hex_to_u256(value: &str) -> Result<U256, ForkDbError> {
    let bytes = hex_to_bytes(value)?;
    if bytes.len() > 32 {
        return Err(ForkDbError::Decode(
            "JSON-RPC U256 value exceeds 32 bytes".to_string(),
        ));
    }
    let mut padded = [0u8; 32];
    padded[32 - bytes.len()..].copy_from_slice(&bytes);
    Ok(U256::from_be_bytes(padded))
}

fn hex_to_u64(value: &str) -> Result<u64, ForkDbError> {
    let parsed = hex_to_u256(value)?;
    parsed
        .try_into()
        .map_err(|_| ForkDbError::Decode("JSON-RPC U256 value exceeds u64".to_string()))
}

fn decode_block_hash(value: &str) -> Result<B256, ForkDbError> {
    let encoded = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| ForkDbError::Decode("block hash must be 0x-prefixed".to_string()))?;
    if encoded.len() != 64 {
        return Err(ForkDbError::Decode(
            "block hash must encode exactly 32 bytes".to_string(),
        ));
    }
    let bytes = hex::decode(encoded)
        .map_err(|_| ForkDbError::Decode("block hash contains invalid hexadecimal".to_string()))?;
    Ok(B256::from_slice(&bytes))
}

pub fn validate_block_hash(value: &str) -> Result<B256, ForkDbError> {
    let hash = decode_block_hash(value)?;
    if hash == B256::ZERO {
        return Err(ForkDbError::Decode(
            "block hash must not be the forbidden zero sentinel".to_string(),
        ));
    }
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};

    #[test]
    fn detached_clone_does_not_leak_writes_into_the_shared_backend() {
        let root = ForkDb::new_offline("0");
        let shared_view = root.clone();
        let detached = root.detached_clone();
        let (addr, slot) = (Address::repeat_byte(7), StorageKey::from(3u64));
        detached.cache_storage(addr, slot, StorageValue::from(1u64));
        assert!(root.inner.storage.lock().get(&(addr, slot)).is_none());
        assert!(shared_view
            .inner
            .storage
            .lock()
            .get(&(addr, slot))
            .is_none());
        // A plain clone shares the backend: this is why compaction must detach.
        shared_view.cache_storage(addr, slot, StorageValue::from(2u64));
        assert_eq!(
            root.inner.storage.lock().get(&(addr, slot)),
            Some(&StorageValue::from(2u64))
        );
    }

    #[test]
    fn basic_ref_batches_account_reads_into_one_http_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
            }
            let mut request = vec![0; content_length];
            reader.read_exact(&mut request).unwrap();
            let parsed: Value = serde_json::from_slice(&request).unwrap();
            let items = parsed.as_array().expect("batch request is an array");
            assert_eq!(items.len(), 3);
            assert_eq!(items[0]["method"], "eth_getBalance");
            assert_eq!(items[1]["method"], "eth_getTransactionCount");
            assert_eq!(items[2]["method"], "eth_getCode");
            let body = serde_json::to_string(&json!([
                {"jsonrpc": "2.0", "id": 1, "result": "0x2a"},
                {"jsonrpc": "2.0", "id": 2, "result": "0x7"},
                {"jsonrpc": "2.0", "id": 3, "result": "0x60016000"}
            ]))
            .unwrap();
            write!(
                stream.try_clone().unwrap(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        });

        let db = ForkDb::new_for_test(format!("http://{address}"), 16, Duration::from_secs(1), 1);
        let info = db
            .basic_ref(Address::repeat_byte(0x11))
            .unwrap()
            .expect("account should not be empty");
        server.join().unwrap();
        assert_eq!(info.balance, U256::from(0x2a));
        assert_eq!(info.nonce, 7);
        assert_eq!(info.code.expect("code").len(), 4);
    }

    #[test]
    fn live_rpc_null_is_an_archive_gap_within_the_known_historical_range() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
                let mut request = vec![0; content_length];
                reader.read_exact(&mut request).unwrap();
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 38\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}",
                    )
                    .unwrap();
            }
        });

        let db = ForkDb::new_for_test(format!("http://{address}"), 16, Duration::from_secs(1), 1);
        let within_known_range = db.block_hash_ref(16);
        let future = db.block_hash_ref(17);
        server.join().unwrap();

        let error = within_known_range.expect_err("null must fail closed inside the known range");
        assert_eq!(error.failure_kind(), RpcFailureKind::ArchiveGap);
        assert_eq!(future.unwrap(), B256::ZERO);
    }

    #[test]
    fn block_hash_response_uses_zero_only_for_rpc_null() {
        assert_eq!(parse_block_hash_response(None, 16).unwrap(), B256::ZERO);

        for block in [
            Some(json!({})),
            Some(json!({"hash": null})),
            Some(json!({"hash": "not-a-hash"})),
        ] {
            assert!(parse_block_hash_response(block, 16).is_err());
        }
    }

    #[test]
    fn block_hash_response_rejects_mismatched_or_zero_block_objects() {
        let mismatch = json!({
            "number": "0x11",
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        assert!(parse_block_hash_response(Some(mismatch), 16).is_err());

        let zero = json!({
            "number": "0x10",
            "hash": "0x0000000000000000000000000000000000000000000000000000000000000000"
        });
        assert!(parse_block_hash_response(Some(zero), 16).is_err());

        let missing_number = json!({
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        assert!(parse_block_hash_response(Some(missing_number), 16).is_err());
    }

    #[test]
    fn offline_missing_storage_slot_fails_closed_without_caching_zero() {
        let offline = ForkDb::new_offline("0x10");
        let address = Address::repeat_byte(0x41);
        let slot = StorageKey::from(9u64);
        let error = offline
            .storage_ref(address, slot)
            .expect_err("a missing offline storage slot must not become zero");
        assert!(matches!(error.failure_kind(), RpcFailureKind::Offline));
        assert!(error.to_string().contains("missing storage slot"));
        assert!(offline.cache_snapshot().storage.is_empty());
    }

    #[test]
    fn offline_missing_account_fails_closed_without_caching_empty() {
        let offline = ForkDb::new_offline("0x10");
        let address = Address::repeat_byte(0x42);
        let error = offline
            .basic_ref(address)
            .expect_err("a missing offline account must not become empty state");
        assert!(matches!(error.failure_kind(), RpcFailureKind::Offline));
        assert!(error.to_string().contains("missing account"));
        assert!(offline.cache_snapshot().accounts.is_empty());
    }

    #[test]
    fn offline_recorded_absent_account_remains_valid_state() {
        let offline = ForkDb::new_offline("0x10");
        let address = Address::repeat_byte(0x43);
        offline.inner.accounts.lock().insert(address, None);
        assert_eq!(offline.basic_ref(address).unwrap(), None);
    }

    #[test]
    fn cache_db_does_not_turn_missing_offline_state_into_valid_state() {
        use revm::database::Database;
        let mut cache = revm::database::CacheDB::new(ForkDb::new_offline("0x10"));
        let address = Address::repeat_byte(0x44);
        let err = cache
            .basic(address)
            .expect_err("CacheDB must propagate a missing offline account");
        assert!(matches!(err.failure_kind(), RpcFailureKind::Offline));
        let err = cache
            .storage(address, StorageKey::from(5u64))
            .expect_err("CacheDB must propagate a missing offline storage slot");
        assert!(matches!(err.failure_kind(), RpcFailureKind::Offline));
    }

    #[test]
    fn offline_missing_cached_hash_within_known_range_errors_without_caching() {
        let offline = ForkDb::new_offline("0x10");
        let error = offline
            .block_hash_ref(10)
            .expect_err("a pinned offline range must not be represented as a cache miss");
        assert_eq!(error.failure_kind(), RpcFailureKind::Offline);
        assert!(offline.cache_snapshot().block_hashes.is_empty());
    }

    #[test]
    fn offline_out_of_range_block_is_authoritatively_unavailable() {
        let offline = ForkDb::new_offline("0x10");
        assert_eq!(offline.block_hash_ref(17).unwrap(), B256::ZERO);
        assert_eq!(offline.block_hash_ref(17).unwrap(), B256::ZERO);
    }

    #[test]
    fn offline_provenance_establishes_the_historical_range() {
        let snapshot = ForkDbCacheSnapshot {
            block_tag: "latest".to_string(),
            accounts: vec![],
            code_by_hash: vec![],
            storage: vec![],
            block_hashes: vec![],
            provenance: ForkCacheProvenance {
                block_number: Some(16),
                ..ForkCacheProvenance::default()
            },
            content_digest: String::new(),
        };
        let offline = ForkDb::from_cache_snapshot(snapshot);

        assert_eq!(offline.block_hash_ref(17).unwrap(), B256::ZERO);
        assert!(offline.block_hash_ref(16).is_err());
    }

    #[test]
    fn fork_provenance_rejects_zero_hashes_and_block_number_mismatches() {
        let zero = json!({
            "number": "0x10",
            "hash": "0x0000000000000000000000000000000000000000000000000000000000000000"
        });
        assert!(parse_provenance_block(&zero, Some(16)).is_err());

        let mismatch = json!({
            "number": "0x11",
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        assert!(parse_provenance_block(&mismatch, Some(16)).is_err());

        let matching = json!({
            "number": "0x10",
            "hash": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        });
        let (hash, number) = parse_provenance_block(&matching, Some(16)).expect("matching block");
        assert_ne!(hash, B256::ZERO);
        assert_eq!(number, Some(16));
    }

    #[test]
    fn zero_block_hashes_are_never_cached() {
        let live = ForkDb::new("https://rpc.example.com", 10);
        live.cache_block_hash(10, B256::ZERO);
        assert!(live.cache_snapshot().block_hashes.is_empty());
    }

    #[test]
    fn refresh_remote_provenance_rejects_offline_databases() {
        let error = ForkDb::new_offline("0x10")
            .refresh_remote_provenance()
            .expect_err("offline databases cannot establish remote provenance");
        assert_eq!(error.failure_kind(), RpcFailureKind::Offline);
    }

    #[test]
    fn fork_rpc_timeout_and_retries_use_fail_fast_defaults_and_overrides() {
        assert_eq!(
            fork_rpc_timeout_from_value(None),
            Duration::from_secs(DEFAULT_FORK_RPC_TIMEOUT_SECS)
        );
        assert_eq!(fork_rpc_retries_from_value(None), DEFAULT_FORK_RPC_RETRIES);
        assert_eq!(
            fork_rpc_timeout_from_value(Some("9")),
            Duration::from_secs(9)
        );
        assert_eq!(fork_rpc_retries_from_value(Some("3")), 3);
        assert_eq!(
            fork_rpc_timeout_from_value(Some("0")),
            Duration::from_secs(DEFAULT_FORK_RPC_TIMEOUT_SECS)
        );
        assert_eq!(
            fork_rpc_retries_from_value(Some("0")),
            DEFAULT_FORK_RPC_RETRIES
        );
    }

    #[test]
    fn sanitizes_embedded_rpc_urls_without_losing_error_context() {
        let sanitized = crate::rpc_url::redact_rpc_error(
            "provider error at (https://user:pass@example.test/path) while calling http://rpc.test",
        );
        assert_eq!(
            sanitized,
            "provider error at (<rpc-url>) while calling <rpc-url>"
        );
    }

    #[test]
    fn provider_errors_do_not_return_controlled_content() {
        let error = ForkDbError::Classified {
            kind: RpcFailureKind::ProviderError,
            message: safe_rpc_failure_message(RpcFailureKind::ProviderError),
        };
        let rendered = error.to_string();
        assert!(rendered.contains("provider details redacted"));
        assert!(!rendered.contains("secret-provider-body"));
    }

    #[test]
    fn debug_redacts_rpc_query_credentials() {
        let db = ForkDb::new("https://user:pass@rpc.example.com/?apikey=secret", 1);
        let rendered = format!("{db:?}");
        assert!(!rendered.contains("user"));
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn thread_rpc_budget_exhausts_and_restores() {
        let db = ForkDb::new("http://127.0.0.1:1", 1);
        let exhausted = ForkDb::with_thread_rpc_budget(Some(0), || {
            db.basic_ref(Address::repeat_byte(0x11)).unwrap_err()
        });
        assert!(fork_rpc_budget_exhausted(&exhausted));

        let unbudgeted = db.basic_ref(Address::repeat_byte(0x12)).unwrap_err();
        assert!(!fork_rpc_budget_exhausted(&unbudgeted));
    }

    #[test]
    fn classifies_rate_limit_timeout_archive_and_budget_failures() {
        assert_eq!(
            classify_rpc_failure("429 Too Many Requests", Some(429)),
            RpcFailureKind::RateLimited
        );
        assert_eq!(
            classify_rpc_failure("request timed out", None),
            RpcFailureKind::Timeout
        );
        assert_eq!(
            classify_rpc_failure("missing trie node 0xabc", None),
            RpcFailureKind::ArchiveGap
        );
        assert_eq!(
            classify_rpc_failure(RPC_BUDGET_EXHAUSTED, None),
            RpcFailureKind::BudgetExhausted
        );
        assert_eq!(
            classify_rpc_failure("execution reverted", None),
            RpcFailureKind::ProviderError
        );
    }

    #[test]
    fn complete_snapshot_digest_detects_content_tampering() {
        let db = ForkDb::new("https://rpc.example.com", 16);
        let mut snapshot = db.cache_snapshot();
        snapshot.verify_content_digest().unwrap();
        snapshot.accounts.push(ForkAccountCacheEntry {
            address: Address::repeat_byte(0x11),
            info: None,
        });
        assert!(snapshot.verify_content_digest().is_err());
    }

    #[test]
    fn cache_snapshot_detects_block_mismatch_and_reorg() {
        let mut snap = ForkDbCacheSnapshot {
            block_tag: "0x10".to_string(),
            accounts: vec![],
            code_by_hash: vec![],
            storage: vec![],
            block_hashes: vec![],
            provenance: ForkCacheProvenance {
                provider_sanitized: "https://example.com".to_string(),
                chain_id: Some(1),
                block_number: Some(16),
                block_hash: Some(
                    "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        .to_string(),
                ),
                fetched_at_unix: Some(1_000),
                cache_id: Some("fc_test".to_string()),
            },
            content_digest: String::new(),
        };

        assert!(snap
            .ensure_consistent(
                Some(16),
                Some("0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
                None,
                None,
                true,
            )
            .is_ok());

        assert_eq!(
            snap.ensure_consistent(Some(17), None, None, None, true),
            Err(CacheStaleReason::BlockNumberMismatch {
                expected: 17,
                found: Some(16),
            })
        );

        assert_eq!(
            snap.ensure_consistent(
                Some(16),
                Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
                None,
                None,
                true,
            ),
            Err(CacheStaleReason::BlockHashMismatch {
                expected: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                found: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
            })
        );

        // Missing provenance fails closed when required.
        snap.provenance = ForkCacheProvenance::default();
        assert_eq!(
            snap.ensure_consistent(Some(16), None, None, None, true),
            Err(CacheStaleReason::MissingProvenance)
        );
    }

    #[test]
    fn ensure_consistent_requires_every_provenance_field() {
        let complete = ForkCacheProvenance {
            provider_sanitized: "https://rpc.example.com".to_string(),
            chain_id: Some(1),
            block_number: Some(16),
            block_hash: Some(
                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            ),
            fetched_at_unix: Some(1_000),
            cache_id: Some("fc_test".to_string()),
        };
        let partial = [
            ForkCacheProvenance {
                provider_sanitized: String::new(),
                ..complete.clone()
            },
            ForkCacheProvenance {
                chain_id: None,
                ..complete.clone()
            },
            ForkCacheProvenance {
                block_number: None,
                ..complete.clone()
            },
            ForkCacheProvenance {
                block_hash: None,
                ..complete.clone()
            },
            ForkCacheProvenance {
                fetched_at_unix: None,
                ..complete.clone()
            },
            ForkCacheProvenance {
                cache_id: None,
                ..complete.clone()
            },
        ];
        for provenance in partial {
            let snapshot = ForkDbCacheSnapshot {
                block_tag: "0x10".to_string(),
                accounts: vec![],
                code_by_hash: vec![],
                storage: vec![],
                block_hashes: vec![],
                provenance,
                content_digest: String::new(),
            };
            assert_eq!(
                snapshot.ensure_consistent(Some(16), None, None, None, true),
                Err(CacheStaleReason::MissingProvenance)
            );
        }
        let zero_hash = ForkDbCacheSnapshot {
            block_tag: "0x10".to_string(),
            accounts: vec![],
            code_by_hash: vec![],
            storage: vec![],
            block_hashes: vec![],
            provenance: ForkCacheProvenance {
                block_hash: Some(
                    "0x0000000000000000000000000000000000000000000000000000000000000000"
                        .to_string(),
                ),
                ..complete
            },
            content_digest: String::new(),
        };
        assert_eq!(
            zero_hash.ensure_consistent(Some(16), None, None, None, true),
            Err(CacheStaleReason::MissingProvenance)
        );
    }

    #[test]
    fn age_limit_applies_to_mutable_tags_but_not_pinned_blocks() {
        let pinned = ForkDbCacheSnapshot {
            block_tag: "0x10".to_string(),
            accounts: vec![],
            code_by_hash: vec![],
            storage: vec![],
            block_hashes: vec![],
            provenance: ForkCacheProvenance {
                provider_sanitized: "https://example.com".to_string(),
                block_number: Some(16),
                fetched_at_unix: Some(1_000),
                ..ForkCacheProvenance::default()
            },
            content_digest: String::new(),
        };
        assert!(pinned
            .ensure_consistent(Some(16), None, Some(1_000 + 10_000), Some(60), false)
            .is_ok());

        let mutable = ForkDbCacheSnapshot {
            block_tag: "latest".to_string(),
            provenance: ForkCacheProvenance {
                provider_sanitized: "https://example.com".to_string(),
                block_number: None,
                fetched_at_unix: Some(1_000),
                ..ForkCacheProvenance::default()
            },
            ..pinned.clone()
        };
        assert_eq!(
            mutable.ensure_consistent(None, None, Some(1_000 + 10_000), Some(60), false),
            Err(CacheStaleReason::AgeExceeded {
                age_secs: 10_000,
                max_age_secs: 60,
            })
        );
    }

    #[test]
    fn fork_new_records_provider_and_cache_provenance() {
        let db = ForkDb::new("https://api.example.com/v2/secret-key", 15_201_793);
        let prov = db.provenance();
        assert_eq!(prov.provider_sanitized, "https://api.example.com");
        assert_eq!(prov.block_number, Some(15_201_793));
        assert!(prov.cache_id.is_some());
        assert!(!prov.provider_sanitized.contains("secret-key"));

        let snap = db.cache_snapshot();
        assert_eq!(snap.provenance.block_number, Some(15_201_793));
        assert_eq!(
            snap.ensure_consistent(Some(15_201_793), None, None, None, true),
            Err(CacheStaleReason::MissingProvenance)
        );
    }
}
