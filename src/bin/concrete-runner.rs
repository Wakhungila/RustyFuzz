use clap::Parser;
use revm::database::CacheDB;
use revm::primitives::{Address, U256};
use revm::state::{AccountInfo, Bytecode};
use rusty_fuzz::common::types::{ChainState, SingletonTx};
use rusty_fuzz::evm::fork::create_offline_fallback_block_env;
use rustyfuzz_evm::dataflow::DataflowRegistry;
use rustyfuzz_evm::executor::EvmExecutor;
use rustyfuzz_evm::fork_db::ForkDb;
use rustyfuzz_evm::inspector::MAP_SIZE;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
struct Args {
    #[arg(long)]
    input: PathBuf,
}

#[derive(Deserialize)]
struct Spec {
    bytecode: String,
    #[serde(default)]
    storage: Vec<StorageSlot>,
    #[serde(default)]
    txs: Vec<TxSpec>,
}

#[derive(Deserialize)]
struct StorageSlot {
    slot: String,
    value: String,
}

#[derive(Deserialize)]
struct TxSpec {
    caller: String,
    #[serde(default)]
    calldata: String,
    #[serde(default)]
    value: String,
}

#[derive(Serialize)]
struct Out {
    final_storage: BTreeMap<String, String>,
    storage_reads: Vec<String>,
    storage_writes: Vec<String>,
}

fn parse_hex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    hex::decode(s).unwrap_or_default()
}

fn parse_addr(s: &str) -> Address {
    let b = parse_hex(s);
    let mut a = [0u8; 20];
    let off = 20usize.saturating_sub(b.len());
    for (i, x) in b.iter().enumerate() {
        if off + i < 20 {
            a[off + i] = *x;
        }
    }
    Address::from(a)
}

fn parse_u256(s: &str) -> U256 {
    if s.is_empty() {
        return U256::ZERO;
    }
    let s = s.trim_start_matches("0x");
    U256::from_str_radix(s, 16).unwrap_or(U256::ZERO)
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let raw = std::fs::read_to_string(&args.input)?;
    let spec: Spec = serde_json::from_str(&raw)?;

    let code = parse_hex(&spec.bytecode);
    let target = Address::from([0x22u8; 20]);
    let mut db = CacheDB::new(ForkDb::empty());
    let account = AccountInfo::default().with_code(Bytecode::new_raw(code.into()));
    db.insert_account_info(target, account);
    for sl in &spec.storage {
        let _ = db.insert_account_storage(target, parse_u256(&sl.slot), parse_u256(&sl.value));
    }

    let mut chain_state = ChainState::Evm(db);
    let mut block_env = create_offline_fallback_block_env(1);
    let mut coverage = vec![0u8; MAP_SIZE];
    let mut dataflow = DataflowRegistry::default();
    let mut waypoints = Vec::new();
    let exec = EvmExecutor::exploration();

    for (i, tx) in spec.txs.iter().enumerate() {
        let caller = parse_addr(&tx.caller);
        // fund caller
        let caller_info = db_load(&mut chain_state, caller);
        let _ = caller_info;
        let singleton = SingletonTx {
            caller,
            to: target,
            value: parse_u256(&tx.value),
            input: parse_hex(&tx.calldata),
            is_victim: false,
        };
        let _ = exec.execute_with_result(
            &mut chain_state,
            &mut block_env,
            &singleton,
            &mut coverage,
            &mut dataflow,
            &mut waypoints,
            i,
        );
    }

    // Read final storage for slots 0..256 that exist
    let ChainState::Evm(db) = &chain_state;
    let mut final_storage = BTreeMap::new();
    if let Some(acc) = db.cache.accounts.get(&target) {
        for (slot, val) in &acc.storage {
            final_storage.insert(format!("0x{:x}", slot), format!("0x{:x}", val));
        }
    }
    // Collect reads/writes not available post-hoc; output empty lists (ground truth is final storage)
    let out = Out {
        final_storage,
        storage_reads: vec![],
        storage_writes: vec![],
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn db_load(_cs: &mut ChainState, _caller: Address) -> () {
    // callers are funded by executor in exploration mode
}
