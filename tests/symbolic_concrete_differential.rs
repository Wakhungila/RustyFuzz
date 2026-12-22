use revm::{
    database::CacheDB,
    primitives::{Address, U256},
    state::{AccountInfo, Bytecode},
};
use rusty_fuzz::{
    common::types::{ChainState, SingletonTx},
    engine::bytecode_analysis::analyze_bytecode,
    evm::fork::create_offline_fallback_block_env,
};
use rustyfuzz_evm::fork_db::ForkDb;
use rustyfuzz_evm::{dataflow::DataflowRegistry, executor::EvmExecutor, inspector::MAP_SIZE};

fn addr(n: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = n;
    Address::from(a)
}

#[test]
fn static_symbolic_storage_accesses_overapproximate_concrete() {
    // Contract: sload(slot 0); sstore(slot 1, callvalue); stop
    let code: Vec<u8> = vec![
        0x60, 0x00, // push 0
        0x54, // sload
        0x50, // pop
        0x34, // callvalue
        0x60, 0x01, // push 1
        0x55, // sstore
        0x00, // stop
    ];

    // Static prediction
    let report = analyze_bytecode(&code);
    let predicted_reads: Vec<String> = report
        .symbolic_summary
        .storage_reads
        .iter()
        .map(|a| format_symbolic_slot(&a.slot))
        .collect();
    let predicted_writes: Vec<String> = report
        .symbolic_summary
        .storage_writes
        .iter()
        .map(|a| format_symbolic_slot(&a.slot))
        .collect();

    // Concrete execution
    let target = addr(1);
    let caller = addr(2);
    let mut db = CacheDB::new(ForkDb::empty());
    db.insert_account_info(
        target,
        AccountInfo::default().with_code(Bytecode::new_raw(code.clone().into())),
    );
    db.insert_account_info(
        caller,
        AccountInfo {
            balance: U256::from(10u64.pow(18)),
            ..Default::default()
        },
    );
    let mut chain_state = ChainState::Evm(db);
    let mut block_env = create_offline_fallback_block_env(1);
    let mut coverage = vec![0u8; MAP_SIZE];
    let mut dataflow = DataflowRegistry::default();
    let mut waypoints = Vec::new();
    let tx = SingletonTx {
        caller,
        to: target,
        value: U256::from(7),
        input: vec![],
        is_victim: false,
    };
    let exec = EvmExecutor::exploration();
    let result = exec
        .execute_with_result(
            &mut chain_state,
            &mut block_env,
            &tx,
            &mut coverage,
            &mut dataflow,
            &mut waypoints,
            0,
        )
        .expect("execution");

    // Concrete slots
    let concrete_reads: Vec<String> = result
        .storage_reads
        .iter()
        .map(|a| format!("0x{:x}", a.slot))
        .collect();
    let concrete_writes: Vec<String> = result
        .storage_writes
        .iter()
        .map(|a| format!("0x{:x}", a.slot))
        .collect();

    // Every concrete constant slot must be predicted statically.
    for slot in &concrete_reads {
        assert!(
            predicted_reads.iter().any(|p| p == slot || p == "unknown"),
            "concrete read {} not predicted; predicted={:?}",
            slot,
            predicted_reads
        );
    }
    for slot in &concrete_writes {
        assert!(
            predicted_writes.iter().any(|p| p == slot || p == "unknown"),
            "concrete write {} not predicted; predicted={:?}",
            slot,
            predicted_writes
        );
    }
    // Sanity: at least one read and one write predicted
    assert!(!predicted_reads.is_empty());
    assert!(!predicted_writes.is_empty());
}

fn format_symbolic_slot(slot: &rusty_fuzz::engine::bytecode_analysis::SymbolicValue) -> String {
    // Reuse the bytecode_analysis format by matching on Debug-ish? Instead, handle Const.
    // SymbolicValue is in common::types.
    use rusty_fuzz::engine::bytecode_analysis::SymbolicValue;
    match slot {
        SymbolicValue::Const(s) => {
            // const is "0x.." hex string possibly u128; normalize to 0x.. lower
            let v = s.trim_start_matches("0x");
            let n = u128::from_str_radix(v, 16).unwrap_or(0);
            format!("0x{:x}", n)
        }
        _ => "unknown".to_string(),
    }
}
