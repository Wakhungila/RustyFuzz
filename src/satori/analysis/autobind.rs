//! Auto-bind predicate IR symbols from compiler storage layouts, ABI artifacts,
//! and source address literals.
//!
//! The engine owns proof facts. This module only builds bindings and conservative
//! relations that are directly supported by the inputs. It does not guess a slot,
//! an ABI selector, or a mapping key.

use crate::engine::invariant_file::{InvariantEntry, InvariantFile};
use crate::satori::error::SatoriResult;
use crate::satori::types::{ProjectModel, StaticAnalysisBundle};
use revm::primitives::Address;
use rustyfuzz_predicate::RawBinding;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

const MAX_ARTIFACT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ARTIFACT_FILES: usize = 2_000;
const MAX_SOURCE_BYTES: u64 = 1024 * 1024;
const MAX_MAPPING_KEYS: usize = 8;

pub fn derive_invariant_file(
    project: &ProjectModel,
    analysis: &StaticAnalysisBundle,
    target: &str,
) -> SatoriResult<Option<InvariantFile>> {
    let Ok(target_address) = Address::from_str(target.trim()) else {
        return Ok(None);
    };
    if target_address == Address::ZERO {
        return Ok(None);
    }
    let canonical_target = target_address.to_string();
    let source_addresses = source_address_literals(project, target_address);
    let mut symbols: BTreeMap<String, RawBinding> = BTreeMap::new();
    let mut storage_integers: BTreeMap<String, (String, u16)> = BTreeMap::new();
    let mut storage_mappings: BTreeMap<String, (String, u16, bool)> = BTreeMap::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();

    for contract in &analysis.contracts {
        for entry in &contract.storage_layout {
            let Some(slot) = decimal_slot_to_hex(&entry.slot) else {
                continue;
            };
            let type_name = entry.type_name.trim();
            if let Some((value_width, unsigned)) = parse_mapping_value_type(type_name) {
                if !mapping_has_address_key(type_name) || value_width == 0 {
                    continue;
                }
                let name = unique_name(&entry.label, &contract.name, &mut used_names);
                symbols.insert(
                    name.clone(),
                    RawBinding {
                        kind: "mapping".to_string(),
                        slot: Some(slot),
                        offset_bits: Some(0),
                        width_bits: Some(value_width),
                        keys: source_addresses.clone(),
                        key_type: Some("address".to_string()),
                        call_target: None,
                        word_index: None,
                        call_arg: None,
                    },
                );
                storage_mappings.insert(name, (entry.label.clone(), value_width, unsigned));
                continue;
            }
            let Some((width, unsigned)) = parse_value_type(type_name) else {
                continue;
            };
            if width == 0 {
                continue;
            }
            let offset_bits = entry.offset.saturating_mul(8);
            if offset_bits.saturating_add(u64::from(width)) > 256 {
                continue;
            }
            let name = unique_name(&entry.label, &contract.name, &mut used_names);
            symbols.insert(
                name.clone(),
                RawBinding {
                    kind: "slot".to_string(),
                    slot: Some(slot),
                    offset_bits: Some(offset_bits as u16),
                    width_bits: Some(width),
                    keys: Vec::new(),
                    key_type: None,
                    call_target: None,
                    word_index: None,
                    call_arg: None,
                },
            );
            if unsigned {
                storage_integers.insert(name, (entry.label.clone(), width));
            }
        }
    }

    let abi_functions = collect_abi_view_functions(&project.root);
    let mut abi_returns: BTreeMap<String, (String, u16)> = BTreeMap::new();
    for (function_name, selector, width) in abi_functions {
        let symbol = unique_name(&format!("ret_{function_name}"), "abi", &mut used_names);
        symbols.insert(
            symbol.clone(),
            RawBinding {
                kind: "return_value".to_string(),
                slot: Some(format!("0x{selector}")),
                offset_bits: Some(0),
                width_bits: Some(width),
                keys: Vec::new(),
                key_type: None,
                call_target: None,
                word_index: Some(0),
                call_arg: None,
            },
        );
        abi_returns.insert(function_name, (symbol, width));
    }

    let mut invariants = Vec::new();
    let mut invariant_names: BTreeSet<String> = BTreeSet::new();

    // Total supply is at least the sum of the sampled holder balances. The key
    // set is explicit, so this is a lower-bound check, never a full invariant
    // over an unbounded mapping.
    for (supply_symbol, (supply_label, _supply_width)) in &storage_integers {
        let supply_lower = supply_label.to_ascii_lowercase();
        let is_supply = (supply_lower.contains("supply")
            || supply_lower.contains("liability")
            || supply_lower.contains("debt"))
            && !supply_lower.contains("balance");
        if !is_supply {
            continue;
        }
        for (mapping_symbol, (mapping_label, _width, unsigned)) in &storage_mappings {
            let mapping_lower = mapping_label.to_ascii_lowercase();
            if !*unsigned
                || !(mapping_lower.contains("balance")
                    || mapping_lower.contains("deposit")
                    || mapping_lower.contains("shares"))
            {
                continue;
            }
            let name = unique_invariant_name(
                &format!("auto_{supply_symbol}_{mapping_symbol}"),
                &mut invariant_names,
            );
            invariants.push(InvariantEntry {
                name,
                predicate: format!("{supply_symbol} >= sum({mapping_symbol})"),
            });
        }
    }

    // A zero-argument view returning a value with the same name as a storage
    // variable is a direct read-back of that slot.
    for (function_name, (return_symbol, return_width)) in &abi_returns {
        let Some((storage_symbol, (_label, storage_width))) = storage_integers
            .iter()
            .find(|(_, (label, _))| label == function_name)
        else {
            continue;
        };
        if storage_width != return_width {
            continue;
        }
        let name = unique_invariant_name(
            &format!("auto_{storage_symbol}_{return_symbol}"),
            &mut invariant_names,
        );
        invariants.push(InvariantEntry {
            name,
            predicate: format!("{storage_symbol} == {return_symbol}"),
        });
    }

    if invariants.is_empty() || symbols.is_empty() {
        return Ok(None);
    }

    let file = InvariantFile {
        target: canonical_target,
        symbols,
        invariants,
        temporal_constraints: Vec::new(),
    };
    file.build_registry()?;
    Ok(Some(file))
}

fn source_address_literals(project: &ProjectModel, target: Address) -> Vec<String> {
    let mut addresses = vec![target.to_string()];
    let mut seen = BTreeSet::new();
    seen.insert(target);
    for file in &project.source_files {
        let Ok(metadata) = std::fs::symlink_metadata(&file.path) else {
            continue;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_SOURCE_BYTES
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&file.path) else {
            continue;
        };
        let bytes = text.as_bytes();
        let mut index = 0;
        while index + 42 <= bytes.len() {
            if bytes[index] == b'0'
                && matches!(bytes[index + 1], b'x' | b'X')
                && bytes[index + 2..index + 42]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
                && (index == 0
                    || !bytes[index - 1].is_ascii_hexdigit()
                        && !bytes[index - 1].is_ascii_alphabetic())
            {
                if let Ok(address) = Address::from_str(&text[index..index + 42]) {
                    if address != Address::ZERO && seen.insert(address) {
                        addresses.push(address.to_string());
                        if addresses.len() >= MAX_MAPPING_KEYS {
                            return addresses;
                        }
                    }
                }
                index += 42;
            } else {
                index += 1;
            }
        }
    }
    addresses
}

fn collect_abi_view_functions(root: &Path) -> Vec<(String, String, u16)> {
    let out_dir = root.join("out");
    let mut files = Vec::new();
    collect_json_files(&out_dir, 0, &mut files);
    files.sort();
    let mut seen = BTreeSet::new();
    let mut functions = Vec::new();
    for path in files.into_iter().take(MAX_ARTIFACT_FILES) {
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > MAX_ARTIFACT_BYTES
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(abi) = value.get("abi").and_then(Value::as_array) else {
            continue;
        };
        for entry in abi {
            if entry.get("type").and_then(Value::as_str) != Some("function") {
                continue;
            }
            if !matches!(
                entry.get("stateMutability").and_then(Value::as_str),
                Some("view" | "pure")
            ) {
                continue;
            }
            let inputs = entry
                .get("inputs")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            if inputs != 0 {
                continue;
            }
            let Some(name) = entry.get("name").and_then(Value::as_str).filter(|name| {
                !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            }) else {
                continue;
            };
            let outputs = entry
                .get("outputs")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if outputs.len() != 1 {
                continue;
            }
            let Some(output_type) = outputs[0].get("type").and_then(Value::as_str) else {
                continue;
            };
            let Some((width, unsigned)) = parse_value_type(output_type) else {
                continue;
            };
            if !unsigned || width == 0 {
                continue;
            }
            let selector =
                hex::encode(&rustyfuzz_evm::keccak256(format!("{name}()").as_bytes()).0[..4]);
            if !seen.insert((name.to_string(), selector.clone())) {
                continue;
            }
            functions.push((name.to_string(), selector, width));
        }
    }
    functions
}

fn collect_json_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 6 || out.len() >= MAX_ARTIFACT_FILES {
        return;
    }
    let Ok(metadata) = std::fs::symlink_metadata(dir) else {
        return;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_ARTIFACT_FILES {
            return;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            collect_json_files(&path, depth + 1, out);
        } else if metadata.is_file() && path.extension().is_some_and(|ext| ext == "json") {
            out.push(path);
        }
    }
}

fn parse_value_type(type_name: &str) -> Option<(u16, bool)> {
    let type_name = type_name
        .trim()
        .strip_prefix("t_")
        .unwrap_or(type_name.trim());
    if type_name == "bool" {
        return Some((8, true));
    }
    if type_name == "address" || type_name == "contract" {
        return Some((160, true));
    }
    if let Some(bits) = parse_sized(type_name, "uint") {
        // `address` is lexically `uint160`-like only after this branch, so plain
        // `uint` and `uintN` are safe to treat as unsigned integers.
        return (bits > 0 && bits <= 256 && bits % 8 == 0).then_some((bits as u16, true));
    }
    if let Some(bits) = parse_sized(type_name, "int") {
        return (bits > 0 && bits <= 256 && bits % 8 == 0).then_some((bits as u16, false));
    }
    if let Some(bytes) = type_name.strip_prefix("bytes") {
        let bytes: u16 = bytes.parse().ok()?;
        return (1..=32).contains(&bytes).then_some((bytes * 8, true));
    }
    None
}

fn parse_sized(type_name: &str, prefix: &str) -> Option<usize> {
    let suffix = type_name.strip_prefix(prefix)?;
    if suffix.is_empty() {
        return Some(256);
    }
    if !suffix.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    suffix.parse().ok()
}

fn mapping_has_address_key(type_name: &str) -> bool {
    let Some(inner) = type_name
        .trim()
        .strip_prefix("t_mapping(")
        .or_else(|| type_name.trim().strip_prefix("mapping("))
        .and_then(|value| value.strip_suffix(')'))
    else {
        return false;
    };
    let Some((key, _value)) = inner.split_once(',') else {
        return false;
    };
    matches!(key.trim(), "address" | "t_address")
}

fn parse_mapping_value_type(type_name: &str) -> Option<(u16, bool)> {
    let inner = type_name
        .trim()
        .strip_prefix("t_mapping(")
        .or_else(|| type_name.trim().strip_prefix("mapping("))?
        .strip_suffix(')')?;
    let (_key, value) = inner.split_once(',')?;
    parse_value_type(value.trim())
}

fn decimal_slot_to_hex(slot: &str) -> Option<String> {
    let trimmed = slot.trim();
    if let Some(hex_value) = trimmed.strip_prefix("0x") {
        u128::from_str_radix(hex_value, 16)
            .ok()
            .map(|value| format!("0x{value:x}"))
    } else {
        trimmed
            .parse::<u128>()
            .ok()
            .map(|value| format!("0x{value:x}"))
    }
}

fn sanitize_identifier(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || character == '_' {
            out.push(character);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("symbol");
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

fn unique_name(label: &str, contract: &str, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_identifier(label);
    if used.insert(base.clone()) {
        return base;
    }
    let qualified = format!("{base}_{}", sanitize_identifier(contract));
    if used.insert(qualified.clone()) {
        return qualified;
    }
    let mut suffix = 2u64;
    loop {
        let candidate = format!("{qualified}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

fn unique_invariant_name(base: &str, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_identifier(base);
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = 2u64;
    loop {
        let candidate = format!("{base}_{suffix}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::satori::types::{ContractSummary, StorageLayoutEntry};
    use std::path::PathBuf;

    fn temp_project() -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("satori-autobind-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(root.join("out/Vault.sol")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/Vault.sol"),
            "contract Vault { address constant ADMIN = 0x00000000000000000000000000000000000000bb; }",
        )
        .unwrap();
        let abi = serde_json::json!({
            "abi": [
                {"type": "function", "name": "totalSupply", "stateMutability": "view", "inputs": [], "outputs": [{"name": "", "type": "uint256"}]},
                {"type": "function", "name": "deposit", "stateMutability": "nonpayable", "inputs": [], "outputs": []}
            ]
        });
        std::fs::write(
            root.join("out/Vault.sol/Vault.json"),
            serde_json::to_vec(&abi).unwrap(),
        )
        .unwrap();
        root
    }

    #[test]
    fn binds_storage_abi_and_source_addresses_and_builds_registry() {
        let root = temp_project();
        let project = ProjectModel {
            root: root.clone(),
            project_type: crate::satori::types::ProjectType::Foundry,
            source_files: vec![crate::satori::types::SourceFile {
                path: root.join("src/Vault.sol"),
                relative_path: PathBuf::from("src/Vault.sol"),
                language: "solidity".to_string(),
                content_hash: "test".to_string(),
                bytes: 1,
                text: None,
            }],
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: None,
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: Vec::new(),
        };
        let analysis = StaticAnalysisBundle {
            contracts: vec![ContractSummary {
                name: "Vault".to_string(),
                file: root.join("src/Vault.sol"),
                protocol_hints: Vec::new(),
                functions: Vec::new(),
                inheritance: Vec::new(),
                storage_layout: vec![
                    StorageLayoutEntry {
                        label: "totalSupply".to_string(),
                        slot: "0".to_string(),
                        offset: 0,
                        type_name: "t_uint256".to_string(),
                    },
                    StorageLayoutEntry {
                        label: "balances".to_string(),
                        slot: "1".to_string(),
                        offset: 0,
                        type_name: "t_mapping(t_address,t_uint256)".to_string(),
                    },
                ],
            }],
            ..StaticAnalysisBundle::default()
        };
        let file = derive_invariant_file(
            &project,
            &analysis,
            "0x00000000000000000000000000000000000000aa",
        )
        .unwrap()
        .expect("fixture has enough facts for at least one invariant");
        assert_eq!(file.symbols["totalSupply"].width_bits, Some(256));
        let mapping = &file.symbols["balances"];
        assert_eq!(mapping.kind, "mapping");
        assert!(mapping
            .keys
            .iter()
            .any(|key| key.eq_ignore_ascii_case("0x00000000000000000000000000000000000000aa")));
        assert!(mapping
            .keys
            .iter()
            .any(|key| key.eq_ignore_ascii_case("0x00000000000000000000000000000000000000bb")));
        assert!(file
            .invariants
            .iter()
            .any(|entry| entry.predicate == "totalSupply >= sum(balances)"));
        assert!(file
            .invariants
            .iter()
            .any(|entry| entry.predicate == "totalSupply == ret_totalSupply"));
        assert_eq!(file.build_registry().unwrap().len(), file.invariants.len());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn no_storage_facts_means_no_fabricated_invariant_file() {
        let root = temp_project();
        let project = ProjectModel {
            root: root.clone(),
            project_type: crate::satori::types::ProjectType::Foundry,
            source_files: Vec::new(),
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: None,
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: Vec::new(),
        };
        let analysis = StaticAnalysisBundle::default();
        let file = derive_invariant_file(
            &project,
            &analysis,
            "0x00000000000000000000000000000000000000aa",
        )
        .unwrap();
        assert!(file.is_none());
        let _ = std::fs::remove_dir_all(root);
    }
}
