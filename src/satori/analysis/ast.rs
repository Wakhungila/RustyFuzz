use crate::satori::analysis::criticality::score_function;
use crate::satori::analysis::detectors::detect_in_source;
use crate::satori::fsutil::redact_source_text;
use crate::satori::types::{
    ContractSummary, ExternalCallSummary, FunctionSummary, ProjectModel, ProtocolType, SourceFile,
    StateAccess,
};

pub fn extract_contracts_and_functions(
    project: &ProjectModel,
) -> (Vec<ContractSummary>, Vec<FunctionSummary>) {
    let mut contracts = Vec::new();
    let mut functions = Vec::new();
    for file in &project.source_files {
        let Some(text) = file.text.as_deref() else {
            continue;
        };
        let spans = contract_line_spans(text);
        let lines = text.lines().collect::<Vec<_>>();
        if spans.is_empty() {
            // Fallback for text this heuristic scanner couldn't segment (no
            // recognizable contract/interface/library/abstract-contract
            // declaration, or a mismatched-brace malformed file): treat the
            // whole file as a single unnamed scope, same as the old
            // behaviour, rather than silently emitting nothing.
            contracts.push(ContractSummary {
                name: "UnknownContract".to_string(),
                file: file.relative_path.clone(),
                protocol_hints: protocol_hints(text),
                functions: Vec::new(),
                inheritance: Vec::new(),
                storage_layout: Vec::new(),
            });
        } else {
            for span in &spans {
                let body = lines[span.start_line..=span.end_line.min(lines.len() - 1)].join("\n");
                contracts.push(ContractSummary {
                    name: span.name.clone(),
                    file: file.relative_path.clone(),
                    protocol_hints: protocol_hints(&body),
                    functions: Vec::new(),
                    inheritance: Vec::new(),
                    storage_layout: Vec::new(),
                });
            }
        }
        for function in extract_functions(file, text, &spans) {
            functions.push(function);
        }
    }
    for contract in &mut contracts {
        contract.functions = functions
            .iter()
            .filter(|function| function.contract == contract.name)
            .map(|function| function.id.clone())
            .collect();
    }
    (contracts, functions)
}

/// A single top-level `contract`/`abstract contract`/`interface`/`library`
/// declaration's name and the (0-indexed, inclusive) line range of its body,
/// from the declaration line through the line holding its matching closing
/// brace. Used so a multi-contract file (very common: a vault file that also
/// declares its own minimal token interface, a bridge file with a shared
/// library, ...) attributes each function and each protocol-detection
/// heuristic to the contract it actually belongs to, instead of silently
/// collapsing every declaration in the file onto the first one.
struct ContractSpan {
    name: String,
    start_line: usize,
    end_line: usize,
}

/// Blanks out `// line` and `/* block */` comments and `"..."`/`'...'`
/// string-literal contents (replacing their characters with spaces, never
/// removing a line) so brace-counting below can't be thrown off by a stray
/// `{`/`}` inside a comment or a string -- a real failure mode for the old
/// whole-file-text heuristics this replaces. Line count and line *content
/// outside* comments/strings are preserved exactly; only the contents of
/// comments and string literals are redacted to whitespace.
fn strip_comments_and_strings(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut i = 0usize;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut in_string: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        if in_line_comment {
            out.push(if c == '\n' {
                in_line_comment = false;
                '\n'
            } else {
                ' '
            });
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == '*' && chars.get(i + 1) == Some(&'/') {
                in_block_comment = false;
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            out.push(if c == '\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if let Some(quote) = in_string {
            if c == '\\' && i + 1 < chars.len() {
                out.push(' ');
                out.push(' ');
                i += 2;
                continue;
            }
            if c == quote {
                in_string = None;
                out.push(' ');
                i += 1;
                continue;
            }
            out.push(if c == '\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'/') {
            in_line_comment = true;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if c == '/' && chars.get(i + 1) == Some(&'*') {
            in_block_comment = true;
            out.push(' ');
            out.push(' ');
            i += 2;
            continue;
        }
        if c == '"' || c == '\'' {
            in_string = Some(c);
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Finds every top-level contract/interface/library declaration and its body
/// span. Returns an empty Vec if no declaration is found at all (caller
/// falls back to treating the whole file as one scope), and is conservative
/// about an unresolvable body: a declaration whose closing brace can't be
/// found is given a span running to the end of the file rather than being
/// dropped, so its functions and protocol hints are still attributed
/// somewhere rather than silently lost.
fn contract_line_spans(text: &str) -> Vec<ContractSpan> {
    let cleaned = strip_comments_and_strings(text);
    let clean_lines: Vec<&str> = cleaned.lines().collect();
    // strip_comments_and_strings is 1:1 on newlines, but fall back safely if
    // that invariant is ever violated instead of indexing out of bounds.
    if clean_lines.len() != text.lines().count() {
        return Vec::new();
    }

    let mut spans = Vec::new();
    for (start_line, line) in clean_lines.iter().enumerate() {
        let trimmed = line.trim_start();
        for keyword in ["contract ", "abstract contract ", "interface ", "library "] {
            let Some(rest) = trimmed.strip_prefix(keyword) else {
                continue;
            };
            let name = rest
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .next()
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let mut depth = 0i32;
            let mut opened = false;
            let mut end_line = clean_lines.len() - 1;
            'scan: for (offset, scan_line) in clean_lines[start_line..].iter().enumerate() {
                for ch in scan_line.chars() {
                    match ch {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => {
                            depth -= 1;
                            if opened && depth == 0 {
                                end_line = start_line + offset;
                                break 'scan;
                            }
                        }
                        _ => {}
                    }
                }
            }
            spans.push(ContractSpan {
                name: name.to_string(),
                start_line,
                end_line,
            });
            // A line can only open one declaration (`contract Foo is Bar {`
            // never also starts `interface Baz {` on the same line), so stop
            // checking the remaining keywords for this line once one hits.
            break;
        }
    }
    spans
}

fn contract_name_for_line(spans: &[ContractSpan], line_idx: usize) -> Option<&str> {
    spans
        .iter()
        .find(|span| span.start_line <= line_idx && line_idx <= span.end_line)
        .map(|span| span.name.as_str())
}

fn extract_functions(
    file: &SourceFile,
    text: &str,
    spans: &[ContractSpan],
) -> Vec<FunctionSummary> {
    let mut result = Vec::new();
    let lines = text.lines().collect::<Vec<_>>();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with("function ") && !trimmed.starts_with("constructor(") {
            continue;
        }
        let contract = contract_name_for_line(spans, idx)
            .map(str::to_string)
            .unwrap_or_else(|| "UnknownContract".to_string());
        let raw_snippet = lines[idx..lines.len().min(idx + 18)].join("\n");
        let snippet = redact_source_text(&raw_snippet);
        // A parameter list may span several lines; keep joining until the
        // parentheses balance so the signature is never cut short.
        let mut header = trimmed.to_string();
        let mut end = idx;
        while paren_depth(&header) > 0 && end + 1 < lines.len() {
            end += 1;
            header.push(' ');
            header.push_str(lines[end].trim());
        }
        let signature = signature_from_header(&header);
        let name = function_name_from_signature(&signature);
        let selector = selector_for_signature(&signature);
        let detectors = detect_in_snippet(&raw_snippet, file);
        let mut summary = FunctionSummary {
            id: format!("{}::{}", contract, signature),
            contract: contract.clone(),
            name,
            signature,
            selector,
            file: file.relative_path.clone(),
            visibility: visibility(trimmed).to_string(),
            mutability: mutability(trimmed).to_string(),
            modifiers: modifiers(trimmed),
            source_snippet: snippet.clone(),
            reads: state_accesses(&snippet, "read"),
            writes: state_accesses(&snippet, "write"),
            internal_calls: Vec::new(),
            external_calls: external_calls(&snippet),
            detector_signals: detectors,
            criticality_score: 0.0,
        };
        summary.criticality_score = score_function(&summary);
        result.push(summary);
    }
    result
}

fn detect_in_snippet(
    snippet: &str,
    file: &SourceFile,
) -> Vec<crate::satori::types::DetectorSignal> {
    let mut copy = file.clone();
    copy.text = Some(snippet.to_string());
    detect_in_source(&copy)
}

/// Net parenthesis depth of a header fragment.
fn paren_depth(text: &str) -> i32 {
    let mut depth = 0i32;
    for character in text.chars() {
        match character {
            '(' => depth += 1,
            ')' => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// Index of the parenthesis matching the one at `open`.
fn matching_paren(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0i32;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        match byte {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Extracts the canonical Solidity signature of a function declaration.
///
/// The signature is the part a 4-byte selector is derived from, so it must
/// carry the complete parameter *types*: `approve(address,uint256)`, never
/// `approve(address`. Parameter names, storage locations and `indexed` are
/// dropped, and the `uint`/`int` aliases are widened to their canonical form.
fn signature_from_header(header: &str) -> String {
    let header = header.split('{').next().unwrap_or(header).trim();
    if header.starts_with("constructor(") {
        return "constructor()".to_string();
    }
    let rest = header.strip_prefix("function ").unwrap_or(header);
    let Some(open) = rest.find('(') else {
        return rest
            .split_whitespace()
            .next()
            .unwrap_or("unknown()")
            .to_string();
    };
    let Some(close) = matching_paren(rest, open) else {
        return "unknown()".to_string();
    };
    let name = rest[..open].trim();
    if name.is_empty() {
        return "unknown()".to_string();
    }
    let parameters = canonical_parameters(&rest[open + 1..close]);
    format!("{name}({parameters})")
}

/// Canonicalises a parameter list into comma-separated ABI types.
fn canonical_parameters(parameters: &str) -> String {
    split_top_level(parameters, ',')
        .iter()
        .map(|parameter| canonical_parameter_type(parameter))
        .filter(|parameter| !parameter.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// Canonical ABI type of a single parameter declaration.
fn canonical_parameter_type(parameter: &str) -> String {
    let cleaned = strip_parameter_noise(parameter);
    if cleaned.is_empty() {
        return String::new();
    }
    // `mapping(address => uint256) balances`: the type ends with the mapping
    // expression; the trailing identifier is the parameter name.
    if let Some(open) = cleaned.find('(') {
        if cleaned[..open].trim_end().ends_with("mapping") {
            if let Some(close) = matching_paren(&cleaned, open) {
                let mapping = cleaned[..=close].replace(' ', "");
                return widen_builtin_alias(&mapping);
            }
        }
    }
    // Tuple parameter: `(address owner, uint256 amount) vault`.
    if cleaned.starts_with('(') {
        if let Some(close) = matching_paren(&cleaned, 0) {
            let tuple = &cleaned[1..close];
            let inner = canonical_parameters(tuple);
            if inner.is_empty() {
                return String::new();
            }
            return format!("({inner})");
        }
    }
    let tokens = cleaned.split_whitespace().collect::<Vec<_>>();
    // The last token is the parameter name unless the declaration only
    // carries a type.
    let type_tokens = if tokens.len() > 1 {
        &tokens[..tokens.len() - 1]
    } else {
        &tokens[..]
    };
    let type_text = type_tokens.join("").replace(' ', "");
    widen_builtin_alias(&type_text)
}

/// Removes storage-location and data-location keywords from a declaration.
fn strip_parameter_noise(parameter: &str) -> String {
    let mut out = String::new();
    for token in parameter.split_whitespace() {
        if matches!(
            token,
            "memory" | "calldata" | "storage" | "indexed" | "payable"
        ) {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(token);
    }
    out
}

/// Widens the `uint`/`int` aliases to their canonical ABI spelling.
fn widen_builtin_alias(type_text: &str) -> String {
    let mut out = String::with_capacity(type_text.len());
    let mut rest = type_text;
    while let Some(index) = rest.find("uint") {
        let (before, after) = rest.split_at(index);
        out.push_str(before);
        let tail = &after[4..];
        let digits = tail
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .count();
        if digits == 0 {
            out.push_str("uint256");
        } else {
            out.push_str("uint");
            out.push_str(&tail[..digits]);
        }
        rest = &tail[digits..];
    }
    out.push_str(rest);

    let mut widened = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(index) = rest.find("int") {
        let (before, after) = rest.split_at(index);
        widened.push_str(before);
        let tail = &after[3..];
        let digits = tail
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .count();
        if digits == 0 {
            widened.push_str("int256");
        } else {
            widened.push_str("int");
            widened.push_str(&tail[..digits]);
        }
        rest = &tail[digits..];
    }
    widened.push_str(rest);
    widened
}

/// Splits on `separator`, ignoring separators nested in parentheses.
fn split_top_level(text: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut current = String::new();
    for character in text.chars() {
        match character {
            '(' => {
                depth += 1;
                current.push(character);
            }
            ')' => {
                depth -= 1;
                current.push(character);
            }
            _ if character == separator && depth == 0 => {
                parts.push(current.trim().to_string());
                current = String::new();
            }
            _ => current.push(character),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_string());
    }
    parts
}

/// 4-byte selector of a canonical signature, as `0x` + 8 hex characters.
fn selector_for_signature(signature: &str) -> Option<String> {
    if signature.is_empty() || signature == "unknown()" {
        return None;
    }
    let hash = rustyfuzz_evm::keccak256(signature.as_bytes());
    Some(format!("0x{}", hex::encode(&hash[..4])))
}

fn function_name_from_signature(signature: &str) -> String {
    signature
        .split('(')
        .next()
        .unwrap_or(signature)
        .trim()
        .to_string()
}

fn visibility(line: &str) -> &'static str {
    if line.contains(" external") {
        "external"
    } else if line.contains(" public") {
        "public"
    } else if line.contains(" internal") {
        "internal"
    } else if line.contains(" private") {
        "private"
    } else {
        "unknown"
    }
}

fn mutability(line: &str) -> &'static str {
    if line.contains(" view") {
        "view"
    } else if line.contains(" pure") {
        "pure"
    } else if line.contains(" payable") {
        "payable"
    } else {
        "nonpayable"
    }
}

fn modifiers(line: &str) -> Vec<String> {
    [
        "onlyOwner",
        "onlyRole",
        "initializer",
        "reinitializer",
        "nonReentrant",
        "whenNotPaused",
    ]
    .iter()
    .filter(|modifier| line.contains(**modifier))
    .map(|modifier| modifier.to_string())
    .collect()
}

fn state_accesses(snippet: &str, access_type: &str) -> Vec<StateAccess> {
    let lower = snippet.to_ascii_lowercase();
    let names = [
        "balance",
        "shares",
        "totalsupply",
        "totalassets",
        "reserve",
        "debt",
        "collateral",
        "allowance",
        "owner",
        "admin",
    ];
    names
        .iter()
        .filter(|name| lower.contains(**name))
        .map(|name| StateAccess {
            name: name.to_string(),
            access_type: access_type.to_string(),
            evidence: format!("snippet contains `{name}`"),
        })
        .collect()
}

fn external_calls(snippet: &str) -> Vec<ExternalCallSummary> {
    let lower = snippet.to_ascii_lowercase();
    [
        ".call",
        "delegatecall",
        "staticcall",
        "transferfrom",
        "safetransfer",
        "latestrounddata",
    ]
    .iter()
    .filter(|needle| lower.contains(**needle))
    .map(|needle| ExternalCallSummary {
        target: "unknown".to_string(),
        call_type: needle.trim_start_matches('.').to_string(),
        evidence: format!("snippet contains `{needle}`"),
    })
    .collect()
}

pub(crate) fn protocol_hints(text: &str) -> Vec<ProtocolType> {
    let lower = text.to_ascii_lowercase();
    let mut hints = Vec::new();
    if lower.contains("totalassets") || lower.contains("converttoassets") {
        hints.push(ProtocolType::ERC4626Vault);
    }
    if lower.contains("getreserves") || lower.contains("swap") || lower.contains("skim") {
        hints.push(ProtocolType::AMM);
    }
    if lower.contains("borrow") || lower.contains("liquidate") || lower.contains("collateral") {
        hints.push(ProtocolType::LendingMarket);
    }
    if lower.contains("latestanswer") || lower.contains("latestrounddata") {
        hints.push(ProtocolType::Oracle);
    }
    if lower.contains("upgradeto") || lower.contains("initializer") {
        hints.push(ProtocolType::Upgradeability);
    }
    // A bare fungible-token implementation: declares its own balance/supply
    // bookkeeping and a transfer surface, rather than merely calling a
    // token it imports (which would already be caught by detectors.rs'
    // separate "token_transfer" detector signal without this hint).
    let looks_like_token_ledger = lower.contains("totalsupply") && lower.contains("balanceof");
    let has_transfer_surface =
        lower.contains("function transfer(") || lower.contains("function transferfrom(");
    if looks_like_token_ledger && has_transfer_surface {
        hints.push(ProtocolType::ERC20);
    }
    // Cross-domain message/value relay: a replayable message identifier, an
    // explicit cross-chain vocabulary, or a finalize-style entrypoint paired
    // with a processed/consumed flag are all structural bridge signals that
    // don't depend on the contract happening to be named "Bridge".
    if lower.contains("messagehash")
        || lower.contains("crosschain")
        || lower.contains("cross-chain")
        || lower.contains("relayer")
        || (lower.contains("finalize(") && lower.contains("processed"))
    {
        hints.push(ProtocolType::Bridge);
    }
    let has_stake_surface =
        lower.contains("function stake(") || lower.contains("function unstake(");
    if has_stake_surface || lower.contains("rewardrate") || lower.contains("rewardspersecond") {
        hints.push(ProtocolType::Staking);
    }
    // Liquid staking specifically: a stake/unstake surface combined with a
    // rebasing/exchange-rate mechanism that turns a stake into a tradeable,
    // appreciating receipt token (what makes it "liquid" rather than a plain
    // lock-up staking contract).
    if has_stake_surface
        && (lower.contains("exchangerate")
            || lower.contains("rebase")
            || lower.contains("sharesof")
            || lower.contains("pricepershare"))
    {
        hints.push(ProtocolType::LiquidStaking);
    }
    if lower.contains("function propose(")
        || lower.contains("quorum")
        || (lower.contains("function vote(") && lower.contains("proposal"))
    {
        hints.push(ProtocolType::Governance);
    }
    if lower.contains("openposition")
        || lower.contains("fundingrate")
        || (lower.contains("leverage") && lower.contains("margin"))
    {
        hints.push(ProtocolType::Perps);
    }
    if lower.contains("strike")
        && (lower.contains("function exercise(")
            || lower.contains("premium")
            || lower.contains("expiry"))
    {
        hints.push(ProtocolType::Options);
    }
    if hints.is_empty() {
        hints.push(ProtocolType::Unknown);
    }
    hints
}

/// Deduplicated, deterministic union of every contract's own protocol hints
/// in a project, for the repo-level `detected_protocol_hints` summary. Falls
/// back to `[Unknown]` only when truly nothing was recognized anywhere --
/// never silently discards real hints the per-contract analysis found, which
/// is the bug this replaces (the project-level summary used to be fixed at
/// ingest time, before any contract had even been parsed, and nothing ever
/// updated it afterward).
pub fn aggregate_protocol_hints(contracts: &[ContractSummary]) -> Vec<ProtocolType> {
    let mut found: Vec<ProtocolType> = contracts
        .iter()
        .flat_map(|contract| contract.protocol_hints.iter().cloned())
        .filter(|hint| *hint != ProtocolType::Unknown)
        .collect();
    found.sort();
    found.dedup();
    if found.is_empty() {
        found.push(ProtocolType::Unknown);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn function_snippets_redact_source_secrets_before_analysis_output() {
        let file = SourceFile {
            path: PathBuf::from("Vault.sol"),
            relative_path: PathBuf::from("Vault.sol"),
            language: "solidity".to_string(),
            content_hash: "x".to_string(),
            bytes: 1,
            text: Some(
                "contract Vault {\n    function deposit() external {\n        string private_key = \"source-secret\";\n    }\n}"
                    .to_string(),
            ),
        };
        let (contracts, functions) = extract_contracts_and_functions(&ProjectModel {
            root: PathBuf::from("."),
            project_type: crate::satori::types::ProjectType::Solidity,
            source_files: vec![file],
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: None,
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: Vec::new(),
        });
        assert_eq!(contracts.len(), 1);
        assert_eq!(functions.len(), 1);
        assert!(!functions[0].source_snippet.contains("source-secret"));
        assert!(functions[0].source_snippet.contains("<redacted>"));
    }

    fn summarize(source: &str) -> Vec<FunctionSummary> {
        summarize_all(source).1
    }

    fn summarize_all(source: &str) -> (Vec<ContractSummary>, Vec<FunctionSummary>) {
        let file = SourceFile {
            path: PathBuf::from("Vault.sol"),
            relative_path: PathBuf::from("Vault.sol"),
            language: "solidity".to_string(),
            content_hash: "x".to_string(),
            bytes: 1,
            text: Some(source.to_string()),
        };
        extract_contracts_and_functions(&ProjectModel {
            root: PathBuf::from("."),
            project_type: crate::satori::types::ProjectType::Solidity,
            source_files: vec![file],
            test_files: Vec::new(),
            docs: Vec::new(),
            foundry_toml: None,
            hardhat_config: None,
            package_json: None,
            remappings: None,
            detected_protocols: Vec::new(),
        })
    }

    #[test]
    fn functions_in_a_multi_contract_file_are_attributed_to_their_own_contract() {
        let source = "contract TokenA {\n\
             \x20   mapping(address => uint256) public balanceOf;\n\
             \x20   function transfer(address to, uint256 amount) external {}\n\
             }\n\
             contract TokenB {\n\
             \x20   mapping(address => uint256) public balanceOf;\n\
             \x20   function transfer(address to, uint256 amount) external {}\n\
             }\n";
        let (contracts, functions) = summarize_all(source);
        assert_eq!(contracts.len(), 2);
        assert_eq!(contracts[0].name, "TokenA");
        assert_eq!(contracts[1].name, "TokenB");
        assert_eq!(functions.len(), 2);
        // Before the fix, extract_functions attributed every function in a
        // multi-contract file to contracts.first() -- both of these would
        // have been "TokenA::transfer(address,uint256)".
        assert_eq!(functions[0].contract, "TokenA");
        assert_eq!(functions[1].contract, "TokenB");
        assert!(contracts[0].functions.contains(&functions[0].id));
        assert!(contracts[1].functions.contains(&functions[1].id));
        assert!(!contracts[0].functions.contains(&functions[1].id));
    }

    #[test]
    fn a_closing_brace_inside_a_comment_or_string_does_not_corrupt_contract_spans() {
        // The declaration body contains a `}` inside a line comment, a block
        // comment, and a string literal before its real closing brace. A
        // naive brace counter that doesn't strip comments/strings would close
        // the contract early and misattribute `realFunction` to whatever
        // comes next (or attribute it to no contract at all).
        let source = "contract Tricky {\n\
             \x20   // a comment with a stray } brace\n\
             \x20   /* a block comment\n\
             \x20      with a stray } brace */\n\
             \x20   string constant NOTE = \"text with a stray } brace\";\n\
             \x20   function realFunction() external {}\n\
             }\n\
             contract AfterTricky {\n\
             \x20   function afterFunction() external {}\n\
             }\n";
        let (contracts, functions) = summarize_all(source);
        assert_eq!(contracts.len(), 2);
        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].contract, "Tricky");
        assert_eq!(functions[0].name, "realFunction");
        assert_eq!(functions[1].contract, "AfterTricky");
        assert_eq!(functions[1].name, "afterFunction");
    }

    #[test]
    fn protocol_hints_recognize_erc20_bridge_staking_governance_perps_and_options() {
        let (contracts, _) = summarize_all(
            "contract PlainToken {\n\
             \x20   mapping(address => uint256) public balanceOf;\n\
             \x20   uint256 public totalSupply;\n\
             \x20   function transfer(address to, uint256 amount) external {}\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::ERC20]);

        let (contracts, _) = summarize_all(
            "contract MessageBridge {\n\
             \x20   mapping(bytes32 => bool) public processed;\n\
             \x20   function finalize(bytes32 messageHash) external {}\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::Bridge]);

        let (contracts, _) = summarize_all(
            "contract RewardStaking {\n\
             \x20   function stake(uint256 amount) external {}\n\
             \x20   function unstake(uint256 amount) external {}\n\
             \x20   uint256 public rewardRate;\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::Staking]);

        let (contracts, _) = summarize_all(
            "contract LiquidPool {\n\
             \x20   function stake(uint256 amount) external {}\n\
             \x20   function unstake(uint256 amount) external {}\n\
             \x20   uint256 public exchangeRate;\n\
             }\n",
        );
        assert_eq!(
            contracts[0].protocol_hints,
            vec![ProtocolType::Staking, ProtocolType::LiquidStaking]
        );

        let (contracts, _) = summarize_all(
            "contract DAO {\n\
             \x20   function propose(bytes calldata data) external {}\n\
             \x20   uint256 public quorum;\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::Governance]);

        let (contracts, _) = summarize_all(
            "contract Perp {\n\
             \x20   function openPosition(uint256 size) external {}\n\
             \x20   uint256 public fundingRate;\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::Perps]);

        let (contracts, _) = summarize_all(
            "contract OptionBook {\n\
             \x20   uint256 public strike;\n\
             \x20   uint256 public expiry;\n\
             \x20   function exercise() external {}\n\
             }\n",
        );
        assert_eq!(contracts[0].protocol_hints, vec![ProtocolType::Options]);
    }

    #[test]
    fn aggregate_protocol_hints_dedupes_across_contracts_and_falls_back_to_unknown() {
        let token = ContractSummary {
            name: "A".to_string(),
            file: PathBuf::from("A.sol"),
            protocol_hints: vec![ProtocolType::ERC20],
            functions: Vec::new(),
            inheritance: Vec::new(),
            storage_layout: Vec::new(),
        };
        let token_again = ContractSummary {
            name: "B".to_string(),
            file: PathBuf::from("B.sol"),
            protocol_hints: vec![ProtocolType::ERC20],
            functions: Vec::new(),
            inheritance: Vec::new(),
            storage_layout: Vec::new(),
        };
        let bridge = ContractSummary {
            name: "C".to_string(),
            file: PathBuf::from("C.sol"),
            protocol_hints: vec![ProtocolType::Bridge],
            functions: Vec::new(),
            inheritance: Vec::new(),
            storage_layout: Vec::new(),
        };
        let mut hints = aggregate_protocol_hints(&[token, token_again, bridge]);
        hints.sort();
        let mut expected = vec![ProtocolType::ERC20, ProtocolType::Bridge];
        expected.sort();
        assert_eq!(hints, expected);

        let unknown_only = ContractSummary {
            name: "D".to_string(),
            file: PathBuf::from("D.sol"),
            protocol_hints: vec![ProtocolType::Unknown],
            functions: Vec::new(),
            inheritance: Vec::new(),
            storage_layout: Vec::new(),
        };
        assert_eq!(
            aggregate_protocol_hints(&[unknown_only]),
            vec![ProtocolType::Unknown]
        );
    }

    #[test]
    fn signature_keeps_the_full_parameter_list() {
        let functions = summarize(
            "contract Vault {\n\
             \x20   function approve(address spender, uint256 amount) external returns (bool) {\n\
             \x20       return true;\n\
             \x20   }\n\
             }\n",
        );
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].signature, "approve(address,uint256)");
        assert_eq!(functions[0].name, "approve");
    }

    #[test]
    fn signature_spanning_multiple_lines_is_not_truncated() {
        let functions = summarize(
            "contract Vault {\n\
             \x20   function addCollateral(\n\
             \x20       address token,\n\
             \x20       uint256 amount\n\
             \x20   ) external {\n\
             \x20   }\n\
             }\n",
        );
        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].signature, "addCollateral(address,uint256)");
    }

    #[test]
    fn signature_drops_parameter_names_and_storage_locations() {
        let functions = summarize(
            "contract Vault {\n\
             \x20   function store(bytes calldata data, bool flag) external {}\n\
             \x20   function widen(uint amount, int delta) external {}\n\
             \x20   function table(mapping(address => uint256) balances) external {}\n\
             }\n",
        );
        let signatures = functions
            .iter()
            .map(|function| function.signature.as_str())
            .collect::<Vec<_>>();
        assert!(signatures.contains(&"store(bytes,bool)"), "{signatures:?}");
        assert!(
            signatures.contains(&"widen(uint256,int256)"),
            "{signatures:?}"
        );
        assert!(
            signatures.contains(&"table(mapping(address=>uint256))"),
            "{signatures:?}"
        );
    }

    #[test]
    fn selector_matches_the_known_approve_selector() {
        let functions = summarize(
            "contract Vault {\n\
             \x20   function approve(address spender, uint256 amount) external {}\n\
             }\n",
        );
        // keccak256("approve(address,uint256)")[..4] == 0x095ea7b3
        assert_eq!(functions[0].selector.as_deref(), Some("0x095ea7b3"));
    }

    #[test]
    fn selector_is_absent_for_unparseable_declarations() {
        let functions = summarize("contract Vault {\n    function broken(\n}\n");
        assert!(functions[0].selector.is_none());
    }
}
