//! Per-command handlers. Each `Command` variant maps to one handler body.
//!
//! Stage 4D: business logic stays testable inside the binary; `main.rs`
//! remains a thin parse-and-dispatch entry point.

use super::commands::{Command, JobCommand};
use super::helpers::*;
use alloy::providers::Provider;
use anyhow::Context;
use libafl_bolts::core_affinity::Cores;

use revm::database::CacheDB;
use revm::database_interface::DatabaseRef;
use revm::primitives::Address;
use rusty_fuzz::common::fs_security::{validate_filesystem_identifier, validate_job_bounds};
use rusty_fuzz::common::oracle::{ProtocolOraclePack, ReentrancyOracle, VulnType};
use rusty_fuzz::common::verifier::ReplayVerifier;
use rusty_fuzz::engine::abi_ingest::{ingest_abi_file, write_abi_cache};
use rusty_fuzz::engine::benchmark::ValidationRunner;
use rusty_fuzz::engine::bytecode_analysis::analyze_bytecode;
use rusty_fuzz::engine::fork_setup::ForkSetupDiscoverer;
use rusty_fuzz::engine::foundry_ingest::FoundryHarnessManifest;
use rusty_fuzz::engine::invariant_manifest::TargetInvariantManifest;
use rusty_fuzz::engine::minimizer::Minimizer;
use rusty_fuzz::engine::promotion::{promote_finding_artifact, PromotionConfig, PromotionRequest};
use rusty_fuzz::engine::seed_intelligence::SeedIntelligence;
use rusty_fuzz::evm::corpus::{CampaignArtifactRecord, PersistentCorpus};
use rusty_fuzz::evm::fork::configured_provider;
use rusty_fuzz::evm::seed_ingester::{
    seed_abi_functions, MainnetSeed, MainnetSeedBundle, MainnetSeedConfig, SeedIngester,
    SeedMetadata, SeedScanMode,
};
use rustyfuzz_evm::executor::EvmExecutor;
use rustyfuzz_evm::fork_db::ForkDb;
use rustyfuzz_evm::inspector::MAP_SIZE;
use rustyfuzz_evm::rpc_url::validate_production_rpc_url;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

/// Executes a non-Satori command against the loaded config.
pub async fn run(command: Command) -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let config = rusty_fuzz::config::Config::load("config.toml")?;
    let _config_ref = &config;
    // `target` is the zero-config entry point. Rather than duplicating the campaign
    // wiring below, it translates itself into the equivalent `Fuzz` command and falls
    // through to the same code. Duplicating that arm would guarantee the two drift.
    let command = match command {
        Command::Target {
            address,
            rpc_url,
            fork_block,
            duration_secs,
            max_execs,
            rng_seed,
            invariants,
        } => Command::Fuzz {
            chain: None,
            contract: Some(address),
            rpc_url: Some(rpc_url),
            fork_block,
            invariants,
            hardened_defi: true,
            single_process: true,
            cores: None,
            deterministic: true,
            rng_seed: Some(rng_seed),
            bounded_search: true,
            seed_file: None,
            require_seed_bundle: false,
            require_rpc_fork: true,
            allow_synthetic_fallback: false,
            attacker_harness: false,
            fixture: None,
            seed_inputs: None,
            auto_symseed_budget_secs: None,
            foundry_project: None,
            foundry_test: None,
            compact_fork_state: true,
            abi: None,
            max_execs,
            duration_secs: Some(duration_secs),
            wall_timeout_secs: None,
            unbounded: false,
            artifact_limit: None,
            campaign_id: None,
            no_synthetic_fallback: true,
            min_finding_confidence: 0,
            promote_findings: true,
            no_promote_findings: false,
            require_replay_for_report: false,
            require_poc_for_confirmed: false,
            strict_proof: false,
            no_synthetic_proof: false,
            require_foundry_poc: false,
            require_minimized: false,
            reject_heuristics: false,
            max_finding_noise: None,
            poc_out: None,
            promotion_limit: None,
        },
        other => other,
    };

    // `Target` was rewritten above, so it cannot reach here.
    #[allow(unreachable_patterns)]
    match command {
        // Unreachable: rewritten into `Fuzz` by the normalisation above.
        Command::Target { .. } => unreachable!("Target is normalised before dispatch"),
        Command::Fuzz {
            chain,
            contract,
            rpc_url,
            fork_block,
            invariants,
            hardened_defi,
            single_process,
            cores,
            deterministic,
            rng_seed,
            bounded_search,
            seed_file,
            require_seed_bundle,
            require_rpc_fork,
            allow_synthetic_fallback,
            attacker_harness,
            fixture,
            seed_inputs,
            auto_symseed_budget_secs,
            foundry_project,
            foundry_test,
            compact_fork_state,
            abi,
            max_execs,
            duration_secs,
            wall_timeout_secs,
            unbounded,
            artifact_limit,
            campaign_id,
            no_synthetic_fallback,
            min_finding_confidence,
            promote_findings,
            no_promote_findings,
            require_replay_for_report,
            require_poc_for_confirmed,
            strict_proof,
            no_synthetic_proof,
            require_foundry_poc,
            require_minimized,
            reject_heuristics,
            max_finding_noise,
            poc_out,
            promotion_limit,
        } => {
            // Apply CLI overrides before anything reads the config, so a caller cannot
            // accidentally use the shared file's endpoint while believing it passed
            // `--rpc-url`. `config` is shadowed rather than mutated so the intent is
            // visible at the top of the arm.
            let config = {
                let mut config = config;
                if let Some(url) = rpc_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                    config.rpc_url = url.to_string();
                }
                if let Some(block) = fork_block {
                    config.fork_block = Some(block);
                }
                config
            };
            if rpc_url.is_none() && fork_block.is_some() {
                anyhow::bail!(
                    "--fork-block was given without --rpc-url; the block would be pinned \
                     against the shared config's endpoint, which is almost never intended"
                );
            }

            // Invariant file validation (target match against --contract) happens after
            // raw_target is resolved below; see the check after target_contract parsing.

            let effective_chain = chain
                .as_deref()
                .unwrap_or(config.chain.as_str())
                .trim()
                .to_ascii_lowercase();
            let raw_target = match contract.as_deref() {
                Some(target) if target.trim().is_empty() => {
                    anyhow::bail!(
                        "--contract was provided but empty; export TARGET first or pass a 0x-prefixed 20-byte address"
                    );
                }
                Some(target) => Some(target.trim()),
                None => config
                    .target_contract
                    .as_deref()
                    .map(str::trim)
                    .filter(|target| !target.is_empty()),
            };
            let target_contract = raw_target
                .map(Address::from_str)
                .transpose()
                .map_err(|err| {
                    anyhow::anyhow!(
                        "invalid --contract/target_contract address; got {:?}: {err}",
                        raw_target.unwrap_or("")
                    )
                })?;
            // If --fixture is set without --contract, derive the target from the
            // fixture so the campaign knows which contract to fuzz.
            let foundry_bootstrap = match foundry_project.as_deref() {
                Some(root) => {
                    let bootstrap = rusty_fuzz::engine::foundry_project::bootstrap(
                        root,
                        foundry_test.as_deref(),
                    )?;
                    println!(
                        "Foundry project: test contract {} at {:?}; {} contract(s) created by setUp; \
                         invariants: {:?}; default target {:?}",
                        bootstrap.test_contract_name,
                        bootstrap.test_contract,
                        bootstrap.deployed.len().saturating_sub(1),
                        bootstrap
                            .invariants
                            .functions
                            .iter()
                            .map(|f| f.name.as_str())
                            .collect::<Vec<_>>(),
                        bootstrap.state.target,
                    );
                    for (address, name) in &bootstrap.identified {
                        println!("  {address:?} = {name}");
                    }
                    Some(std::sync::Arc::new(bootstrap))
                }
                None => None,
            };

            let mut invariants_path = invariants.clone();
            // Turnkey auto-generation of predicate invariants: when no invariant
            // file was given and a Foundry project is available, run the Satori
            // ingest + autobind pipeline to derive one from storage layout and
            // ABI. Best-effort: a failure is logged and the run continues
            // without predicate invariants rather than aborting.
            if invariants_path.is_none()
                && foundry_project.is_some()
            {
                let root = std::path::Path::new(foundry_project.as_deref().unwrap());
                let run_dir = std::env::temp_dir().join(format!(
                    "rustyfuzz-autoinv-{}",
                    uuid::Uuid::new_v4()
                ));
                if std::fs::create_dir_all(&run_dir).is_ok() {
                    let target = target_contract
                        .or_else(|| foundry_bootstrap.as_ref().map(|b| b.state.target));
                    match (|| -> anyhow::Result<()> {
                        let project = rusty_fuzz::satori::ingest::project::ingest_project(
                            root, &run_dir,
                        )?;
                        let analysis = rusty_fuzz::satori::analysis::analyze_project(
                            &project, &run_dir, false, false,
                        )?;
                        if let Some(t) = target {
                            if let Some(file) = rusty_fuzz::satori::analysis::autobind::derive_invariant_file(
                                &project, &analysis, &t.to_string(),
                            )? {
                                if !file.invariants.is_empty() {
                                    let path = run_dir.join("invariants.json");
                                    std::fs::write(
                                        &path,
                                        serde_json::to_string_pretty(&file)?,
                                    )?;
                                    println!(
                                        "Auto-generated invariants: {} (rules={})",
                                        path.display(),
                                        file.invariants.len()
                                    );
                                    invariants_path =
                                        Some(path.to_string_lossy().into_owned());
                                }
                            }
                        }
                        Ok(())
                    })() {
                        Ok(()) => {}
                        Err(err) => {
                            eprintln!("auto-invariant generation failed (continuing): {err:#}");
                        }
                    }
                }
            }

            let target_contract = if target_contract.is_none() {
                if let Some(bootstrap) = foundry_bootstrap.as_ref() {
                    Some(bootstrap.state.target)
                } else if let Some(fixture_path) = fixture.as_deref() {
                    let state =
                        rusty_fuzz::engine::executable_fixture::ExecutableFixture::load_for_fuzz(
                            std::path::Path::new(fixture_path),
                        )?;
                    Some(state.target)
                } else {
                    None
                }
            } else {
                target_contract
            };
            // Validate the invariant and its target before fork or campaign work.
            if let Some(path) = invariants.as_deref() {
                let invariants_path = std::path::Path::new(path);
                let file =
                    rusty_fuzz::engine::invariant_file::InvariantFile::load(invariants_path)?;
                // In fixture mode, invariant symbols may name a victim contract
                // while --contract targets the attacker entry point. Any account
                // present in the fixture is a valid binding scope.
                let mut allowed_contracts = Vec::new();
                if let Some(fixture_path) = fixture.as_deref() {
                    let state = rusty_fuzz::engine::executable_fixture::ExecutableFixture::load_for_fuzz(
                        std::path::Path::new(fixture_path),
                    )?;
                    allowed_contracts.extend(state.accounts.iter().map(|a| a.address));
                }
                file.validate_target_allowing(target_contract, &allowed_contracts)?;
                file.build_registry()?;
            }
            println!(
                "Starting fuzz campaign on {:?} for contract {:?}",
                chain,
                target_contract.map(|address| address.to_string())
            );
            std::io::stdout().flush()?;
            let mut hardened_defi_config = config.hardened_defi.clone();
            if hardened_defi {
                hardened_defi_config.enabled = true;
            }
            if single_process {
                hardened_defi_config.single_process = true;
            }
            let cores = cores
                .as_deref()
                .map(Cores::from_cmdline)
                .transpose()
                .map_err(|err| anyhow::anyhow!("invalid --cores value: {err}"))?;
            if deterministic {
                hardened_defi_config.deterministic = true;
            }
            if rng_seed.is_some() {
                hardened_defi_config.rng_seed = rng_seed;
                hardened_defi_config.deterministic = true;
            }
            if bounded_search {
                hardened_defi_config.enable_bounded_search = true;
            }
            if seed_file.is_some() {
                hardened_defi_config.historical_seed_file = seed_file;
            }
            let (max_execs, duration_secs) =
                resolve_campaign_bounds(max_execs, duration_secs, unbounded)?;
            let promotion_enabled = if no_promote_findings {
                false
            } else {
                promote_findings
                    || hardened_defi_config.single_process
                    || max_execs.is_some()
                    || duration_secs.is_some()
            };
            println!(
                "Campaign controls: mode={}, max_execs={:?}, duration_secs={:?}, single_process={}, synthetic_fallback={}, promotion={}",
                if unbounded { "unbounded" } else { "bounded" },
                max_execs,
                duration_secs,
                hardened_defi_config.single_process,
                !no_synthetic_fallback
                    && (config.allow_synthetic_fallback || allow_synthetic_fallback),
                promotion_enabled
            );
            std::io::stdout().flush()?;
            let campaign_id_value =
                campaign_id.unwrap_or_else(|| format!("run-{}", Uuid::new_v4()));
            let sanitized_campaign_id = Some(sanitize_campaign_id(&campaign_id_value));
            let campaign_corpus_dir = sanitized_campaign_id
                .as_ref()
                .map(|id| format!("{}/{}", config.corpus_dir, id))
                .unwrap_or_else(|| config.corpus_dir.clone());
            let campaign_report_dir = sanitized_campaign_id
                .as_ref()
                .map(|id| format!("{}/{}", config.report_dir, id))
                .unwrap_or_else(|| config.report_dir.clone());
            let seed_bundle_required = config.require_seed_bundle || require_seed_bundle;
            let synthetic_fallback_allowed = !no_synthetic_fallback
                && (config.allow_synthetic_fallback || allow_synthetic_fallback);
            if let Some(bundle_id) = config.mainnet_seed_bundle.as_deref() {
                let global_corpus = PersistentCorpus::new(&config.corpus_dir)?;
                if let Some(bundle) =
                    rusty_fuzz::engine::fuzz_engine::load_configured_seed_bundle_for_startup(
                        &global_corpus,
                        bundle_id,
                        target_contract,
                        seed_bundle_required,
                        synthetic_fallback_allowed,
                    )?
                {
                    let campaign_corpus = PersistentCorpus::new(&campaign_corpus_dir)?;
                    campaign_corpus.persist_mainnet_seed_bundle(bundle_id, &bundle)?;
                }
            }
            // Stage 4A: capture provenance before config values are moved into
            // the engine Config. Additive only; campaign behavior unchanged.
            let manifest_run_id = sanitized_campaign_id
                .clone()
                .expect("campaign identity is generated before manifest creation");
            let manifest_fork_block = config.fork_block;
            let manifest_rpc = rustyfuzz_artifacts::sanitize_rpc_endpoint(&config.rpc_url);
            let manifest_rng_seed = hardened_defi_config.rng_seed;
            let manifest_deterministic = hardened_defi_config.deterministic;
            let manifest_synthetic_fallback = synthetic_fallback_allowed;
            let mut fuzz_config = rusty_fuzz::engine::fuzz_engine::Config {
                rpc_url: config.rpc_url.clone(),
                fork_block: config.fork_block.unwrap_or(0),
                target_contract,
                corpus_dir: campaign_corpus_dir.clone(),
                report_dir: campaign_report_dir,
                foundry_harness: config
                    .foundry_project
                    .as_deref()
                    .map(FoundryHarnessManifest::ingest)
                    .transpose()?,
                mainnet_seed_bundle: config.mainnet_seed_bundle.clone(),
                in_memory_bytecode: None,
                attacker_harness,
                fixture_path: fixture.clone(),
                seed_inputs_dir: seed_inputs.clone(),
                auto_symseed_budget_secs,
                foundry_bootstrap,
                compact_fork_state,
                cores,
                require_seed_bundle: seed_bundle_required,
                require_rpc_fork: config.require_rpc_fork || require_rpc_fork,
                allow_synthetic_fallback: synthetic_fallback_allowed,
                hardened_defi: hardened_defi_config,
                target_invariant_manifest: config.target_invariant_manifest.clone(),
                predicate_invariants: invariants_path.clone(),
                abi_path: abi.or(config.target_abi.clone()),
                max_execs,
                duration_secs,
                artifact_limit,
                campaign_id: sanitized_campaign_id,
                paths_are_isolated: true,
                min_finding_confidence,

                promotion: PromotionConfig {
                    enabled: promotion_enabled,
                    no_promotion: no_promote_findings,
                    external_foundry_opt_in: external_foundry_opt_in(),

                    require_replay_for_report,
                    require_poc_for_confirmed,
                    strict_proof,
                    no_synthetic_proof,
                    require_foundry_poc,
                    require_minimized,
                    reject_heuristics,
                    max_finding_noise,
                    poc_out,
                    promotion_limit,
                    confirmation: Default::default(),
                },
            };
            let run_layout = rustyfuzz_artifacts::RunLayout::new(
                std::path::Path::new(".rustyfuzz"),
                &manifest_run_id,
            );
            let campaign_owner = run_layout
                .acquire_campaign_lock()
                .map_err(|err| anyhow::anyhow!("cannot acquire campaign ownership: {err}"))?;
            run_layout.materialize_new().map_err(|err| {
                anyhow::anyhow!(
                    "cannot create run artifacts at {}: {err}",
                    run_layout.root().display()
                )
            })?;
            let setup_guard = RunSetupTerminalGuard::new(run_layout.clone(), &manifest_run_id);
            run_layout
                .mark_incomplete(&manifest_run_id)
                .map_err(|err| {
                    anyhow::anyhow!(
                        "cannot mark run incomplete at {}: {err}",
                        run_layout.terminal_status_path().display()
                    )
                })?;
            if let Some(bundle_id) = config.mainnet_seed_bundle.as_deref() {
                let source = PersistentCorpus::new(&campaign_corpus_dir)?;
                if let Some(bundle) =
                    rusty_fuzz::engine::fuzz_engine::load_configured_seed_bundle_for_startup(
                        &source,
                        bundle_id,
                        fuzz_config.target_contract,
                        seed_bundle_required,
                        synthetic_fallback_allowed,
                    )?
                {
                    let destination =
                        PersistentCorpus::new(run_layout.inputs_dir().display().to_string())?;
                    destination.persist_mainnet_seed_bundle(bundle_id, &bundle)?;
                }
            }
            fuzz_config.corpus_dir = run_layout.inputs_dir().display().to_string();
            fuzz_config.report_dir = run_layout.reports_dir().display().to_string();
            if let Some(checkpoint) = &mut fuzz_config.hardened_defi.checkpoint {
                checkpoint.directory = run_layout.root().join("checkpoints");
            }
            let startup_result: anyhow::Result<()> = async {
                let mut live_target_bytecode_hash = None;
                let mut live_provenance = None;
                // Gate 4: pin live chain provenance and target bytecode on the run
                // manifest when a fork block is configured. Fail closed when RPC
                // fork is required and synthetic fallback cannot absorb a failure.
                if let Some(fork_block) = manifest_fork_block {
                    let rpc_url = config.rpc_url.clone();
                    let target_contract = fuzz_config.target_contract;
                    let probe_result = tokio::task::spawn_blocking(move || {
                        let fork_db = ForkDb::new(rpc_url, fork_block);
                        let provenance = fork_db.refresh_remote_provenance()?;
                        let bytecode_hash = target_contract
                            .map(|target| fork_db.basic_ref(target))
                            .transpose()?
                            .and_then(|account| account.and_then(|account| account.code))
                            .map(|code| {
                                format!(
                                    "sha256:{}",
                                    hex::encode(Sha256::digest(code.original_byte_slice()))
                                )
                            });
                        Ok::<_, anyhow::Error>((provenance, bytecode_hash))
                    })
                    .await
                    .map_err(|error| anyhow::anyhow!("fork provenance worker failed: {error}"))?;
                    match probe_result {
                        Ok((provenance, bytecode_hash)) => {
                            live_target_bytecode_hash = bytecode_hash;
                            live_provenance = Some(provenance);
                        }
                        Err(err) => {
                            let require_rpc = config.require_rpc_fork || require_rpc_fork;
                            let synthetic_ok = manifest_synthetic_fallback;
                            if require_rpc && !synthetic_ok {
                                return Err(anyhow::anyhow!(
                                    "live RPC provenance probe failed (fail-closed): {err}"
                                ));
                            }
                            log::warn!("run manifest provenance probe skipped: {err}");
                        }
                    }
                }
                let effective_fingerprint =
                    rusty_fuzz::engine::fuzz_engine::effective_config_fingerprint(
                        &effective_chain,
                        &fuzz_config,
                        rusty_fuzz::engine::fuzz_engine::resolve_startup_mode(&fuzz_config),
                        live_target_bytecode_hash.as_deref(),
                    )?;
                let mut run_manifest = rustyfuzz_artifacts::RunManifest::v1(
                    &manifest_run_id,
                    env!("CARGO_PKG_VERSION"),
                    &effective_fingerprint.config_hash,
                    if unbounded { "unbounded" } else { "bounded" },
                );
                run_manifest.source_identity =
                    rustyfuzz_artifacts::SourceIdentity::from_environment();
                run_manifest.git_revision = (run_manifest.source_identity.git_revision
                    != "unknown")
                    .then(|| run_manifest.source_identity.git_revision.clone());
                run_manifest.canonical_effective_config =
                    Some(effective_fingerprint.canonical_effective_config);
                run_manifest.startup_mode = effective_fingerprint.startup_mode;
                run_manifest.seed_sources = effective_fingerprint.seed_sources;
                run_manifest.abi_hash = effective_fingerprint.abi_hash;
                run_manifest.bytecode_hash = effective_fingerprint.bytecode_hash;
                run_manifest.environment = effective_fingerprint.environment;
                run_manifest.fork_block = manifest_fork_block;
                run_manifest.rpc_endpoint_sanitized = Some(manifest_rpc);
                run_manifest.rng_seed = manifest_rng_seed;
                if let Some(provenance) = live_provenance {
                    run_manifest.chain_id = provenance.chain_id;
                    run_manifest.fork_block_hash = provenance.block_hash;
                    run_manifest.rpc_fetched_at_unix = provenance.fetched_at_unix;
                    run_manifest.fork_cache_id = provenance.cache_id;
                }
                if manifest_deterministic {
                    run_manifest
                        .assumptions
                        .push("deterministic=true".to_string());
                }
                if manifest_synthetic_fallback {
                    run_manifest
                        .assumptions
                        .push("synthetic_fallback=true".to_string());
                }
                let manifest_path = run_layout.config_file();
                run_manifest.persist(&manifest_path).map_err(|err| {
                    anyhow::anyhow!(
                        "cannot persist run manifest at {}: {err}",
                        manifest_path.display()
                    )
                })?;
                log::info!("run manifest persisted at {}", manifest_path.display());
                Ok(())
            }
            .await;
            if let Err(error) = startup_result {
                if let Err(status_error) = run_layout.write_terminal_status(
                    &manifest_run_id,
                    rustyfuzz_artifacts::RunTerminalState::Failed,
                    None,
                    None,
                ) {
                    log::error!("failed to persist startup failure status: {status_error:#}");
                }
                return Err(error);
            }

            let watchdog =
                install_campaign_watchdog(wall_timeout_secs, max_execs, duration_secs, unbounded);
            let cancellation = watchdog.as_ref().map(|watchdog| watchdog.cancellation());
            let terminal_report_dir = fuzz_config.report_dir.clone();
            setup_guard.complete();
            let result =
                rusty_fuzz::engine::fuzz_engine::run_fuzz_campaign_with_cancellation_locked(
                    fuzz_config,
                    cancellation,
                    campaign_owner,
                )
                .await;
            if let Some(watchdog) = watchdog {
                watchdog.complete();
            }
            if let Err(error) = &result {
                let terminal = run_layout.terminal_state().is_some_and(|state| {
                    matches!(
                        state,
                        rustyfuzz_artifacts::RunTerminalState::Completed
                            | rustyfuzz_artifacts::RunTerminalState::Partial
                            | rustyfuzz_artifacts::RunTerminalState::Cancelled
                            | rustyfuzz_artifacts::RunTerminalState::Failed
                    )
                });
                if !terminal {
                    let summary_path =
                        Path::new(&terminal_report_dir).join("campaign_summary.json");
                    let digest = std::fs::read(&summary_path)
                        .ok()
                        .map(|bytes| format!("sha256:{}", hex::encode(Sha256::digest(bytes))));
                    if let Err(status_error) = run_layout.write_terminal_status(
                        &manifest_run_id,
                        rustyfuzz_artifacts::RunTerminalState::Failed,
                        summary_path.exists().then_some(summary_path.as_path()),
                        digest.as_deref(),
                    ) {
                        log::error!(
                            "failed to persist failed run terminal status: {status_error:#}"
                        );
                    }
                }
                log::error!("fuzz campaign failed before terminal finalization: {error:#}");
            }
            result?;
        }
        Command::AbiIngest {
            file,
            target,
            bundle_id,
            output,
        } => {
            ensure_evm_chain(&config)?;
            let target = target
                .as_deref()
                .map(Address::from_str)
                .transpose()?
                .or_else(|| {
                    config
                        .target_contract
                        .as_deref()
                        .and_then(|value| Address::from_str(value).ok())
                });
            let (abi, _registry, report) = ingest_abi_file(&file, target)?;
            let (abi_path, report_path) =
                write_abi_cache(&config.abi_cache_dir, &bundle_id, &abi, &report)?;
            if let Some(output) = output {
                if let Some(parent) = std::path::Path::new(&output).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&output, serde_json::to_vec_pretty(&report)?)?;
            }
            println!(
                "ABI loaded: function_count={}, event_count={}, classified_selectors={}, cache={}, report={}",
                report.function_count,
                report.event_count,
                report.classified_selectors,
                abi_path.display(),
                report_path.display()
            );
        }
        Command::BytecodeAnalyze { file, output } => {
            let bytecode = match std::fs::read_to_string(&file) {
                Ok(text) => {
                    let raw = text.trim();
                    if !raw.is_empty()
                        && (raw.starts_with("0x") || raw.chars().all(|ch| ch.is_ascii_hexdigit()))
                    {
                        hex::decode(raw.strip_prefix("0x").unwrap_or(raw))?
                    } else {
                        std::fs::read(&file)?
                    }
                }
                Err(_) => std::fs::read(&file)?,
            };
            let report = analyze_bytecode(&bytecode);
            let rendered = serde_json::to_string_pretty(&report)?;
            if let Some(output) = output {
                if let Some(parent) = std::path::Path::new(&output).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&output, rendered)?;
                println!(
                    "Bytecode analysis written: {} (push4_selectors={}, dispatch_selectors={}, proxy_patterns={}, risk_flags={}, profile={:?}, confidence={})",
                    output,
                    report.push4_selectors.len(),
                    report.dispatch_selectors.len(),
                    report.proxy_patterns.len(),
                    report.risk_flags.len(),
                    report.target_profile.protocol_types,
                    report.target_profile.confidence
                );
            } else {
                println!("{rendered}");
            }
        }
        Command::Seed {
            target,
            contract,
            rpc_url,
            chain,
            output,
            limit,
            abi,
            max_seeds,
            bundle_id,
            start_block,
            search_depth,
            include_address_hints,
            seed_max_blocks_per_second,
            seed_rpc_retry_count,
            seed_rpc_backoff_ms,
            resume,
            seed_resume_cursor,
            seed_output_manifest,
            seed_mode,
        } => {
            ensure_evm_chain(&config)?;
            if contract.is_some() || rpc_url.is_some() || output.is_some() {
                let contract = contract
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("rustyfuzz seed requires --contract"))?;
                let rpc_url = rpc_url
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("rustyfuzz seed requires --rpc-url"))?;
                let output = output
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("rustyfuzz seed requires --output"))?;
                let target = Address::from_str(contract)?;
                let abi_functions = if let Some(abi_path) = abi.as_deref() {
                    let (_abi, _registry, report) = ingest_abi_file(abi_path, Some(target))?;
                    seed_abi_functions(report.functions)
                } else {
                    Default::default()
                };

                let url = validate_production_rpc_url(rpc_url).map_err(anyhow::Error::msg)?;
                let provider = configured_provider(url)?;
                let latest_block = provider
                    .get_block_number()
                    .await
                    .map_err(|_| anyhow::anyhow!("Alloy RPC latest-block request failed"))?;
                let fork_block = config.fork_block.unwrap_or(latest_block);
                let fork_db = ForkDb::new(rpc_url.to_string(), fork_block);
                let ingester = SeedIngester::new(provider);
                let mut seed_config = MainnetSeedConfig::new(fork_block, target, limit);
                seed_config.search_depth = search_depth.max(limit as u64);
                seed_config.start_block = start_block;
                seed_config.include_address_hints = include_address_hints;
                seed_config.max_blocks_per_second = if seed_max_blocks_per_second > 0.0 {
                    Some(seed_max_blocks_per_second)
                } else {
                    None
                };
                seed_config.max_retries = seed_rpc_retry_count;
                seed_config.retry_backoff_ms = seed_rpc_backoff_ms;
                seed_config.scan_mode = parse_seed_scan_mode(&seed_mode)?;
                seed_config.abi_functions = abi_functions;
                seed_config.resume_cursor = seed_resume_cursor
                    .or_else(|| resume.then(|| format!("{output}/seed-cursor.json")));
                let mut bundle = ingester
                    .ingest_bundle_from_target(&seed_config, &fork_db)
                    .await?;
                if let Some(scan) = bundle.scan.as_mut() {
                    scan.chain_id =
                        rustyfuzz_evm::chain_profile::ChainProfile::id_for_cli_name(&chain)
                            .map_err(anyhow::Error::msg)?;
                }
                std::fs::create_dir_all(output)?;
                let manifest_path = std::path::Path::new(output).join("manifest.json");
                std::fs::write(&manifest_path, serde_json::to_vec_pretty(&bundle)?)?;
                println!(
                    "Ingested {} transactions. Wrote seed bundle to {}.",
                    bundle.seeds.len(),
                    manifest_path.display()
                );
                return Ok(());
            }

            let target = target_address(target.as_deref(), &config)?;
            PersistentCorpus::validate_seed_bundle_id(&bundle_id)?;
            let fork_block = config.fork_block.unwrap_or(0);

            let url = validate_production_rpc_url(&config.rpc_url).map_err(anyhow::Error::msg)?;
            let provider = configured_provider(url)?;
            let fork_db = ForkDb::new(config.rpc_url.clone(), fork_block);
            let ingester = SeedIngester::new(provider);
            let mut seed_config = MainnetSeedConfig::new(fork_block, target, max_seeds);
            seed_config.start_block = start_block;
            seed_config.search_depth = search_depth;
            seed_config.include_address_hints = include_address_hints;
            seed_config.max_blocks_per_second = if seed_max_blocks_per_second > 0.0 {
                Some(seed_max_blocks_per_second)
            } else {
                None
            };
            seed_config.max_retries = seed_rpc_retry_count;
            seed_config.retry_backoff_ms = seed_rpc_backoff_ms;
            seed_config.scan_mode = parse_seed_scan_mode(&seed_mode)?;
            if let Some(abi_path) = abi.as_deref().or(config.target_abi.as_deref()) {
                let (_abi, _registry, report) = ingest_abi_file(abi_path, Some(target))?;
                seed_config.abi_functions = seed_abi_functions(report.functions);
            }
            seed_config.resume_cursor = seed_resume_cursor.or_else(|| {
                resume.then(|| format!("{}/seed_cursors/{bundle_id}.json", config.corpus_dir))
            });
            seed_config.output_manifest = seed_output_manifest;
            let bundle = ingester
                .ingest_bundle_from_target(&seed_config, &fork_db)
                .await?;
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            corpus.persist_mainnet_seed_bundle(&bundle_id, &bundle)?;
            println!(
                "Persisted seed bundle `{}`: {} seeds, {} discovered accounts",
                bundle_id,
                bundle.seeds.len(),
                bundle.discovered_accounts.len()
            );
        }
        Command::SeedIngest {
            file,
            bundle_id,
            target,
            chain_id,
            fork_block,
        } => {
            ensure_evm_chain(&config)?;
            let raw = std::fs::read_to_string(&file)?;
            let intelligence = SeedIntelligence::default();
            let target_hint = target
                .as_deref()
                .map(Address::from_str)
                .transpose()?
                .or_else(|| {
                    config
                        .target_contract
                        .as_deref()
                        .and_then(|value| Address::from_str(value).ok())
                });
            let candidates =
                intelligence.parse_historical_seed_json_with_target(&raw, target_hint)?;
            anyhow::ensure!(
                !candidates.is_empty(),
                "no valid historical seeds in {}",
                file
            );
            let target = target_hint.unwrap_or(candidates[0].target);
            let inputs = intelligence.historical_candidates_to_inputs(candidates.clone(), 0, 3);
            let seeds = inputs
                .into_iter()
                .enumerate()
                .map(|(idx, (input, _metadata))| {
                    let first_tx = input.txs.first().cloned();
                    let caller = first_tx
                        .as_ref()
                        .map(|tx| tx.caller)
                        .unwrap_or(Address::repeat_byte(0x13));
                    let seed_target = first_tx.as_ref().map(|tx| tx.to).unwrap_or(target);
                    let value = first_tx.as_ref().map(|tx| tx.value).unwrap_or_default();
                    let selector = first_tx
                        .as_ref()
                        .and_then(|tx| tx.input.get(0..4))
                        .and_then(|bytes| bytes.try_into().ok());
                    MainnetSeed {
                        id: format!("historical-json-{idx:04}"),
                        metadata: SeedMetadata {
                            source_block: fork_block.or(config.fork_block).unwrap_or(0),
                            block_offset: 0,
                            transaction_ordinal: idx,
                            caller,
                            target: seed_target,
                            value,
                            selector,
                            calldata_len: input
                                .txs
                                .first()
                                .map(|tx| tx.input.len())
                                .unwrap_or_default(),
                            discovered_address_hints: Vec::new(),
                            matched_target: Some(target),
                            match_kind: Some("historical-json".to_string()),
                            confidence: None,
                            provenance: Some("historical-json-ingest".to_string()),
                            decoded: None,
                            tx_hash: None,
                            top_level_caller: Some(caller),
                            internal_caller: None,
                            trace_path: None,
                            trace_source: None,
                        },
                        input,
                    }
                })
                .collect::<Vec<_>>();
            let bundle = MainnetSeedBundle {
                fork_block: fork_block.or(config.fork_block).unwrap_or(0),
                target,
                seeds,
                discovered_accounts: Vec::new(),
                fork_cache: ForkDb::empty().cache_snapshot(),
                scan: Some(rusty_fuzz::evm::seed_ingester::SeedScanManifest {
                    chain_id,
                    start_block: None,
                    end_block: None,
                    search_depth: 0,
                    include_address_hints: false,
                    max_blocks_per_second: None,
                    scan_mode: SeedScanMode::BlockScan,
                    decoded_abi: false,
                    seed_count: candidates.len(),
                    discovered_selectors: candidates
                        .iter()
                        .filter_map(|seed| seed.selector)
                        .collect(),
                }),
            };
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            corpus.persist_mainnet_seed_bundle(&bundle_id, &bundle)?;
            println!(
                "Persisted historical seed bundle `{}`: {} seeds",
                bundle_id,
                bundle.seeds.len()
            );
        }
        Command::Setup {
            bundle_id,
            target,
            output,
            abi,
        } => {
            ensure_evm_chain(&config)?;
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            let bundle = corpus.load_mainnet_seed_bundle(&bundle_id)?;
            let target = target
                .as_deref()
                .map(Address::from_str)
                .transpose()?
                .unwrap_or(bundle.target);
            let mut report = ForkSetupDiscoverer::discover_from_seed_bundle(
                target,
                &bundle.seeds,
                &bundle.discovered_accounts,
            );
            if let Some(path) = abi.or(config.target_abi.clone()) {
                let (_abi, _registry, abi_report) = ingest_abi_file(&path, Some(target))?;
                report = ForkSetupDiscoverer::discover_with_abi_report(
                    target,
                    &bundle.seeds,
                    &bundle.discovered_accounts,
                    &abi_report,
                );
            }
            let report_json = serde_json::to_string_pretty(&report)?;
            if let Some(output) = output {
                if let Some(parent) = std::path::Path::new(&output).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&output, report_json)?;
                println!(
                    "Wrote fork setup report `{}`: tokens={}, whales={}, holders={}, pools={}, oracles={}, collateral_assets={}, flows={}",
                    output,
                    report.tokens.len(),
                    report.whales.len(),
                    report.holders.len(),
                    report.pools.len(),
                    report.oracle_feeds.len(),
                    report.collateral_assets.len(),
                    report.recent_valid_flows.len()
                );
            } else {
                println!("{report_json}");
            }
        }
        Command::Capture {
            rpc_url,
            block,
            fixture,
            invariants,
            slots,
            mapping_slots,
            output,
            report,
        } => {
            // Validate every input before touching the network: a malformed slot or a
            // missing fixture must fail in milliseconds, not after a multi-second fetch.
            let fixture_path = std::path::Path::new(&fixture);
            let accounts = rusty_fuzz::evm::fork_capture::accounts_from_fixture(fixture_path)?;

            let mut slot_requests = Vec::new();
            if let Some(path) = invariants.as_deref() {
                slot_requests.extend(
                    rusty_fuzz::evm::fork_capture::slot_requests_from_invariants(
                        std::path::Path::new(path),
                    )?,
                );
            }
            for raw in &slots {
                let (address, slot) = raw
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("--slot {raw:?} is not `0xaddress:0xslot`"))?;
                slot_requests.push(rusty_fuzz::evm::fork_capture::SlotRequest {
                    address: address.to_string(),
                    slot: slot.to_string(),
                    source: "explicit --slot".to_string(),
                });
            }
            for raw in &mapping_slots {
                slot_requests.push(
                    rusty_fuzz::evm::fork_capture::address_mapping_slot_request(raw)
                        .with_context(|| format!("invalid --mapping-slot {raw:?}"))?,
                );
            }

            let report_path = report
                .clone()
                .unwrap_or_else(|| format!("{output}.report.json"));

            let (chain_id, fork) = rusty_fuzz::evm::fork_capture::connect(&rpc_url, block)?;
            let (snapshot, capture_report) = rusty_fuzz::evm::fork_capture::capture(
                &fork,
                chain_id,
                block,
                &accounts,
                &slot_requests,
            )?;
            rusty_fuzz::evm::fork_capture::write_snapshot(
                &snapshot,
                &capture_report,
                std::path::Path::new(&output),
                std::path::Path::new(&report_path),
            )?;

            println!(
                "captured {} account(s), {} slot(s), {} code blob(s) at block {}",
                capture_report.accounts,
                capture_report.slots,
                capture_report.codes,
                capture_report.block_number
            );
            println!("snapshot: {output}");
            println!("report:   {report_path}");
            if !capture_report.codeless_accounts.is_empty() {
                println!(
                    "note: {} account(s) hold no code at this block: {}",
                    capture_report.codeless_accounts.len(),
                    capture_report.codeless_accounts.join(", ")
                );
            }
            println!("{}", capture_report.completeness);
        }
        Command::Invariants {
            target,
            abi_report,
            setup_report,
            bytecode_report,
            satori_job,
            output,
        } => {
            ensure_evm_chain(&config)?;
            let target = target
                .as_deref()
                .map(Address::from_str)
                .transpose()?
                .or_else(|| {
                    config
                        .target_contract
                        .as_deref()
                        .and_then(|value| Address::from_str(value).ok())
                });
            let abi_report = abi_report.as_deref().map(read_json_file).transpose()?;
            let setup_report = setup_report.as_deref().map(read_json_file).transpose()?;
            let bytecode_report = bytecode_report.as_deref().map(read_json_file).transpose()?;
            let satori_job = satori_job.as_deref().map(read_json_file).transpose()?;
            let mut manifest = TargetInvariantManifest::generate(
                target,
                abi_report.as_ref(),
                setup_report.as_ref(),
                satori_job.as_ref(),
            );
            if let Some(report) = bytecode_report.as_ref() {
                manifest.apply_bytecode_report(report);
            }
            let rendered = toml::to_string_pretty(&manifest)?;
            if let Some(output) = output {
                if let Some(parent) = std::path::Path::new(&output).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&output, rendered)?;
                println!(
                    "Invariant manifest written: {} (rules={})",
                    output,
                    manifest.invariants.len()
                );
            } else {
                println!("{rendered}");
            }
        }
        Command::Job { command } => match command {
            JobCommand::Run {
                file,
                abi,
                seed_bundle,
                require_seed_bundle,
            } => {
                ensure_evm_chain(&config)?;
                let job: rusty_fuzz::satori::types::RustyFuzzJobSpec =
                    serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                validate_job_bounds(Some(job.max_execs), Some(job.duration_secs))
                    .map_err(anyhow::Error::msg)?;
                validate_filesystem_identifier(&job.job_id).map_err(anyhow::Error::msg)?;
                if let Some(rpc_url) = job.fork_rpc_url.as_deref() {
                    validate_production_rpc_url(rpc_url).map_err(anyhow::Error::msg)?;
                }
                let target_contract = job
                    .target_contract
                    .as_deref()
                    .or(config.target_contract.as_deref())
                    .map(Address::from_str)
                    .transpose()?;
                let job_path_id = job.job_id.clone();
                let job_report_dir = format!("{}/jobs/{}", config.report_dir, job_path_id);
                let job_corpus_dir = format!("{}/jobs/{}", config.corpus_dir, job_path_id);
                let job_corpus = PersistentCorpus::new_with_global_root(
                    &job_corpus_dir,
                    Some(&config.corpus_dir),
                )?;
                if let Some(bundle_id) =
                    seed_bundle.as_ref().or(config.mainnet_seed_bundle.as_ref())
                {
                    let global_corpus = PersistentCorpus::new(&config.corpus_dir)?;
                    if let Some(bundle) =
                        rusty_fuzz::engine::fuzz_engine::load_configured_seed_bundle_for_startup(
                            &global_corpus,
                            bundle_id,
                            target_contract,
                            config.require_seed_bundle || require_seed_bundle,
                            false,
                        )?
                    {
                        job_corpus.persist_mainnet_seed_bundle(bundle_id, &bundle)?;
                    }
                }
                std::fs::create_dir_all(&job_report_dir)?;

                let invariant_manifest =
                    TargetInvariantManifest::generate(target_contract, None, None, Some(&job));
                let invariant_path = format!("{job_report_dir}/invariants.toml");
                std::fs::write(
                    &invariant_path,
                    toml::to_string_pretty(&invariant_manifest)?,
                )?;
                let fuzz_config = rusty_fuzz::engine::fuzz_engine::Config {
                    rpc_url: job.fork_rpc_url.unwrap_or_else(|| config.rpc_url.clone()),
                    fork_block: job.fork_block.or(config.fork_block).unwrap_or(0),
                    target_contract,
                    corpus_dir: job_corpus_dir,
                    report_dir: job_report_dir,

                    foundry_harness: None,
                    mainnet_seed_bundle: seed_bundle.or(config.mainnet_seed_bundle.clone()),
                    in_memory_bytecode: None,
                    attacker_harness: false,
                    fixture_path: None,
                    seed_inputs_dir: None,
                    auto_symseed_budget_secs: None,
                    foundry_bootstrap: None,
                    compact_fork_state: true,
                    cores: None,
                    require_seed_bundle: config.require_seed_bundle || require_seed_bundle,
                    require_rpc_fork: true,
                    allow_synthetic_fallback: false,
                    hardened_defi: {
                        let mut hardened = config.hardened_defi.clone();
                        hardened.enabled = true;
                        hardened.max_tx_depth = job.max_depth.max(1);
                        hardened
                    },
                    target_invariant_manifest: Some(invariant_path),
                    predicate_invariants: None,
                    abi_path: abi.or(config.target_abi.clone()),
                    max_execs: Some(job.max_execs),
                    duration_secs: Some(job.duration_secs),
                    artifact_limit: None,
                    campaign_id: Some(job.job_id.clone()),
                    paths_are_isolated: true,
                    min_finding_confidence: 0,

                    promotion: PromotionConfig {
                        enabled: true,
                        no_promotion: false,
                        external_foundry_opt_in: external_foundry_opt_in(),
                        require_replay_for_report: true,
                        require_poc_for_confirmed: true,
                        strict_proof: true,
                        no_synthetic_proof: true,
                        require_foundry_poc: true,
                        require_minimized: true,
                        reject_heuristics: true,
                        max_finding_noise: Some(0),
                        poc_out: None,
                        promotion_limit: Some(8),
                        confirmation: Default::default(),
                    },
                };
                rusty_fuzz::engine::fuzz_engine::run_fuzz_campaign(fuzz_config).await?;
            }
        },
        Command::Replay {
            input,
            fork_cache_id,
            live,
        } => {
            ensure_evm_chain(&config)?;
            let fork_cache_id = fork_cache_id.unwrap_or_else(|| input.clone());
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            let block_env = campaign_block_env(&config).await?;
            let verifier = ReplayVerifier::new(MAP_SIZE);
            let execution = if live {
                let input = load_replay_input(&corpus, &input)?;
                let fork_block = config
                    .fork_block
                    .ok_or_else(|| anyhow::anyhow!("live replay requires --fork-block"))?;
                let live_fork = ForkDb::new(config.rpc_url.clone(), fork_block);
                let observed = live_fork.refresh_remote_provenance()?;
                let chain_id = observed
                    .chain_id
                    .ok_or_else(|| anyhow::anyhow!("live replay provenance is missing chain id"))?;
                let block_hash = observed.block_hash.ok_or_else(|| {
                    anyhow::anyhow!("live replay provenance is missing block hash")
                })?;
                let cached_fork = corpus.load_online_fork_db(
                    &fork_cache_id,
                    fork_block,
                    &observed.provider_sanitized,
                    chain_id,
                    &block_hash,
                )?;
                let (execution, report) =
                    verifier.compare_cached_vs_live(cached_fork, live_fork, &block_env, &input)?;
                println!("Differential replay report: {report:?}");
                anyhow::ensure!(report.equivalent, "cached-vs-live replay mismatch");
                execution
            } else if std::path::Path::new(&input).exists() {
                anyhow::ensure!(
                    fork_cache_id != input,
                    "replaying a raw JSON input path requires --fork-cache-id"
                );
                let input = load_json_replay_input(&input)?;
                verifier.verify_deterministic(
                    &replay_base_state(&corpus, &fork_cache_id)?,
                    &block_env,
                    &input,
                )?
            } else {
                verifier.verify_persisted_input(&corpus, &input, &fork_cache_id, &block_env)?
            };
            println!(
                "Replay ok: txs={}, gas={}, coverage_hash={}",
                execution.tx_results.len(),
                execution.total_gas_used,
                execution.final_coverage_hash
            );
        }
        Command::Minimize {
            input_id,
            fork_cache_id,
            reason,
        } => {
            ensure_evm_chain(&config)?;
            let fork_cache_id = fork_cache_id.unwrap_or_else(|| input_id.clone());
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            let input = corpus.load_input(&input_id)?;
            let block_env = campaign_block_env(&config).await?;
            let db = CacheDB::new(corpus.load_offline_fork_db(&fork_cache_id)?);
            let executor = EvmExecutor::new();
            let oracle = ReentrancyOracle;
            let minimizer = Minimizer::new(&executor, &oracle, db, block_env);
            let artifact = minimizer.minimize_crash_to_foundry_poc(
                &input,
                &corpus,
                std::path::Path::new(&config.report_dir),
                &VulnType::Other(reason.clone()),
                &config.rpc_url,
                config.fork_block.unwrap_or(0),
                &reason,
                |execution| {
                    !ProtocolOraclePack::default().evaluate(execution).is_empty()
                        || execution.tx_results.iter().any(|result| {
                            !matches!(
                                result.status,
                                rusty_fuzz::common::types::ExecutionStatus::Success
                            )
                        })
                },
            )?;
            println!(
                "Minimized {} -> {} txs; report={}, foundry_poc={}",
                artifact.original_tx_count,
                artifact.minimized_tx_count,
                artifact.reproduction_report.display(),
                artifact.foundry_poc.display()
            );
        }
        Command::Report {
            input_id,
            fork_cache_id,
            reason,
        } => {
            ensure_evm_chain(&config)?;
            let fork_cache_id = fork_cache_id.unwrap_or_else(|| input_id.clone());
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            let input = corpus.load_input(&input_id)?;
            let block_env = campaign_block_env(&config).await?;
            let execution = ReplayVerifier::new(MAP_SIZE).verify_persisted_input(
                &corpus,
                &input_id,
                &fork_cache_id,
                &block_env,
            )?;
            let metadata = corpus.persist_execution_input(
                &input,
                &execution,
                &execution_coverage_material(&execution),
                0,
            )?;
            let crash = match reason {
                Some(reason) => Some(corpus.persist_crash(&metadata, &reason)?),
                None => None,
            };
            let report = corpus.write_reproduction_report(&input, &execution, crash.as_ref())?;
            println!("Report written: {}", report.display());
        }
        Command::Promote {
            input_id,
            fork_cache_id,
            campaign_id,
            strict_proof,
            no_synthetic_proof,
            require_foundry_poc,
            require_minimized,
            reject_heuristics,
            max_finding_noise,
            poc_out,
        } => {
            ensure_evm_chain(&config)?;
            let corpus = PersistentCorpus::new(&config.corpus_dir)?;
            let artifact_path = std::path::Path::new(&config.corpus_dir)
                .join("campaign_artifacts")
                .join(format!("{input_id}.json"));
            let mut artifact: CampaignArtifactRecord =
                serde_json::from_slice(&std::fs::read(&artifact_path)?)?;
            if let Some(fork_cache_id) = fork_cache_id {
                artifact.fork_cache_id = fork_cache_id;
            }
            let block_env = campaign_block_env(&config).await?;
            let promotion_config = PromotionConfig {
                enabled: true,
                no_promotion: false,
                external_foundry_opt_in: external_foundry_opt_in(),

                require_replay_for_report: true,
                require_poc_for_confirmed: true,
                strict_proof,
                no_synthetic_proof,
                require_foundry_poc,
                require_minimized,
                reject_heuristics,
                max_finding_noise,
                poc_out,
                promotion_limit: None,
                confirmation: Default::default(),
            };
            let campaign_id_value =
                campaign_id.unwrap_or_else(|| format!("manual-promote-{}", Uuid::new_v4()));
            let record = promote_finding_artifact(PromotionRequest {
                corpus: &corpus,
                artifact: &artifact,
                block_env: &block_env,
                report_dir: std::path::Path::new(&config.report_dir),
                campaign_id: &campaign_id_value,
                fork_block: config.fork_block.unwrap_or(0),
                rpc_url: &config.rpc_url,
                synthetic_mode: false,
                config: &promotion_config,
                time_warp: rustyfuzz_evm::time_warp::TimeWarp::from_seconds(
                    config.hardened_defi.time_warp_seconds,
                    config.hardened_defi.time_warp_blocks,
                ),
            })?;
            println!(
                "Promoted finding {}: stage={:?}, confidence={}, replay={}, poc={}",
                record.finding_id,
                record.lifecycle_stage,
                record.confidence,
                record.replay_status,
                record.poc_status
            );
        }
        Command::ProveLive {
            target,
            chain,
            block,
            rpc_url,
            abi,
            abi_key,
            explorer_url,
            campaign_id,
            duration_secs,
            max_execs,
            wall_timeout_secs,
            max_seeds,
            search_depth,
            seed_mode,
            include_address_hints,
            seed_max_blocks_per_second,
            skip_seed_discovery,
            artifact_limit,
            promotion_limit,
            min_finding_confidence,
            strict_proof,
            no_synthetic_proof,
            require_foundry_poc,
            require_minimized,
            reject_heuristics,
            max_finding_noise,
            poc_out,
            deterministic,
            rng_seed,
        } => {
            run_prove_live(
                &config,
                ProveLiveOptions {
                    target,
                    chain,
                    block,
                    rpc_url,
                    abi,
                    abi_key,
                    explorer_url,
                    campaign_id,
                    duration_secs,
                    max_execs,
                    wall_timeout_secs,
                    max_seeds,
                    search_depth,
                    seed_mode,
                    include_address_hints,
                    seed_max_blocks_per_second,
                    skip_seed_discovery,
                    artifact_limit,
                    promotion_limit,
                    min_finding_confidence,
                    strict_proof,
                    no_synthetic_proof,
                    require_foundry_poc,
                    require_minimized,
                    reject_heuristics,
                    max_finding_noise,
                    poc_out,
                    deterministic,
                    rng_seed,
                },
            )
            .await?;
        }
        Command::Validate {
            benchmarks,
            output,
            broker_free: _,
            rpc_url,
            fork_block,
        } => {
            let manifests = ValidationRunner::load_manifests(&benchmarks)?;
            let runner = ValidationRunner;
            let needs_rpc = manifests.iter().any(|manifest| {
                matches!(
                    manifest.mode,
                    rusty_fuzz::engine::benchmark::BenchmarkMode::MainnetFork
                        | rusty_fuzz::engine::benchmark::BenchmarkMode::BlindRediscovery
                )
            });
            // Resolve the endpoint and the block for this run.
            //
            // `fork_block` from the CLI pins EVERY case, which is what a single-target
            // comparison wants. Without it each manifest keeps its own `fork_block` and the
            // context's value is only a fallback: a historical corpus pins different blocks
            // per case, and one global value would validate the wrong state for all but one.
            let rpc_url = rpc_url
                .as_deref()
                .map(str::trim)
                .filter(|url| !url.is_empty())
                .map(str::to_string);
            let effective_rpc = rpc_url.clone().unwrap_or_else(|| config.rpc_url.clone());
            let pinned_block = fork_block.or(config.fork_block);
            let per_manifest_blocks: Vec<Option<u64>> = manifests
                .iter()
                .map(|manifest| manifest.fork_block)
                .collect();
            let distinct_blocks: std::collections::BTreeSet<u64> =
                per_manifest_blocks.iter().flatten().copied().collect();
            if fork_block.is_none() && distinct_blocks.len() > 1 {
                // The context carries a single block env, so a corpus with two pins cannot
                // share one. Say so rather than silently validating one of them.
                log::warn!(
                    "case corpus pins {} distinct fork blocks ({:?}); a single block environment \
                     is used for this run. Pass --fork-block to pin one value deliberately.",
                    distinct_blocks.len(),
                    distinct_blocks
                );
            }
            let block_env = if needs_rpc {
                match pinned_block {
                    Some(block) => {
                        rusty_fuzz::evm::fork::create_fork_block_env(&effective_rpc, block)
                            .await
                            .ok()
                    }
                    None => campaign_block_env(&config).await.ok(),
                }
            } else {
                None
            };
            let report_dir = output
                .as_deref()
                .and_then(|path| std::path::Path::new(path).parent())
                .map(std::path::Path::to_path_buf)
                .or_else(|| Some(std::path::PathBuf::from(&config.report_dir)));
            let context = rusty_fuzz::engine::benchmark::ValidationContext {
                rpc_url: Some(effective_rpc),
                fork_block: pinned_block,
                block_env,
                report_dir,
            };
            let report = runner.run_manifests_with_context(&manifests, &context);
            let output =
                output.unwrap_or_else(|| format!("{}/validation_report.json", config.report_dir));
            runner.write_report(&report, &output)?;
            let calibration_output = std::path::Path::new(&output)
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("scoring_calibration.json");
            std::fs::write(
                &calibration_output,
                serde_json::to_string_pretty(&report.calibration)?,
            )?;
            println!(
                "Validation report written: {} (benchmarks={}, executed={}, found={}, not_found={}, not_run={}); calibration={}",
                output,
                report.summary.total,
                report.summary.executed,
                report.summary.found,
                report.summary.not_found,
                report.summary.not_run,
                calibration_output.display()
            );
        }
        Command::Satori { .. } => unreachable!("Satori command is dispatched before config load"),
        Command::Ops { .. } => unreachable!("Ops command is dispatched before config load"),
    }

    Ok(())
}
