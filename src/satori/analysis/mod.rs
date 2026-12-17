pub mod aderyn;
pub mod ast;
pub mod autobind;
pub mod criticality;
pub mod detectors;
pub mod external;
pub mod foundry;
pub mod foundry_ast;
pub mod slither;

use crate::satori::analysis::aderyn::run_aderyn_tool;
use crate::satori::analysis::ast::extract_contracts_and_functions;
use crate::satori::analysis::detectors::detect_in_project;
use crate::satori::analysis::foundry::run_foundry_tools;
use crate::satori::analysis::slither::run_slither_tool;
use crate::satori::error::SatoriResult;
use crate::satori::fsutil::write_json_in_run;
use crate::satori::types::{ProjectModel, ProjectType, StaticAnalysisBundle};
use std::path::Path;

pub fn analyze_project(
    project: &ProjectModel,
    run_dir: &Path,
    allow_foundry: bool,
    allow_slither: bool,
) -> SatoriResult<StaticAnalysisBundle> {
    let mut bundle = StaticAnalysisBundle::default();
    bundle
        .tool_runs
        .extend(run_foundry_tools(project, run_dir, allow_foundry)?);
    bundle
        .tool_runs
        .push(run_slither_tool(project, run_dir, allow_slither)?);
    bundle
        .tool_runs
        .push(run_aderyn_tool(project, run_dir, allow_slither)?);

    let (mut contracts, mut functions) = extract_contracts_and_functions(project);
    if matches!(
        project.project_type,
        ProjectType::Foundry | ProjectType::Mixed
    ) {
        let compiler = crate::satori::analysis::foundry_ast::ingest_foundry_ast(project);
        if compiler.artifacts_parsed > 0 || !compiler.covered_files.is_empty() {
            log::debug!(
                "Satori compiler AST artifacts parsed: {}, covered files: {}",
                compiler.artifacts_parsed,
                compiler.covered_files.len()
            );
        }
        if !compiler.covered_files.is_empty() {
            contracts.retain(|contract| !compiler.covered_files.contains(&contract.file));
            functions.retain(|function| !compiler.covered_files.contains(&function.file));
            contracts.extend(compiler.contracts);
            functions.extend(compiler.functions);
        }
    }
    bundle.contracts = contracts;
    bundle.functions = functions;
    bundle.detector_signals = detect_in_project(project);
    crate::satori::analysis::external::enrich_with_external_findings(&mut bundle, run_dir);
    write_json_in_run(run_dir, Path::new("static_analysis.json"), &bundle)?;

    let mut critical = bundle.functions.clone();
    critical.sort_by(|a, b| b.criticality_score.total_cmp(&a.criticality_score));
    write_json_in_run(run_dir, Path::new("critical_functions.json"), &critical)?;
    Ok(bundle)
}
