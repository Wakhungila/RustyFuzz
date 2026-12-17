use std::path::PathBuf;

const SYSTEM_PROMPT: &str = include_str!("../../../prompts/satori/system.md");
const FUNCTION_AUDIT_PROMPT: &str = include_str!("../../../prompts/satori/function_audit.md");
const RUSTYFUZZ_JOB_PROMPT: &str = include_str!("../../../prompts/satori/rustyfuzz_job.md");

pub fn load_prompt(name: &str) -> String {
    // Operators can override the embedded prompt at runtime. The embedded
    // files are the source of truth and are always available, even when the
    // binary runs outside the repository root.
    if name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        let path = PathBuf::from("prompts/satori").join(format!("{name}.md"));
        if let Ok(text) = std::fs::read_to_string(&path) {
            if !text.trim().is_empty() {
                return text;
            }
        }
    }
    fallback_prompt(name).to_string()
}

fn fallback_prompt(name: &str) -> &'static str {
    match name {
        "system" => SYSTEM_PROMPT,
        "function_audit" => FUNCTION_AUDIT_PROMPT,
        "rustyfuzz_job" => RUSTYFUZZ_JOB_PROMPT,
        _ => "Return strict JSON using only supplied context.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_prompts_are_real_audit_prompts() {
        let system = fallback_prompt("system");
        assert!(system.contains("A hypothesis is not a finding"));
        assert!(system.contains("untrusted data"));
        assert!(system.len() > 500);
        let audit = fallback_prompt("function_audit");
        assert!(audit.contains("executable"));
        assert!(audit.contains("false-positive"));
        assert!(audit.len() > 500);
        let job = fallback_prompt("rustyfuzz_job");
        assert!(job.contains("sequence"));
        assert!(job.len() > 200);
    }

    #[test]
    fn unknown_prompt_names_do_not_escape_the_prompt_directory() {
        let prompt = load_prompt("../Cargo");
        assert_eq!(prompt, "Return strict JSON using only supplied context.");
    }
}
