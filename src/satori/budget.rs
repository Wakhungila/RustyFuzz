use crate::satori::error::SatoriResult;
use crate::satori::types::BudgetReport;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct BudgetTracker {
    report: BudgetReport,
}

impl BudgetTracker {
    pub fn record_call(&mut self, input: &str, output: &str, cached: bool) {
        if cached {
            self.report.cached_model_hits += 1;
        } else {
            self.report.model_calls += 1;
        }
        self.report.approximate_input_tokens += approximate_tokens(input);
        self.report.approximate_output_tokens += approximate_tokens(output);
    }

    pub fn note(&mut self, note: impl Into<String>) {
        self.report.notes.push(note.into());
    }

    pub fn report(&self) -> BudgetReport {
        self.report.clone()
    }
}

/// Hard, concurrency-safe budget for provider LLM calls.
///
/// Calls reserve the worst-case output allowance (4096 tokens, matching the
/// request body) before sending. Once either limit is reached no new provider
/// request can start, including fallback model attempts.
#[derive(Debug, Clone)]
pub struct LlmBudget {
    max_calls: usize,
    max_tokens: usize,
    calls: Arc<AtomicUsize>,
    reserved_tokens: Arc<AtomicUsize>,
}

const MAX_OUTPUT_TOKENS_PER_CALL: usize = 4096;

impl LlmBudget {
    pub fn new(max_calls: usize, max_tokens: usize) -> Self {
        Self {
            max_calls,
            max_tokens,
            calls: Arc::new(AtomicUsize::new(0)),
            reserved_tokens: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn reserve_provider_call(&self, prompt: &str) -> SatoriResult<()> {
        let worst_case_tokens =
            approximate_tokens(prompt).saturating_add(MAX_OUTPUT_TOKENS_PER_CALL);
        self.calls
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                (current < self.max_calls).then_some(current + 1)
            })
            .map_err(|_| {
                anyhow::anyhow!(
                    "hard LLM call budget exhausted ({} call(s) allowed)",
                    self.max_calls
                )
            })?;
        let tokens_reserved =
            self.reserved_tokens
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |current| {
                    current
                        .checked_add(worst_case_tokens)
                        .filter(|next| *next <= self.max_tokens)
                        .map(|_| current + worst_case_tokens)
                });
        if tokens_reserved.is_err() {
            return Err(anyhow::anyhow!(
                "hard LLM token budget exhausted ({} token(s) allowed)",
                self.max_tokens
            ));
        }
        Ok(())
    }

    pub fn exhausted(&self) -> bool {
        self.calls.load(Ordering::SeqCst) >= self.max_calls
            || self.reserved_tokens.load(Ordering::SeqCst) >= self.max_tokens
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn reserved_tokens(&self) -> usize {
        self.reserved_tokens.load(Ordering::SeqCst)
    }
}

pub fn approximate_tokens(text: &str) -> usize {
    (text.len() / 4).max(text.split_whitespace().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llm_budget_refuses_calls_past_the_hard_call_cap() {
        let budget = LlmBudget::new(2, 1_000_000);
        assert!(budget.reserve_provider_call("short").is_ok());
        assert!(budget.reserve_provider_call("short").is_ok());
        assert!(budget.reserve_provider_call("short").is_err());
        assert_eq!(budget.calls(), 2);
        assert!(budget.exhausted());
    }

    #[test]
    fn llm_budget_reserves_worst_case_output_tokens() {
        let budget = LlmBudget::new(10, MAX_OUTPUT_TOKENS_PER_CALL + 10);
        assert!(budget.reserve_provider_call("short").is_ok());
        assert!(budget.reserve_provider_call("short").is_err());
        assert_eq!(budget.calls(), 2);
    }

    #[test]
    fn concurrent_reservations_never_exceed_the_call_cap() {
        let budget = LlmBudget::new(8, 1_000_000);
        let mut handles = Vec::new();
        for _ in 0..32 {
            let budget = budget.clone();
            handles.push(std::thread::spawn(move || {
                budget.reserve_provider_call("concurrent").is_ok()
            }));
        }
        let admitted = handles
            .into_iter()
            .filter_map(|handle| handle.join().ok())
            .filter(|admitted| *admitted)
            .count();
        assert_eq!(admitted, 8);
        assert_eq!(budget.calls(), 8);
    }
}
