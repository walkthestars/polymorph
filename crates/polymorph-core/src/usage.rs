//! Token usage and integer-microdollar pricing primitives shared across
//! `polymorph-llm`, `polymorph-delegate`, `polymorph-review`, `polymorph-drive`,
//! and `polymorph-swe`.
//!
//! Pricing and cost are represented strictly in integer microdollars (`u64`,
//! `1 USD = 1_000_000` microdollars) so ledger and receipt structs preserve
//! `Eq` and float-free deterministic hashing.

use serde::{Deserialize, Serialize};

/// Microdollars per US dollar (`1 USD = 1_000_000` microdollars).
pub const MICROS_PER_USD: u64 = 1_000_000;

/// Token counts as reported by a model provider for one or more turns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Input tokens (cache reads included, as the provider counts them).
    pub prompt: u64,
    /// Output tokens (reasoning included, as the provider counts them).
    pub completion: u64,
    /// Prompt tokens served from provider prompt cache, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read: Option<u64>,
    /// Prompt tokens written to provider prompt cache, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write: Option<u64>,
    /// Reasoning/thinking tokens included in completion, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<u64>,
}

impl TokenUsage {
    /// Construct a usage report with only prompt and completion counts.
    pub const fn new(prompt: u64, completion: u64) -> Self {
        Self {
            prompt,
            completion,
            cache_read: None,
            cache_write: None,
            reasoning: None,
        }
    }

    /// Prompt plus completion tokens (saturating).
    pub const fn total(&self) -> u64 {
        self.prompt.saturating_add(self.completion)
    }

    /// Accumulate another turn's counts into `self` with saturating arithmetic.
    pub fn saturating_add_assign(&mut self, other: Self) {
        self.prompt = self.prompt.saturating_add(other.prompt);
        self.completion = self.completion.saturating_add(other.completion);
        self.cache_read = combine_opt(self.cache_read, other.cache_read);
        self.cache_write = combine_opt(self.cache_write, other.cache_write);
        self.reasoning = combine_opt(self.reasoning, other.reasoning);
    }

    /// Return the saturating sum of two usage reports.
    pub fn saturating_add(mut self, other: Self) -> Self {
        self.saturating_add_assign(other);
        self
    }
}

fn combine_opt(lhs: Option<u64>, rhs: Option<u64>) -> Option<u64> {
    match (lhs, rhs) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Provenance of a cost estimate in receipts and `DriveEvent::Budget`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostSource {
    /// Pricing read from the model catalog.
    Catalog,
    /// Pricing overridden on the active `[[providers]]` entry.
    ProviderOverride,
    /// Local loopback/Ollama execution (explicit zero spend).
    LocalZero,
    /// Cloud model with no known pricing (cost emitted as `null`, never `$0`).
    Unpriced,
}

/// Per-million-token rates in integer microdollars (`u64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelPricing {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_input_micros_per_mtok: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_output_micros_per_mtok: Option<u64>,
}

impl ModelPricing {
    /// Estimate integer microdollar cost for `usage`.
    ///
    /// Returns `None` if either rate is absent (never fabricates `$0` for an
    /// unpriced model). Uses `u128` intermediate math rounded to the nearest
    /// microdollar.
    pub fn estimate_cost_micros(&self, usage: &TokenUsage) -> Option<u64> {
        let input_rate = self.cost_input_micros_per_mtok?;
        let output_rate = self.cost_output_micros_per_mtok?;
        let numer = u128::from(usage.prompt)
            .saturating_mul(u128::from(input_rate))
            .saturating_add(u128::from(usage.completion).saturating_mul(u128::from(output_rate)));
        let rounded = numer.saturating_add(500_000) / 1_000_000;
        Some(u64::try_from(rounded).unwrap_or(u64::MAX))
    }
}

/// Render an integer microdollar amount as a fixed-precision USD string
/// (e.g. `1_250_000` -> `"$1.250000"`).
pub fn format_usd_display(micros: u64) -> String {
    let dollars = micros / MICROS_PER_USD;
    let frac = micros % MICROS_PER_USD;
    format!("${dollars}.{frac:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_usage_accumulates_and_skips_absent_optionals_in_json() {
        let a = TokenUsage::new(100, 25);
        let json = serde_json::to_value(a).unwrap();
        assert_eq!(json, serde_json::json!({ "prompt": 100, "completion": 25 }));

        let b = TokenUsage {
            prompt: 50,
            completion: 10,
            cache_read: Some(40),
            cache_write: None,
            reasoning: Some(6),
        };
        let sum = a.saturating_add(b);
        assert_eq!(sum.prompt, 150);
        assert_eq!(sum.completion, 35);
        assert_eq!(sum.total(), 185);
        assert_eq!(sum.cache_read, Some(40));
        assert_eq!(sum.cache_write, None);
        assert_eq!(sum.reasoning, Some(6));

        let sum2 = sum.saturating_add(TokenUsage {
            prompt: 1,
            completion: 2,
            cache_read: Some(5),
            cache_write: Some(3),
            reasoning: None,
        });
        assert_eq!(sum2.cache_read, Some(45));
        assert_eq!(sum2.cache_write, Some(3));
        assert_eq!(sum2.reasoning, Some(6));
    }

    #[test]
    fn model_pricing_returns_none_when_unpriced_and_rounds_integer_micros() {
        let usage = TokenUsage::new(500_000, 250_000);
        assert_eq!(ModelPricing::default().estimate_cost_micros(&usage), None);
        assert_eq!(
            ModelPricing {
                cost_input_micros_per_mtok: Some(3_000_000),
                cost_output_micros_per_mtok: None,
            }
            .estimate_cost_micros(&usage),
            None
        );

        let pricing = ModelPricing {
            cost_input_micros_per_mtok: Some(3_000_000), // $3 / 1M input
            cost_output_micros_per_mtok: Some(15_000_000), // $15 / 1M output
        };
        // 0.5 * $3 + 0.25 * $15 = $1.50 + $3.75 = $5.25 = 5_250_000 micros.
        assert_eq!(pricing.estimate_cost_micros(&usage), Some(5_250_000));
        assert_eq!(format_usd_display(5_250_000), "$5.250000");
        assert_eq!(format_usd_display(0), "$0.000000");
    }
}
