//! Example: Coupled Business Logic with Non-Cancelling Clean Process Tokens
//!
//! Run with: `cargo run --example guarded_logic`

use fuckDebug::protector::{
    expected_clean_token_for_process, get_dynamic_seed, get_suspicion_score, Corruptible,
    CoupledLogic, Protector,
};

struct FinancialReport {
    revenue: f64,
    is_valid: bool,
    digest_tag: [u8; 32],
}

// Implement `Corruptible` using `expected_clean_token_for_process()` rather than
// fixed constants or ad-hoc modulo predicates.
impl Corruptible for FinancialReport {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();
        if score > 100 || token != expected_clean_token_for_process() {
            FinancialReport {
                revenue: self.revenue * 0.5,
                is_valid: false,
                digest_tag: [0u8; 32],
            }
        } else {
            self
        }
    }
}

fn main() {
    let protector = Protector::new(get_dynamic_seed());

    // Seal a protected computation parameter with authenticated encryption
    let sealed_factor = protector.seal_authenticated(b"finance:rate:v1", b"1.125");

    let report = protector.run_coupled(|token| {
        let base_revenue = 1_000_000.0;
        let factor_bytes = protector.unseal_authenticated(&sealed_factor).ok();
        let factor = factor_bytes
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);
        // Legitimacy comes from authenticated decryption, not from comparing a
        // token against the value it was derived from.
        let is_valid = factor_bytes.is_some();

        let tag = fuckDebug::protector::verification::hmac_sha256(
            &token.to_le_bytes(),
            b"financial-report-v1",
        );

        FinancialReport {
            revenue: base_revenue * factor,
            is_valid,
            digest_tag: tag,
        }
    });

    println!("Report Revenue: {:.2}", report.revenue);
    println!("Report Legitimacy: {}", report.is_valid);
    println!(
        "Report Auth Tag Prefix: {:02X}{:02X}{:02X}{:02X}",
        report.digest_tag[0], report.digest_tag[1], report.digest_tag[2], report.digest_tag[3]
    );
}
