//! Captures randomized protocol transcripts in tests/vectors/transcripts.json.

#[path = "../tests/support/mod.rs"]
mod support;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use guac::UpdatePolicy::{Consume, Refund};
    let corpus = support::Corpus {
        version: 4,
        draft: "VOLE-IHAT (0x7014) and VOLE-ACT (0x7015) MOLE drafts".into(),
        mole_revision: support::MOLE_REV.into(),
        generation: "captured OS-random transcripts; not deterministic regeneration".into(),
        cases: vec![
            support::capture("anchor-0", Some(0), Refund(1))?,
            support::capture("anchor-1", Some(1), Refund(1))?,
            support::capture("unendorsed", None, Refund(1))?,
            support::capture("consumed", None, Consume)?,
        ],
    };
    std::fs::write(
        "tests/vectors/transcripts.json",
        format!("{}\n", serde_json::to_string_pretty(&corpus)?),
    )?;
    Ok(())
}
