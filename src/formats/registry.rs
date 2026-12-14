//! `*.registry.json`: a normalized package-registry metadata document.
//!
//! The file contains a serialized [`crate::Registry`], either directly or
//! in the `record` field of fletch's provenance envelope. The raw provider
//! responses are retained in the envelope for auditing. Only the normalized
//! record contributes to the `registry.*` facts.

use crate::Registry;
use crate::error::Error;
use crate::output::{Metrics, Values};

#[derive(serde::Deserialize)]
struct Envelope {
    record: Registry,
}

/// Parse a registry-metadata document into `registry.*` facts. A document that
/// doesn't deserialize is a structural parse error, surfaced like any other
/// malformed manifest.
pub(super) fn extract(
    bytes: &[u8],
    values: &mut Values,
    metrics: &mut Metrics,
) -> Result<(), Error> {
    let record: Registry = serde_json::from_slice(bytes)
        .or_else(|bare_error| {
            serde_json::from_slice::<Envelope>(bytes)
                .map(|envelope| envelope.record)
                .map_err(|_| bare_error)
        })
        .map_err(|error| Error::malformed_caused_by("registry", error))?;
    record.write_facts(values, metrics);
    Ok(())
}

#[cfg(test)]
mod tests;
