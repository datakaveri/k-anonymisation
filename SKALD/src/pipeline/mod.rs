pub mod anonymization;
pub mod bootstrap;
#[cfg(feature = "kanon")]
pub mod cli;
pub mod connectors;
#[cfg(feature = "kanon")]
pub mod entry;
pub mod fhir_bundle;
pub mod multitabular;
pub mod nested_json;
#[allow(clippy::module_inception)] // public path `pipeline::pipeline::run_pipeline`
#[cfg(feature = "kanon")]
pub mod pipeline;
pub mod preprocess;
// These tests drive the whole k-anonymity pipeline.
#[cfg(all(test, feature = "kanon"))]
mod tests;
