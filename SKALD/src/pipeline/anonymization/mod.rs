//! Anonymization module for the SKALD k-anonymity pipeline.
//!
//! This module implements the two-phase Optimal Lattice Anonymization (OLA) algorithm:
//!
//! - **OLA-1** (`ola` submodule): finds the initial generalization node (`ri`) that satisfies
//!   a memory-based equivalence-class constraint using a synthetic tree search.
//! - **OLA-2** (`ola` submodule): binary-searches the full generalization lattice built from
//!   real data to find the node that minimises DM* while satisfying k-anonymity and suppression
//!   constraints.
//! - **Generalization** (`generalization` submodule): applies the chosen generalization factors
//!   to every chunk and writes the anonymized output files, with a two-pass suppression step.
//!
//! Public types and scan helpers are defined here in `mod.rs` and re-exported so callers can use
//! a flat `pipeline::anonymization::*` import surface.

#[cfg(feature = "kanon")]
mod generalization;
#[cfg(feature = "kanon")]
mod ola;

#[cfg(feature = "kanon")]
pub(crate) use generalization::{ClassTally, generalize_cell};
#[cfg(feature = "kanon")]
pub(crate) use ola::{base_key, z_of_key};

/// l-diversity requirement checked on the written output: every published
/// class must hold at least `l` distinct values of each sensitive attribute.
#[derive(Debug, Clone)]
pub struct LDiversity {
    pub l: usize,
    pub sensitive_attributes: Vec<String>,
}

/// Canonical form of a categorical QI value: surrounding whitespace removed and
/// Unicode NFC, so `" M"`, `"M"` and differently composed accents are one value.
pub fn normalize_categorical(raw: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    raw.trim().nfc().collect()
}

#[cfg(feature = "kanon")]
pub use generalization::{GeneralizationSummary, generalize_and_write_outputs, generalize_and_write_outputs_with};
#[cfg(feature = "kanon")]
pub use ola::{
    CategoricalLevels, GRID_K_VALUES, GRID_SUPPRESSION_LIMITS, GridEntry, INVALID_BIN, IntervalHierarchy,
    MAX_LATTICE_NODES, MAX_NUMERIC_QI_MAGNITUDE, NodeTrace, Ola2NodeScore, Ola2SearchResult, ParameterGrid,
    QuasiIdentifierLite, SensitiveSets, SparseHist, ZHist, allowed_suppressions, attach_categorical_levels,
    build_categorical_levels, build_direct_histogram, build_fixed_interval_hierarchy, build_interval_hierarchy,
    build_sensitive_sets, build_sparse_histogram, build_z_histogram, categorical_ladder_len, compute_equivalence_space,
    compute_k_optimal, compute_parameter_grid, compute_parameter_grid_for, compute_parameter_grid_z, compute_z_weights,
    equivalence_class_stats, find_ola1_initial_ri, find_ola2_best_rf, find_ola2_best_rf_detailed,
    find_ola2_best_rf_z_detailed, find_ola2_with, l_aware_class_sizes, merge_histogram, merge_z_histogram,
    parse_numeric_qi, resolve_qi_columns, scan_chunks_for_flow, within_suppression_limit, z_hist_to_sparse,
};

// Everything below is the k-anonymity side (QI descriptors, scans over chunk files).
#[cfg(feature = "kanon")]
mod shared {
    use super::*;
    use crate::batch::{QiColumns, Stats, Table};
    use crate::pipeline::bootstrap::{PipelineError, RuntimeConfig, validation};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    // ── Shared utility functions ─────────────────────────────────────────────────

    /// Scans all chunk CSV files and computes the global (min, max) for each
    /// numerical column in a single streaming pass.
    ///
    /// Values are read with [`parse_numeric_qi`], exactly as the histogram and the
    /// output step read them, so an unparseable or out-of-range cell (`NA`, `inf`,
    /// `-1e18`) cannot stretch the range and blur every other bin.
    ///
    /// # Returns
    /// A map from column name to `(global_min, global_max)`. Columns with no
    /// parseable values yield `(0.0, 0.0)`.
    ///
    /// # Errors
    /// Returns [`PipelineError`] if a chunk cannot be read, lacks a column, or has
    /// a row whose width differs from its header.
    pub fn compute_numerical_min_max(
        chunk_paths: &[PathBuf],
        numerical_columns: &[String],
    ) -> Result<BTreeMap<String, (f64, f64)>, PipelineError> {
        // A file driver over the batch API's `Stats`, which reads every cell the
        // same way.
        let cols = QiColumns { numeric: numerical_columns.to_vec(), categorical: Vec::new() };
        let mut stats = Stats::new(&cols);
        for chunk_path in chunk_paths {
            stats.observe(&cols, &Table::from_csv_file(chunk_path)?)?;
        }
        Ok(stats.min_max(&cols))
    }

    /// Builds the ordered list of [`QuasiIdentifierLite`] descriptors from the
    /// pipeline configuration and the previously computed min/max map.
    ///
    /// Numerical QIs come first (in config order), followed by categorical QIs.
    /// A numerical QI's generalisation comes from, in order of precedence:
    /// `fixed_bins` (one fixed level, excluded from the lattice search),
    /// `qi_constraints` intervals (a multi-level hierarchy), or uniform bins
    /// widened by its `size` factor.
    ///
    /// # Errors
    /// Returns [`PipelineError`] with code `CONFIG_INVALID` when no QIs are
    /// configured (both `numerical_qis` and `categorical_qis` are empty).
    pub fn build_quasi_identifiers(
        cfg: &RuntimeConfig,
        dynamic_min_max: &BTreeMap<String, (f64, f64)>,
    ) -> Result<Vec<QuasiIdentifierLite>, PipelineError> {
        let mut out = Vec::new();

        for qi in &cfg.numerical_qis {
            let (mn, mx) = dynamic_min_max.get(&qi.column).copied().unwrap_or((0.0, 0.0));
            let interval_hierarchy = if let Some(bins) = cfg.fixed_bins.get(&qi.column) {
                Some(build_fixed_interval_hierarchy(bins.clone()))
            } else {
                cfg.qi_interval_constraints.get(&qi.column).map(|iv| {
                    let split = cfg.size_factors.get(&qi.column).copied().unwrap_or(2).max(2) as usize;
                    build_interval_hierarchy(iv.clone(), split)
                })
            };
            out.push(QuasiIdentifierLite {
                column_name: qi.column.clone(),
                is_categorical: false,
                min_value: Some(mn),
                max_value: Some(mx),
                interval_hierarchy,
                categorical_levels: None,
            });
        }

        for c in &cfg.categorical_qis {
            out.push(QuasiIdentifierLite {
                column_name: c.clone(),
                is_categorical: true,
                min_value: None,
                max_value: None,
                interval_hierarchy: None,
                categorical_levels: None,
            });
        }

        if out.is_empty() {
            return Err(validation("CONFIG_INVALID", "No quasi-identifiers defined", "quasi_identifiers"));
        }

        Ok(out)
    }
}

#[cfg(feature = "kanon")]
pub use shared::{build_quasi_identifiers, compute_numerical_min_max};
