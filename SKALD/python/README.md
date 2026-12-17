# skald_core (Python binding)

PyO3/maturin binding over the SKALD crate (`..`). Two builds come from one source tree.

| build | command | exposes |
|---|---|---|
| default (unchanged) | `maturin build --release -m SKALD/python/Cargo.toml` | everything: `Plan`, `Preprocessor`, `Stats`, `Model`, `Histogram`, `Generalizer`, `Tally`, `Decision`, `generate_keys`, `FhirPlan`, `NestedPlan`, `SkaldError` |
| FHIR-only | `maturin build --release -m SKALD/python/Cargo.toml --no-default-features --features fhir` | `FhirPlan`, `NestedPlan`, `SkaldError` |

## The `kanon` feature

`kanon` (on by default, in both `skald_ola2` and `skald_core`) is the k-anonymity engine:
OLA lattice search, k checks, suppression for k, histograms and statistics, the explore-k
grid, the batch k-anon API, the command line and the PostgreSQL connector. With
`--no-default-features` none of that is compiled: the Arrow, PyArrow and Postgres/rustls
dependencies are not built either, and the wheel is about a third of the size.

What a FHIR-only build still compiles, and why:

- `pipeline::fhir_bundle`, `pipeline::nested_json` (`NestedPlan` shares all its code with FHIR, so it stays), and
  `pipeline::preprocess` (hashing with salts, AES, FPE, masking, vault): the FHIR/nested flows call them.
- `pipeline::bootstrap`, the config parser. It parses the whole runtime config, k-anon keys included,
  so a FHIR config is accepted or rejected exactly as before. It therefore still carries
  the config types `LDiversity` and `normalize_categorical` (moved to `anonymization/mod.rs`), the connector
  config types (`DataSource`/`DataSink`, parsing only; the Postgres client is excluded) and `multitabular`
  (`sheet_joins` parsing; pulls `calamine` and `rust_xlsxwriter`).
- `batch::Table` and `Preprocessor` (tabular column de-identification, no k logic; not exposed to Python in this build).

No k-anonymity search, check or suppression code is compiled.

## Checking a FHIR-only build

```
python tests/fhir_only_check.py > default.json                       # env with the default wheel
python tests/fhir_only_check.py --expect-fhir-only > fhir.json        # env with the FHIR-only wheel
cmp default.json fhir.json                                            # byte-identical
```

`tests/test_documents.py` also runs against the FHIR-only wheel (`pytest --noconftest`; the rest of the
suite needs the default wheel and pyarrow). On the Rust side, `cargo test --no-default-features` runs the
tests that do not need the engine.

## Building the FHIR-only wheel for Debian bookworm (glibc 2.36)

Build inside the target image's distro so the wheel links against its glibc, not the host's:

```
docker run --rm -v "$PWD":/src -w /src/SKALD/python python:3.12-slim-bookworm bash -c '
  apt-get update && apt-get install -y --no-install-recommends curl gcc libc6-dev ca-certificates &&
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal && . ~/.cargo/env &&
  pip install maturin &&
  maturin build --release --no-default-features --features fhir -o /src/wheels-out'
```

The wheel metadata still lists `pyarrow` (static in `pyproject.toml`); the FHIR-only build never
imports it, so install with `pip install --no-deps`.
