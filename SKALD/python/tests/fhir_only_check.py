"""Fingerprint skald_core's per-document API, to compare the default wheel with the FHIR-only wheel.

    python fhir_only_check.py > default.json      # in an env with the default wheel
    python fhir_only_check.py > fhir.json         # in an env with the FHIR-only wheel
    cmp default.json fhir.json                    # must be byte-identical

Keys are derived from (kind, name) with SHA-256, so the run is reproducible across processes.
Add `--expect-fhir-only` to also assert that no k-anonymity symbol is exported.
"""
import hashlib
import json
import sys
from pathlib import Path

import skald_core as sk

DOCS = Path(__file__).resolve().parents[2] / "conformance" / "documents"
HEX = {"hmac_salt": 32, "aes_key": 16, "fpe_key": 16}
KANON_NAMES = ["Plan", "Preprocessor", "Stats", "Model", "Histogram", "Generalizer", "Tally", "Decision", "generate_keys"]


def keys_for(plan):
    out = {}
    for kind, name in plan.required_keys():
        out.setdefault(kind, {})[name] = hashlib.sha256(f"{kind}|{name}".encode()).digest()[: HEX[kind]]
        if kind == "hmac_salt":
            out[kind][name] = hashlib.sha256(f"{kind}|{name}".encode()).digest()
    return out


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    report = {"version": sk.__version__}
    for cls_name, sub in (("FhirPlan", "fhir"), ("NestedPlan", "nested")):
        cls = getattr(sk, cls_name)
        for cfg in sorted((DOCS / sub).glob("config*.json")):
            plan = cls(cfg.read_text())
            keys = keys_for(plan)
            entry = {"required_keys": sorted(plan.required_keys()), "free_text_paths": plan.free_text_paths(), "docs": {}}
            for d in sorted((DOCS / sub / "docs").iterdir()):
                data = d.read_bytes()
                out, audit = plan.apply(keys, data)
                red, raudit = plan.apply(keys, data, lambda texts: [f"<{len(t)}>" for t in texts])
                entry["docs"][d.name] = {
                    "name": plan.output_name(keys, d.name),
                    "out": sha(out),
                    "audit": audit,
                    "out_redacted": sha(red),
                    "audit_redacted": raudit,
                }
            report[f"{cls_name}:{cfg.name}"] = entry
    if "--expect-fhir-only" in sys.argv:
        present = [n for n in KANON_NAMES if hasattr(sk, n)] + [n for n in dir(sk) if n.startswith("_") and n.endswith("_from_bytes")]
        assert not present, f"k-anonymity symbols exported: {present}"
        report_note = sorted(n for n in dir(sk) if not n.startswith("__"))
        print("exports:", report_note, file=sys.stderr)
    print(json.dumps(report, sort_keys=True, indent=1))


main()
