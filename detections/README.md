# Detections

Microsoft Sentinel detection content, one YAML file per detection.

- File name: exactly `DET-<AD|ENTRA|HYB|AZ>-<nnn>.yml` or `DET-...-<nnn>-<lowercase-slug>.yml`.
- Contract: [`schemas/detection.schema.json`](../schemas/detection.schema.json).
- Validated in CI by [`tools/validate_content.py`](../tools/validate_content.py), including:
  - licensing against [`tools/data/licensing-matrix.yml`](../tools/data/licensing-matrix.yml)
    (declare `licensing_gates` for unresolved tables);
  - MITRE consistency against pinned ATT&CK 20.1.
- `status` is the authoring lifecycle (`draft`, `ready`, `deprecated`). **Maturity is derived
  from verdict evidence and is never declared here** ([ADR-0014](../docs/adr/0014-maturity-derived-from-evidence.md)).
- KQL syntax is not checked by the validator/CI; queries are compile-checked against
  `law-hdv-lab-fr` when authored. An automated Kusto.Language parse check is a remaining item.
- Incident creation (`rule.incident.create`) is explicit per rule. Incident validation is
  separate (`validation.incident.expected`) and never affects the alert verdict.

**Phase 3:** real detection content lives in this directory. Schema examples remain in
`tests/fixtures/valid/detections/` and are not real or validated detections.
