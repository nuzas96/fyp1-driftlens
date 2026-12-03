# Existing executable DEV implementation

d0.py is the initial deterministic baseline; test_d0.py runs 18 software probes using standard-library Python. run_dev_experiments.py is the existing recorded DEV controlled-drift runner; dev_data.py loads fixed recorded/official fixtures. The previously reviewed transformation, gate and logical-event helpers remain in the local research workspace; they are excluded from this repository until inherited-code redistribution permission is confirmed. No L1/A2 implementation is supplied.

Accepted execution meets 29/30 engineering expectations; C19 remains unevaluable. The 30-row configurations.csv is the immutable Phase 18 plan retained byte-for-byte, including its historical PLANNED_NOT_EXECUTED flags. Those flags are plan-era metadata, not the current execution result; see ../docs/dev-results.md for the authoritative accepted outcome. The matrix is a public abstract experiment specification, not record-level ground truth.

dev_parser_contracts.json contains controlled parser configurations, not natural collector evidence or source event values. D0 receives changed telemetry plus a caller-authenticated contract and required field groups. The trust marker is not cryptographic authentication; accepting a marker from untrusted telemetry would break the assumed boundary. The harness keeps expected answers outside D0; this public code contains no actual fixture oracle mappings.

Full replay requires private raw fixtures, decoder helpers, fixed DEV/oracle manifests, Sigma CLI, json_matcher and optional independent RSigma. They are deliberately excluded. See ../docs/reproducibility.md for exact versions, checks and private replay prerequisites. No full clean-checkout replay or independent held-out result is claimed.
