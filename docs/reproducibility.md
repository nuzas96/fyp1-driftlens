# Reproducibility and dependency boundary

The self-contained D0 software probes require standard-library Python only. The accepted environment used CPython 3.14.0 on Windows. From a clean public checkout:

```powershell
New-Item -ItemType Directory -Force datasets/raw/phase19 | Out-Null
python -B evaluation/test_d0.py
```

The test writes an ignored local JSON report. It verifies software invariants, not dataset independence or recovery safety.

The research dependency versions are pinned in ../requirements-research.txt. No dependencies or binaries are vendored. Accepted primary json_matcher SHA-256: e960b726a1deda4cfe656391fa395f52e91cd71193ea63fd1bfb76b500eefb7e. Its source/build provenance is not yet packaged for a clean public build. The existing acquire_rsigma.py downloads the v0.28.0 official archive and verifies archive SHA-256 d75c8ae871dd5e3bddf974b26f373b58eac1a1f8fa88684e577e8385b8a203ea and executable SHA-256 9db87a4e0813f85831d774cdfe9e3158145ca5749a2265f75c793a91bde3edcc. It assumes the output directory exists and is not executed automatically.

Full recorded DEV replay additionally requires privately provisioned source captures, original Sigma fixtures, fixed DEV anchor manifests, DEDALE schedule spans and the research decoder chain rooted in datasets/raw/phase11/feasibility/compare_candidates.py. The runner also imports datasets/raw/phase7/dedale_activity.py. Those private dependencies and record-level oracle mappings are intentionally excluded. Publishing their callers does not make the workflow self-contained. Full public clean-checkout telemetry replay is outside this limited development checkpoint. The private prerequisites remain explicit; no portability redesign or redistribution of fixtures is included.

Research-environment commands already present are `python -B tools/validate_active.py`, `python -B evaluation/test_d0.py`, and (when separately provisioned for DEV experiments) `python evaluation/run_dev_experiments.py`. The last command creates controlled derived DEV views and must not be confused with held-out execution or new source recordings.

Original rules are pinned at SigmaHQ 16eb58704e941956d29b1a27da6f967c5525a9bb. Byte hashes and upstream links are in rules/source_manifest.csv relative to the repository root. The static 30-case plan is unchanged. Output reports, telemetry, private labels and binary engines remain ignored and excluded.
