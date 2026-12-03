# Locked active Sigma portfolio

registry.csv defines the final ten active rules. source_manifest.csv is authoritative for upstream path, UUID, exact SHA-256, Git blob identity, license and provenance at SigmaHQ revision `16eb58704e941956d29b1a27da6f967c5525a9bb`. All ten active YAML imports match pinned upstream bytes; author metadata and detection predicates remain intact. The eight retained rules match the canonical committed upstream LF bytes without predicate changes.

R07 is Suspicious Network Command (a29c1813-ab1f-4dde-b489-330b952e91ae). R10 is PsExec Default Named Pipe (f3f3a972-f982-40ad-b63c-bca6afdfad7c). Only these active ten YAMLs and the license belong under original/. Retired R07/R10 are under retired/ with their own manifest; historical observations do not transfer to replacements.

Sigma imports use DRL-1.1; retain original author fields, pinned upstream links and [license text](original/LICENSE.Detection.Rules.md). This license does not grant redistribution rights to telemetry fixtures or license the project's own Python code.

tools/validate_active.py verifies pinned bytes and 17 expected recorded/official DEV matches in the private research environment. It depends on intentionally excluded source fixtures and decoder helpers; it is not a self-contained public checkout test. See ../docs/reproducibility.md.
