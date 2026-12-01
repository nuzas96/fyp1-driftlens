# Dataset collection

Both students may independently search all ten rules. Search leads: SigmaHQ regression samples, OTRF Security Datasets, Splunk attack_data, EVTX Attack Samples and documented Windows/Sysmon lab captures. Verify each source before acceptance.

## Intake
Use your own CSV with unique N- or H-prefixed IDs. Record original source URL, licence/permission, parent capture/session, raw SHA-256, event type and window locator. Positive means an independently supported expected rule match; benign requires independent activity/context evidence, not merely a non-match. Preserve original fields and types; record parser version and baseline replay separately. The target is 10 positive and 10 benign held-out base windows per rule, subject to feasibility, plus separate DEV data. Controlled drift is generated later.

## Duplicate review
Identical raw hashes indicate identical bytes, not necessarily identical rule-windows. Preserve applicable rule references and window locators. Compare parent capture/session, event identity and overlapping windows even across formats. Do not count overlapping windows as independent. All derivatives of a source group stay in one partition. Keep one raw copy and preserve review decisions. Mark candidates CANDIDATE until reviewed.

## Safety and privacy
This repository is public: only non-sensitive, public-source metadata belongs here. Keep raw captures, protected labels, oracle mappings, held-out material and credentials in separately controlled storage. Never commit personal data or unlicensed captures. Independent benign evidence is mandatory for G4. Review source provenance, exact rule dependencies, unchanged-rule replay, labels and leakage before acceptance.
