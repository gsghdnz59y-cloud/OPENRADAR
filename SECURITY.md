# Security Policy

## Supported versions

Security fixes are prepared on the repository's current `main` branch. No released binary or stable version-support window is currently promised.

## Reporting a vulnerability

Please do not publish credentials, private IP inventories, customer names, authorization documents, live target details, or sensitive evidence in a public issue or pull request. If GitHub private vulnerability reporting is enabled for this repository, use that channel. Otherwise, contact the maintainer privately through a contact method listed on the repository owner's GitHub profile. A report should include only the information needed to reproduce a defect in OPENRADAR itself; redact third-party identifiers and evidence.

The project does not promise a response-time SLA. Do not probe or test systems without their owner's permission while investigating or reporting a concern.

## Current product limits

OPENRADAR currently synchronizes public vulnerability intelligence and stores locally entered inventory and authorization assertions. It does not implement active scanning or verify ownership, permission, device identity, or vulnerability status. An `operator-confirmed` label or active authorization grant is not independent verification.
