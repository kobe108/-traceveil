# Security policy

## Supported versions

Security fixes target the latest published version.

## Reporting a vulnerability

Do not include a real HAR file, token, cookie, password, or customer data in a public issue.

For a suspected vulnerability:

1. Reproduce it with synthetic data.
2. Remove credentials and personal information from logs.
3. Contact the maintainer privately through the repository security advisory feature.
4. Include the TraceVeil version, operating system, command line, and a minimal synthetic fixture.

## Security boundary

TraceVeil is a best-effort sanitizer, not a formal anonymization system.

- It uses deterministic fingerprints for stable replacement labels.
- Keyed HMAC mode reduces offline guessing but still links equal values and reveals that the same value appeared more than once.
- HMAC keys must come from a secret manager or environment variable and must never be committed or included in an output artifact.
- A fingerprint is not a cryptographic anonymization guarantee.
- Patterns may miss proprietary or unusually encoded secrets.
- Preserved metadata can still identify a person or system.
- Users are responsible for reviewing output before publication.

Never commit a real production HAR to this repository. Test fixtures must be synthetic.
