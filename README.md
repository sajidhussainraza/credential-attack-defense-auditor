<p align="center">
  <img src="assets/banner.svg" alt="Credential Attack Defense Auditor banner" width="1280">
</p>

<h1 align="center">Credential Attack Defense Auditor</h1>

<p align="center"><strong>Audit declared defences against credential attacks: MFA coverage, rate limiting, breached-password screening, lockout policy and impossible-travel detection. Dependency-free Python CLI.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

Password spraying works where defences are declared, not real. This tool turns a declared identity system posture into a scored,
ranked fix list a reviewer can gate in CI, instead of a spreadsheet nobody
re-reads. Domain: offensive security.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never connects to a live system, probes
> a host, or touches the network, and has no network code at all. All
> shipped samples are synthetic.

## Quick start

```bash
python3 credential_attack_defense_auditor.py examples/sample-hardened.json
python3 credential_attack_defense_auditor.py examples/sample-exposed.json --format json
python3 credential_attack_defense_auditor.py examples/sample-critical.json --format csv --output report.csv
python3 credential_attack_defense_auditor.py examples/sample-exposed.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors. Expected outputs for every sample are shipped beside the
inputs in `examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example Organization",
  "identity_systems": [
    {"id": "identity-system-1", "criticality": "critical",
     "mfa_coverage_complete": true, "breached_password_screening": false}
  ]
}
```

Each identity system declares the controls below as true/false (missing counts
as false). `criticality` is one of critical, high, medium, low and weights
that item in the overall score.

## Checks

| Key | Severity | Weight | Finding when absent |
|---|---|---:|---|
| `mfa_coverage_complete` | critical | 22 | MFA coverage incomplete |
| `breached_password_screening` | critical | 16 | No breached-password screening |
| `rate_limiting_enforced` | high | 14 | Login rate limiting not enforced |
| `lockout_policy_balanced` | high | 12 | Lockout policy missing or abusable |
| `impossible_travel_detection` | high | 12 | No impossible-travel detection |
| `legacy_auth_disabled` | medium | 10 | Legacy authentication still enabled |
| `spray_detection_alerting` | medium | 8 | No password-spray detection |
| `recovery_flow_hardened` | low | 6 | Account recovery flow not hardened |

## Scoring

Per item: earned weight / 100. Overall: criticality-weighted average.
Grades A (90+) to F (below 40); verdicts HARDENED, SUPERVISED, EXPOSED,
UNGUARDED, CRITICAL. See `docs/scoring.md`.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Author

Sajid Hussain Raza, Co-founder and Director, Cyber Legends, Lahore.
https://cyberlegends.org

## License

MIT. See `LICENSE`.
