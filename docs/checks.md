# Checks

## MFA coverage incomplete

Key `mfa_coverage_complete`, severity critical, weight 22. One unprotected account is the spraying target that lands. Fix: Enforce phishing-resistant MFA on every account, no exceptions.

## No breached-password screening

Key `breached_password_screening`, severity critical, weight 16. Reused breached passwords fall to stuffing lists instantly. Fix: Screen new passwords against breached corpora.

## Login rate limiting not enforced

Key `rate_limiting_enforced`, severity high, weight 14. Unthrottled endpoints invite high-volume spraying. Fix: Rate-limit by account, IP and device with progressive delays.

## Lockout policy missing or abusable

Key `lockout_policy_balanced`, severity high, weight 12. No lockout invites guessing; naive lockout enables DoS. Fix: Use smart lockout that resists both guessing and denial.

## No impossible-travel detection

Key `impossible_travel_detection`, severity high, weight 12. Stolen sessions surface as impossible geography first. Fix: Alert and step up authentication on impossible travel.

## Legacy authentication still enabled

Key `legacy_auth_disabled`, severity medium, weight 10. Legacy protocols bypass MFA entirely. Fix: Disable legacy auth or scope it to named exceptions.

## No password-spray detection

Key `spray_detection_alerting`, severity medium, weight 8. Low-and-slow spraying hides under per-account thresholds. Fix: Detect spraying patterns across accounts and sources.

## Account recovery flow not hardened

Key `recovery_flow_hardened`, severity low, weight 6. Recovery is the MFA bypass attackers ask for politely. Fix: Harden helpdesk and self-service recovery verification.
