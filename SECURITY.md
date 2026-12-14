# Security Policy

Alak is a security product, so reports about it are taken seriously and reporters
are not penalised for acting in good faith.

## Reporting a vulnerability

**Do not open a public issue, pull request, or discussion for a security vulnerability.**

Report privately through either channel:

1. **GitHub Private Vulnerability Reporting** — the *Security* tab of this repository →
   *Report a vulnerability*. Preferred; it keeps the thread, the fix, and the advisory together.
2. **Email** — `security@kohnex.com` with `[SECURITY]` in the subject.

Include:

- What the issue is and which component is affected (detector layer, API route, auth, billing).
- Reproduction steps or a proof of concept.
- The commit or version you tested.
- Your assessment of impact and any preconditions.
- Whether you intend to publish, and on what timeline.

## What to expect

| Stage | Target |
|---|---|
| Acknowledgement | 3 business days |
| Triage and severity assessment | 10 business days |
| Fix or mitigation plan | 30 days |
| Coordinated disclosure | by agreement, default 90 days |

You will be credited in the advisory unless you ask otherwise.

## Scope

**In scope**

- The detection pipeline: `app/fabrics/threat/`
- The decision layer: `app/oracle/`
- API, authentication, tenancy, and billing: `app/api/`
- The web UI in `app/static/`
- Container and Compose configuration

**Out of scope**

- Vulnerabilities in third-party dependencies — report those upstream. If a dependency
  issue is exploitable through Alak specifically, that is in scope; tell us.
- Findings that require an already-compromised host, physical access, or a malicious administrator.
- Missing hardening headers with no demonstrated impact.
- Automated scanner output with no working proof of concept.
- Denial of service through raw traffic volume against a deployment you do not own.
- **Detection bypasses reported without a reproducible prompt.** A single prompt that
  slips past the classifier is a data point, not a vulnerability. Include the exact input,
  the model version, and the expected classification.

## Safe harbour

We will not pursue legal action against researchers who test against their own deployment,
avoid accessing or exfiltrating data that is not theirs, avoid degrading service for others,
give reasonable time to fix before publishing, and act in good faith.

If you are unsure whether your testing falls inside this policy, ask first at
`security@kohnex.com`.

## Supported versions

Pre-1.0. Fixes land on `main` and ship as patch releases. There are no maintained
backport branches yet; this section will be updated at 1.0.
