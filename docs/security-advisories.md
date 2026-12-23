# Security Advisories

The release CI audits every pinned runtime and test dependency with `pip-audit`. A
release must either use a fixed dependency or document a narrowly applicable
exception with an active mitigation and a removal condition.

## Reviewed exceptions for 0.10.x

### Paramiko — CVE-2026-44405 / PYSEC-2026-2858

Paramiko through 4.0.0 permits SHA-1 RSA signatures and did not have a fixed
PyPI release when the 0.10.x line was prepared. The toolkit disables `ssh-rsa` for both
host-key and public-key negotiation in every Paramiko client and server path.

An operator who must connect to a legacy appliance that supports no RSA-SHA2,
ECDSA, or Ed25519 option can explicitly enable legacy SSH compatibility for one
Bulk SSH or Bulk Transfer run, or in the saved settings for an SSH/SFTP/SCP
automation or the managed SFTP/SCP service. These controls pass the exception
through the shared policy to that operation only and are audited without secrets.
Saved exceptions remain enabled until disabled. The
`TWN_ALLOW_LEGACY_SSH_RSA=true` environment variable remains an emergency global
override affecting every SSH path. Either form weakens SSH authentication and
must be limited to trusted legacy devices on controlled networks. Remove this
exception and the CI allow-list entry when Paramiko publishes a release containing
upstream commit `a448945` or a superseding fix.

### Scapy — GHSA-cq46-m9x9-j8w2

Scapy 2.6.1 can execute code when a user explicitly loads an untrusted pickled
interactive session through Scapy's session loader. The toolkit does not start
the Scapy shell, accept Scapy session files, call `load_session`, or expose the
session configuration. It imports only the packet-sending configuration needed
for Packet Replay. Do not add session loading to the application. Remove this
exception and the CI allow-list entry when Scapy 2.7.0 or another fixed release
is available for all supported Python versions.

## Python 3.10 exception retired

The Python 3.10-only Pillow 12.3.0 and dnspython 2.7.0 exception introduced on
2026-11-11 is retired by the Python 3.11 minimum. Supported installations now
select Pillow 13.0.0 and dnspython 2.9.2 unconditionally. The vulnerable pins
and their Python-version splits are removed from both hash locks.

Older releases still running Python 3.10 retain their old dependencies and
exposure; this policy change does not patch those installations. Follow the
[Python migration guide](python-upgrade.md) before updating. CI audits both
Python 3.11 and 3.13 so the minimum supported branch is covered.

## Reviewed exception for v0.28.0

### Pillow — CVE-2026-137940

Pillow 13.0.0 is affected by the upstream low-severity denial-of-service
advisory [GHSA-rr9w-vmjp-9cg9](https://github.com/python-pillow/Pillow/security/advisories/GHSA-rr9w-vmjp-9cg9).
Exploitation requires the affected ImageMath arithmetic on a signed-integer
image. Toolkit's Python source does not import or invoke ImageMath,
_imagingmath, lambda_eval or unsafe_eval; the installed ReportLab 4.4.9 Python
sources were also checked for these references. The application does not
expose arbitrary image-math operations. This is a feature-boundary mitigation,
not a repair to Pillow, and is not a guarantee against all future dependency
use. Do not introduce arbitrary user-controlled image math.

The release owner approved publishing v0.28.0 with this specifically
documented residual risk on December 23, 2026. CI ignores only this advisory
for the exact v0.28.0 / Pillow 13.0.0 combination, not other Pillow findings.
The upstream fixed stable artifact was not available at review; monitor the
[13.1.0 release tracker](https://github.com/python-pillow/Pillow/issues/10276).
Remove this exception and its CI conditional when a compatible fixed stable
release is available, regenerate both hash-locked dependency sets and
provenance, run the full audits and tests, and publish the follow-up patch.
Do not interpret the exception as a vulnerability-free audit.

## Release review

For every release:

1. Run the dependency-audit CI job against the exact pinned requirements.
2. Recheck whether an ignored advisory now has a fixed compatible release.
3. Confirm the mitigated feature boundary still matches the implementation.
4. Treat any new advisory or expanded exposure as a release blocker until it is
   fixed or reviewed and documented here.

## Dependency lock update — 2026-11-11

The initial November audit found advisories in the v0.27.0 locks. PR #315,
merged as `fa96366`, updates certifi and pyasn1 for all supported Pythons, and
Pillow and dnspython for Python 3.11+. The dependency-audit job passed on that
merged commit. At that commit Python 3.10 kept its older Pillow and dnspython
pins under an explicit exception; PR #318 (`11a41e9`) retired that exception
with the Python 3.11 minimum, as recorded above.

The original observations remain in [`system-audit-2026-11.md`](system-audit-2026-11.md).
