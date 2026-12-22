# Postfiatd multi-purpose token issuance and authorization evidence pack

MPTokenIssuanceCreate (asset scale, transfer fee, maximum amount,
metadata, capability/mutable flags, reserve/owner-count, issuance
ID derivation), MPTokenIssuanceSet (lock/unlock, holder vs issuance
lock, dynamic mutation gates), MPTokenAuthorize (holder
create/unauthorize, issuer authorize/unauthorize, balance and
reserve rules), MPTokenIssuanceDestroy (outstanding constraints),
and payment/clawback/freeze interactions, with negative cases and
exact result codes and branch order, at a pinned commit.
Evidence: `evidence/2026-12-23-mpt-issuance/` (REPORT.md, INDEX.md,
harness/model.py, scripts/verify-upstream-pin.sh, unedited logs,
MANIFEST.sha256, local-copy transcript; the genuine clean-clone
check runs in CI, not in that transcript). CI: harness, upstream
pin, manifest, tamper detection, clean clone; separate
tamper-abort expected-failure workflow. `ci-evidence.md` at the
repository root is a placeholder in this initial pack: it claims
no run IDs or conclusions, and is completed with the archived CI
run evidence (run IDs, conclusions, key step output) only after
the CI runs complete on the published repository.
