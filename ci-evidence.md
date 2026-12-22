# CI Evidence Archive

Repository: https://github.com/araupooo/postfiatd-mpt-issuance-evidence
Evidence directory: `evidence/2026-12-23-mpt-issuance/`
Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`

This file archives the GitHub Actions results observed for the evidence pack.
The cited runs executed at commit `6d172d3e5d283e2a20452e44fa3e3bdcde4342ba`
(main HEAD before this archive file was added). Adding this file creates a
later commit and triggers a further `evidence` run; the runs cited below are
the ones inspected for this archive.

## Evidence workflow run (success)

- Workflow: `evidence` (`.github/workflows/ci.yml`)
- Run: #2, run ID 51171226753
- URL: https://github.com/araupooo/postfiatd-mpt-issuance-evidence/actions/runs/51171226753
- Commit: `6d172d3e5d283e2a20452e44fa3e3bdcde4342ba`
- Conclusion: Success
- Total duration: 13s; `verify` job: 7s
- Steps (all succeeded): Set up job; Run actions/checkout@v4; Run harness;
  Verify upstream postfiatd pin (fetch + rev-parse HEAD); Verify manifest;
  Tamper detection (one byte must fail verification); Clean-clone check at
  exact commit; Post Run actions/checkout@v4; Complete job.

An earlier `evidence` run #1 at commit `d1025b4` also concluded Success (11s).

Ordering note: in `ci.yml` the manifest verification step runs after the
harness step. The harness writes only `harness-output.json` at the repository
root; it does not regenerate or modify any file under
`evidence/2026-12-23-mpt-issuance/`, so the manifest check verifies the
committed evidence files exactly as checked out. The clean-clone step then
re-clones the repository, checks out the exact run commit, reruns the
harness, and re-verifies the manifest inside the clone.

## Tamper-abort workflow run (expected failure)

- Workflow: `tamper-abort-expected-failure` (`.github/workflows/tamper-abort.yml`),
  manually dispatched from main
- Run: #1, run ID 51171485503
- URL: https://github.com/araupooo/postfiatd-mpt-issuance-evidence/actions/runs/51171485503
- Conclusion: Failure (expected)
- Total duration: 14s; `tamper-abort` job: 6s
- Failing step: "Tamper one byte then verify manifest (expected to FAIL)"
- Log lines observed:

```
Running sha256sum -c MANIFEST.sha256 on tampered copy; nonzero exit expected
REPORT.md: FAILED
INDEX.md: OK
sha256sum: WARNING: 1 computed checksum did NOT match
harness/model.py: OK
scripts/verify-upstream-pin.sh: OK
logs/harness.json: OK
logs/harness.log: OK
clean-clone-transcript.txt: OK
Error: Process completed with exit code 1.
```

## Mutation details

The tamper step copies `evidence/2026-12-23-mpt-issuance/` and appends one
byte (`X`, 0x58) to the copy's `REPORT.md`, then runs
`sha256sum -c MANIFEST.sha256` in the copy.

- `REPORT.md` committed size: 31927 bytes; tampered size: 31928 bytes.
- Expected SHA-256 (from `MANIFEST.sha256`):
  `b7fe4ac59b646f7574b70522fe646b22995a2d831ea83f6d81aba294483a28a8`
- Altered SHA-256 (one appended byte):
  `28ecb72e555da99fd699a5370a5acba8df99b1552b4b1048bda2a1e38d1d18df`
- Result: `REPORT.md: FAILED`, the other six manifest entries OK,
  `sha256sum` exit code 1, workflow conclusion Failure.

## Harness result

- Harness: `evidence/2026-12-23-mpt-issuance/harness/model.py`
- Result: 39/39 cases passed, `overall_pass: true`
- Constants digest:
  `05f7f276f47785141921ab3b5fa256355cb601032f1bf916848c1f28665eedbf`
- Unedited outputs: `evidence/2026-12-23-mpt-issuance/logs/harness.json`,
  `evidence/2026-12-23-mpt-issuance/logs/harness.log`
