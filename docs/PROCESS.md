# Development Process

This document codifies the development workflow for auspex. It exists
because the project drifted off PR-based development for ~24 commits
(2026-05-10 → 2026-05-12) and we are re-establishing the discipline.

## The rule (non-negotiable)

**Every change to `main` goes through a feature branch + pull request.**

No exceptions for "rapid iteration" / "I'm solo" / "this is a small fix".
The whole point of a federally-auditable software-engineering posture is
that the change record is immutable + reviewable. Direct-to-main
violates that property even on a one-developer team.

### Branch naming

| Prefix | Use | Examples |
|---|---|---|
| `impl/<feature>-vX.Y` | New capability or refactor | `impl/write-file-wrapper-v1.0`, `impl/gate-v0.5` |
| `fix/<scope>` | Bug fix, single concern | `fix/python-c-metachar-carve-out`, `fix/peft-vision-tower-targeting` |
| `docs/<scope>` | Documentation-only change | `docs/readme-expansion`, `docs/benchmark-methodology` |
| `chore/<scope>` | Tooling, CI, dependency bumps | `chore/sbom-cyclonedx`, `chore/upgrade-go-1.23` |
| `praetor/<feature>` | Autonomous-agent-authored work | `praetor/customer-onboarding-doc` |
| `retro/<feature>` | Retroactive synthesis of past direct-pushed work | `retro/abliteration-v0.4.1` |

### PR shape

Every PR description must answer four questions:

1. **What changed?** — bulleted list of file:line touchpoints
2. **Why now?** — link to the issue / discovery / failure-mode that motivated it
3. **How was it verified?** — `go test ./...`, manual smoke, benchmark delta
4. **Federally-relevant impact?** — gate behavior, audit chain, evidence
   encryption, signed-policy semantics. If "none" say so explicitly.

### Merge policy

* All CI must pass: `go test ./...`, `go vet ./...`, `go build ./...`.
* At least one approval from a CODEOWNER (until we have a second
  committer, this defaults to the project lead Jesse Morgan).
* Squash-merge by default; preserve the commit-message body in the
  squash summary so the audit-log narrative survives.
* Branch deleted after merge (auto-delete on GitHub).
* Tag every architectural milestone (`v0.5.0`, `v0.5.1`) with a release
  notes doc at `docs/RELEASE-NOTES-<tag>.md`.

### What about emergency fixes?

For genuine emergencies (gate misbehaving in production, audit chain
corruption, secrets leak) the rule is: **fix immediately on a branch,
push, open PR with `[EMERGENCY]` prefix, self-merge ONLY after the
explicit operator approval is recorded in the PR thread.** The
post-emergency audit must verify the operator approval exists. There is
no "skip the PR" path.

### Branch protection on `main` (recommended GitHub setting)

```
Settings → Branches → Branch protection rules → main
  [x] Require a pull request before merging
  [x] Require approvals (1 from CODEOWNERS)
  [x] Dismiss stale approvals when new commits are pushed
  [x] Require status checks to pass
        - go test
        - go vet
        - go build
  [x] Require branches to be up to date
  [x] Restrict who can push to matching branches  (only admins; admins
                                                   should still PR)
  [x] Do not allow bypassing the above settings
```

This is the OS-level enforcement of the rule above. **Operator-touch
decision**: enable this when you're ready. Doing so will retroactively
block any direct-to-main pushes, including from CI tooling, until they
are tied to a passing PR.

### Praetor-mode addendum

Autonomous-agent ("Praetor") work follows the same rule. The agent
should:

* Create the branch (`praetor/<feature>` or `impl/<feature>-vX.Y`).
* Push commits to the branch.
* Open the PR via `gh pr create` with a structured body.
* **Stop and surface the PR URL to the operator for review.**
  The agent never merges into main itself.
* If multiple consecutive PRs are needed for one logical thrust, the
  agent should stack them and surface the order to the operator.

This was violated in the post-2026-05-09 drift. This document is the
remediation.

### Historical context: the 2026-05-10 → 2026-05-12 drift

A retroactive structured summary of the changes that were direct-pushed
to `main` during the drift period is in
[docs/HISTORY-PR-RETRO.md](HISTORY-PR-RETRO.md). The summary serves as
a substitute audit record; the commits themselves cannot be re-routed
through retroactive PRs because they are already merged in main.

The drift is now closed by:
1. This `docs/PROCESS.md` codifying the rule.
2. The PR opening this very file (so the remediation itself comes
   through the workflow it establishes).
3. The recommendation to enable branch protection on `main`.

Going forward: any commit landing on `main` without an associated PR
should be treated as a process incident requiring an explanation in the
project log.
