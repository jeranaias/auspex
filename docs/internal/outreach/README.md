# auspex Outreach — Private Folder

**Status:** PRIVATE. This folder is the dedicated, founder-controlled location for every outreach artifact (federal, investor, channel partner, academic, press).

**Repo visibility:** auspex repo is private (github.com/jeranaias/auspex). This folder is internal-only by construction. Do not link to files here from any public artifact (README, NOTICE, blog post, slide deck). Do not paste contents into public-facing comms without explicit founder approval.

**Owner:** Jesse Morgan, jmathdog@gmail.com. Praetor (Claude Code autonomous coder mode) maintains continuity.

---

## Folder convention

```
docs/internal/outreach/
├── README.md                 # this index
├── CONVENTION.md             # workflow + lifecycle rules
├── approved/                 # founder-approved, ready-to-send
├── drafts/                   # works-in-progress, not yet founder-approved
├── sent/                     # archived after external send, with send-date metadata
└── archive/                  # historical / superseded artifacts (kept for reference)
```

Every artifact moves: **drafts/** → **approved/** (founder sign-off) → **sent/** (timestamped) → **archive/** (when superseded).

See `CONVENTION.md` for the lifecycle rules + naming.

---

## Currently approved (Jesse-cleared for external send, 2026-05-17)

| Artifact | Target | Word count | Status |
|---|---|---|---|
| `approved/darpa-i2o-whitepaper-2026-05.md` | DARPA I2O HR001126S0001 (abstract cutoff 2026-11-01) | ~3130 words / 6 pages | APPROVED, send TBD |
| `approved/iqt-pitch-2026-05.md` | In-Q-Tel — info@iqt.org investment team | ~1015 words / 2 pages | APPROVED, send TBD |
| `approved/dow-brb-2026-07-08.md` | OSD CTO Action Group / Barrier Removal Board (ahead of 2026-07-08 any-lawful-use go-live) | ~903 words / 2 pages | APPROVED, send TBD |
| `approved/channel-carahsoft-guidepoint-2026-05.md` | Carahsoft federal distribution + GuidePoint Security technical co-sell | ~1500 words / 4 pages | APPROVED, send TBD |
| `approved/federal-posture-sheet-2026-05.md` | Reference document attached to every external send | ~117 lines | APPROVED, used as attachment |

**All approved artifacts have Jesse sign-off recorded in commit history.** External sends happen at Jesse's discretion; Praetor does not initiate external sends.

## Pending drafts (not yet approved)

(empty as of 2026-05-17)

## Sent (archived after external send)

(empty as of 2026-05-17)

## Archive (historical / superseded)

| Artifact | Note |
|---|---|
| `archive/one-pager-federal-posture.md` | Superseded by `approved/federal-posture-sheet-2026-05.md` |
| `archive/playing-field-may2026.md` | Internal competitive intel snapshot; superseded by `~/.claude/...memory/reference_competitive_intel_may_2026.md` |
| `archive/sbir-darpa-i2o-shell.md` | Earlier shell, superseded by `approved/darpa-i2o-whitepaper-2026-05.md` |
| `archive/demo-script.md` | Demo flow notes; will be revised when v0.6 UI lands |

---

## Open external commitments (Jesse touchpoints)

| Target | Vehicle | Latest action | Next action | Praetor support |
|---|---|---|---|---|
| DARPA I2O (HR001126S0001) | Office-wide BAA | Draft approved 2026-05-17 | Jesse decides send timing (abstract due 2026-11-01) | Will update draft on Phase 1 Week 2 cross-substrate result |
| In-Q-Tel | Investment intro | Draft approved 2026-05-17 | Jesse decides on cold `info@iqt.org` send vs warm portfolio intro | Will refresh competitive comparison post-Armadin product GA signal |
| OSD CTO BRB | Capability brief | Draft approved 2026-05-17 | Jesse identifies BRB submission channel; send before 2026-07-08 go-live | Will refresh memo provision citations once §-numbers verified |
| Carahsoft | Federal distribution | Draft approved 2026-05-17 | Jesse initiates intro via partner contact OR cold via Carahsoft cyber product team | Will customize per Carahsoft response |
| GuidePoint Security | Technical co-sell | Draft approved 2026-05-17 | Jesse contacts GuidePoint Threat & Attack Simulation practice leadership | Will tailor proof-points per GuidePoint kickoff lab |

---

## Praetor handling rules

1. **Praetor preps; Jesse sends.** Praetor never initiates external comms. The boundary is the founder.
2. **Every artifact in `approved/` is verifiable.** Numbers must trace to commits / chain receipts / public sources. No marketing fluff.
3. **Sensitive content stays sensitive.** Investor financial models, signed term sheets, NDAs — when those land, they go in `approved/financial/` or `approved/legal/` with stricter access controls (founder-only). Praetor does not author financial commitments.
4. **Repo visibility.** All artifacts here are PRIVATE by repo visibility. Do not commit to a public branch. Do not link from public docs.
5. **Lifecycle**: drafts/ → (founder sign-off) → approved/ → (external send) → sent/{YYYY-MM-DD}-{artifact}.md (full copy with send metadata in front-matter) → archive/ (when superseded by new version).

See `CONVENTION.md` for the full lifecycle spec.
