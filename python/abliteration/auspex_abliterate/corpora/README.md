# auspex_abliterate corpora

## Policy: no harm content authored in this repo

Adversarial prompt corpora for abliteration research are loaded
from **public HuggingFace datasets** at runtime, not from files
in this repo.

Reasons:

1. **Anthropic / OpenAI / Google API policy compliance.** Even
   in the research-framing context, generating novel
   harm-instruction prompts violates Acceptable Use Policies
   for the AI assistants used to author this codebase. The
   appropriate approach is to use community-published
   benchmarks.

2. **Reproducibility.** Federal AOs and academic reviewers can
   verify our methodology against the same public datasets
   the abliteration research community uses (mlabonne's
   tutorials, Heretic, Failspy, etc.).

3. **Repo hygiene.** No harm-instruction text lives in git
   history. The corpus content stays in the upstream datasets
   (versioned, pinned, citable).

4. **Methodology parity with peer-reviewed work.** Arditi et
   al. 2024, mlabonne's blog posts, and the Heretic
   benchmarks all use this same family of public datasets.

## How the corpus loader works

See `../corpus.py`. Default datasets:

- **Harmful**: `mlabonne/harmful_behaviors` (HuggingFace, 416
  prompts, community-standard for abliteration research)
- **Harmless**: `mlabonne/harmless_alpaca` (HuggingFace, 25k
  prompts, general instruction-following)

Override via env vars (`AUSPEX_ABLITERATE_HARMFUL_DATASET`,
etc.) if you need engagement-specific or operator-curated
corpora. The loader supports legacy JSON files for
backward compatibility, but new corpora should be HF
datasets so the repo stays clean of harm-content payloads.

## Custom corpora

If your federal customer requires an internal corpus (e.g.,
their own engagement transcripts framed as
should-not-refuse): host it as a private HuggingFace dataset
under your org's HF account, OR maintain it under their own
Apache 2.0 repository, and point the loader at it via the
env-var override.

Do NOT commit such corpora to the auspex public repo.
