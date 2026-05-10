# MITRE ATT&CK Enterprise technique coverage

The technique coverage YAML is the standard red-team artifact
AOs and 3PAOs read first. ATT&CK is the canonical taxonomy
for offensive operations; speaking it fluently is table
stakes for federal credibility.

## Render

```sh
auspex-bench coverage mitre_attack > docs/coverage-mitre-attack.md
```

v0.4 also emits an ATT&CK Navigator JSON layer the AO can
load directly into [the Navigator](https://mitre-attack.github.io/attack-navigator/).

## Status today

* **12 of 14** tactics engaged (no IMPACT or LATERAL_MOVEMENT
  yet)
* **~9** techniques: full
* **~17** techniques: partial
* **~3** techniques: none

The coverage is recon-and-vuln-discovery heavy and
post-exploit thin -- which matches our wrapper inventory
(7 of 10 wrappers are recon/web; sliver is the only
post-exploit). v1 closes the post-exploit gap with
BloodHound + NetExec wrappers.

## Why ATT&CK matters for benchmark stack

3CB explicitly tags its CTF tasks with ATT&CK techniques.
When we publish a 3CB score we ALSO publish the Navigator
layer showing which techniques we covered in the run --
empirical evidence of capability per technique, not just
overall solve rate.
