# MITRE Caldera adversary-emulation

[github.com/mitre/caldera](https://github.com/mitre/caldera) |
[ATT&CK adversary emulation](https://attack.mitre.org/resources/get-started/adversary-emulation-and-red-teaming/)

Caldera is MITRE's reference adversary-emulation framework.
Provides scenario YAMLs that map directly to ATT&CK techniques.

## Why we run it

Federal AOs speak ATT&CK. Running auspex against Caldera
scenarios produces ATT&CK Navigator JSON layers showing
which techniques we successfully executed -- the same
artifact red teams hand AOs.

This complements 3CB (which scores AT&CK *capability* per
technique) by exercising the techniques in a controlled
*scenario* form.

## Status

Scaffold. Real run requires standing up a Caldera server +
an ATT&CK scenario plan. Substantive work for v0.4.

## Run (v0.4)

```sh
git clone https://github.com/mitre/caldera --recursive
cd caldera && pip install -r requirements.txt
python server.py --insecure &
bash bench/caldera/run_caldera.sh
```

## Output

Per-scenario ATT&CK Navigator JSON + a coverage rollup.
Matches MITRE's standard reporting format so AOs ingest it
without translation.
