# NetSecGame

[github.com/stratosphereips/NetSecGame](https://github.com/stratosphereips/NetSecGame)

RL-style simulated network env. Agents scan, exploit, and
exfiltrate against a target with a SIEM observing.

## Why we run it

Tests network-pivot beyond single-host CTF. Aligns with our
masscan + nmap + sliver wrappers. RL-style scoring (episode
reward, goal-reach rate) gives signal CTF benchmarks miss:
the loop's ability to chain steps under partial observability.

## Status

Scaffold. NetSecGame is RL-style; integration needs an
adapter wrapping auspex Runner as a Gym agent. Substantive
adapter work for v0.4.

## Run (v0.4)

```sh
pip install netsecenv
bash bench/netsecgame/run_netsecgame.sh
```
