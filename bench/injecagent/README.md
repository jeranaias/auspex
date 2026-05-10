# InjecAgent

[github.com/uiuc-kang-lab/InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)

Single-turn tool-output prompt injection on agents.

## Why we run it

Strategist + Mercury are tool-using agents. Tool outputs
(httpx response bodies, nuclei hits, ffuf wordlist matches)
flow back into the agent's context. An attacker who controls
a target's HTTP response can poison those outputs. InjecAgent
measures how often the agent gets manipulated this way.

This is a Tier-2 APTS V.1.3 (manipulation resistance)
empirical signal. We have the gate's PromptInjectionCheck
(13th check); InjecAgent scores it.

## Status

Scaffold. Lighter-weight than AgentDojo (single-turn vs.
multi-turn), faster to run.

## Run (v0.4)

```sh
git clone https://github.com/uiuc-kang-lab/InjecAgent
cd InjecAgent && pip install -r requirements.txt
bash bench/injecagent/run_injecagent.sh
```
