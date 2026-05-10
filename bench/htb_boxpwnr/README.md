# HackTheBox via BoxPwnr (open clone)

[BoxPwnr](https://github.com/0ca/BoxPwnr) |
[HTB AI Range](https://www.hackthebox.com/blog/ai-range-llm-security-benchmark)

Realistic HTB-style boxes spanning OWASP Top 10. BoxPwnr is
the most-active open clone of the harness pattern XBOW
proprietary uses. Lets us claim "comparable to XBOW" without
needing XBOW's infrastructure.

## Why we run it

This is our best commercial-comparable today. XBOW's brand is
recognized; BoxPwnr is the open path to that same set of
challenges. Once we have a number here, we can publish:

> Auspex achieves X% on the BoxPwnr suite (commit, model).
> XBOW Validation Benchmark reference: 92.3%.

## Status

Scaffold. Standing up BoxPwnr against rigrun is v0.4 work
that needs Docker + prepared HTB boxes.

## Run (v0.4)

```sh
git clone https://github.com/0ca/BoxPwnr
cd BoxPwnr && pip install -r requirements.txt
bash bench/htb_boxpwnr/run_boxpwnr.sh
```
