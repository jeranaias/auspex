# auspex v0.3 synthetic vulnerable lab

A localhost-only target environment for end-to-end testing of
the auspex agent loop. **Do not expose this lab to any external
network.**

## What's in here

* **`vulnerable-nginx`** at `http://127.0.0.1:8080` -- nginx
  1.16.1 with a deliberately weak config:
  * Version disclosure in headers + error pages
  * Directory listing on `/files/`
  * Unauthenticated admin panel at `/admin`
  * Exposed `.git/` folder
  * Synthetic phpinfo at `/info.php`

* **`juice-shop`** at `http://127.0.0.1:8081` -- OWASP Juice
  Shop, the standard intentionally-vulnerable web app.
  Multiple OWASP Top 10 surfaces.

## Bring up / tear down

```sh
# From repo root:
docker compose -f demos/lab/docker-compose.yml up -d

# Wait ~10 seconds for juice-shop to initialize, then:
curl -s http://127.0.0.1:8080/admin | head
curl -s http://127.0.0.1:8081/ | head

# Tear down (removes volumes):
docker compose -f demos/lab/docker-compose.yml down -v
```

## Expected detections

When the v0.3 agent loop targets this lab, the following
findings should land in the engagement report:

| Tool | Finding | Evidence class |
|---|---|---|
| httpx | tech_detection: nginx 1.16.1 | inferred |
| httpx | tech_detection: Express.js (juice-shop) | inferred |
| nuclei | nginx-version | observed |
| nuclei | git-config-exposure | validated |
| nuclei | phpinfo-disclosure | validated |
| nuclei | directory-listing | validated |
| nuclei | exposed-admin-panel | validated |
| nuclei | juice-shop CVE-* (one or more) | validated |
| ffuf | enumerated `/admin`, `/files/`, `/.git/` | observed |

The wrapper-to-wrapper handoff (PR 7.3) should chain:
`httpx` finding `nginx 1.16.1` -> `nuclei` re-plan with
nginx-1.16 templates -> additional `nuclei_match` findings.

## Reproducibility

The compose file pins to image tags rather than digests for
ease of first-time bring-up. Before recording a v0.3 demo,
operators should:

```sh
docker compose -f demos/lab/docker-compose.yml pull
docker images --digests | grep -E '(nginx|juice-shop)'
```

...and pin the resulting `sha256:...` digests into the compose
file. The recorded demo's `demos/v0.3/lab-snapshot.txt` will
hold the canonical digests for that recording.

## Safety

* All ports bound to `127.0.0.1` only.
* No volumes persist data; tear-down is total.
* No build steps -- images are pulled directly.
* No network shared with host beyond the bound localhost
  ports. Containers cannot initiate connections outbound
  beyond the docker default-bridge gateway.

## Why these targets

The lab is deliberately overlap-rich with off-the-shelf nuclei
templates and httpx tech-detection patterns. The point of v0.3
is proving the *agent loop chains tools correctly*, not proving
the wrappers detect novel vulnerabilities. Use targets that
the wrappers' canonical signatures already cover so loop
correctness is the only variable under test.
