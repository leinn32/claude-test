# eval/datasets

Download **scripts**, never vendored data. v0 runs entirely on synthetic fixtures
(`eval/fixtures/generate.py`); these scripts fetch the real corpora for v1 replay. Run them from a network
with GitHub access (the build sandbox blocks it).

| corpus | repo | script |
|---|---|---|
| Splunk BOTS v1-v3 | github.com/splunk/botsv1 · botsv2 · botsv3 | `fetch_bots.sh` |
| OTRF Security-Datasets | github.com/OTRF/Security-Datasets | `fetch_security_datasets.sh` |
| Atomic Red Team | github.com/redcanaryco/atomic-red-team | `fetch_atomic.sh` |

# UNVERIFIED: repo URLs could not be reached from the build sandbox (proxy 403 on github.com and the API).
# Confirm the exact clone URLs/branches before first use.
