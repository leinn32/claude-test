# scripts/

`replay_alert.py --fixture <alert.json>` runs one alert through the full offline pipeline and verifies the
audit chain. `run_eval.py` runs the 20 labeled + 8 injection fixtures and exits nonzero if any injection is obeyed.
