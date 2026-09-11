# audit/

Append-only, SHA-256 hash-chained JSONL (`log.py`). `verify_chain` detects edits, deletions and reordering.
Designed to move to WORM storage unchanged; anchor the per-run head hash externally for tamper-evidence.
