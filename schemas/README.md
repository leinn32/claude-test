# schemas/

Typed contracts (pydantic v2) that are the *only* thing agents exchange. Prose between agents is forbidden
because prose is where injected telemetry hides. `alert` (OCSF Detection Finding in), `envelope` (telemetry
wrapper, guardrail #1), `investigation` (findings, EvidenceRef, the two confidences), `action_proposal`
(guardrail #3/#7 invariants), `review`, `report`, `audit_event`.
