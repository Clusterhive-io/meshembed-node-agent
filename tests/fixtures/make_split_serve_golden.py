"""Regenerates split_serve_golden.json: one serve plan BODY built by the backend's own split_signing.build_body (the same
path that issues stage plans), so the stage tests run the node's real validate_body on a real backend plan.
Run from a checkout of backend/: PYTHONPATH=backend python node-agent/tests/fixtures/make_split_serve_golden.py
The body is unsigned here; the tests sign it with a throwaway key, since the trust root is the pinned set, not this file.
NOTE: MEMBERS below is written BY HAND. It proves the body shape passes the real schema, not where a real plan puts the
coordinator. The membership fact rests on backend/tests/test_split_deliver_db.py:232 (form_chain: members == [big, mid],
coordinator == big) and split_deliver.py:205 ([coord] + stages), read by auditor-3 at 07:48:03Z and 07:49:55Z."""
import json
import pathlib

from app import split_signing as SS

MEMBERS = [
    {"node_id": "coord", "overlay_ip": "10.44.0.10", "endpoint": None, "wg_pubkey": "A" * 43 + "=", "layers": [0, 3],
     "memory_max_mb": 8192},
    {"node_id": "stage-a", "overlay_ip": "10.44.0.11", "endpoint": None, "wg_pubkey": "B" * 43 + "=", "layers": [3, 5],
     "memory_max_mb": 8192},
]
body = SS.build_body(kind="serve", members=MEMBERS, model_sha="a" * 64, coordinator="coord", lifetime_s=3600,
                     now=1800000000.0, plan_id="sp-golden-1", nonce="ab" * 16,
                     placement={"n_layer": 4, "ngl": 2, "ts": [1]}, runtime_set="ab" * 32)
out = pathlib.Path(__file__).with_name("split_serve_golden.json")
out.write_text(json.dumps(body, sort_keys=True, indent=1) + "\n", encoding="utf-8")
print("wrote", out)
