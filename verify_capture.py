from pathlib import Path
import hashlib
import json
import sys

capture = Path(sys.argv[1] if len(sys.argv) > 1 else "evidence/runtime/capture.jsonl")
records = [json.loads(line) for line in capture.read_text(encoding="utf-8").splitlines() if line.strip()]
assert records, "capture is empty"
previous = "0" * 64
for expected_sequence, record in enumerate(records, 1):
    assert record["serverSequence"] == expected_sequence, "server sequence gap"
    assert record["previousChainHash"] == previous, "previous chain hash mismatch"
    body = {key: value for key, value in record.items() if key != "chainHash"}
    encoded = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert hashlib.sha256(encoded).hexdigest() == record["chainHash"], "record chain hash mismatch"
    previous = record["chainHash"]

sessions = {}
for record in records:
    payload = record["payload"]
    sessions.setdefault(payload.get("sessionId"), []).append(payload)
complete = []
for session_id, payloads in sessions.items():
    if session_id and sum(p.get("kind") == "wallet-identity" for p in payloads) == 1:
        complete.append((session_id, payloads))
assert len(complete) == 1, f"expected exactly one complete session, found {len(complete)}"
session_id, payloads = complete[0]
assert sorted(p["clientSequence"] for p in payloads) == list(range(1, 14)), "client sequence is not exactly 1..13"
assert len(payloads) == 13, "complete session must contain 13 records"

def probes(mode):
    found = []
    for payload in payloads:
        data = payload.get("data", {})
        if payload.get("kind") in ("top-probe", "child-probe") and data.get("mode") == mode:
            found.append(data)
    assert sorted(p["delayMs"] for p in found) == [0, 500, 1500, 3000], f"incomplete {mode} probe set"
    return found

top = probes("top")
control = probes("control")
sandbox = probes("sandbox")
assert all(p["origin"] == "https://nasserddineb.github.io" for p in top), "wrong top origin"
assert all(p["parentObservedEventOrigin"].startswith("https://") for p in control), "control event origin invalid"
assert all(p["parentObservedEventOrigin"] == "null" for p in sandbox), "sandbox did not have an opaque origin"
identity = next(p["data"] for p in payloads if p["kind"] == "wallet-identity")
assert isinstance(identity["accounts"], list) and identity["accounts"], "no wallet account captured"
assert isinstance(identity["chainId"], str) and identity["chainId"].startswith("0x"), "invalid chain id"

final = {
    mode: next(value for value in values if value["delayMs"] == 3000)
    for mode, values in (("top", top), ("control", control), ("sandbox", sandbox))
}
exposed = {mode: value["postEvmMessageType"] == "function" for mode, value in final.items()}
if not exposed["top"]:
    verdict = "INVALID_ENVIRONMENT_TOP_BRIDGE_ABSENT"
elif exposed["sandbox"]:
    verdict = "CANDIDATE_SURVIVES_SANDBOX_ADMISSION_GATE"
elif exposed["control"]:
    verdict = "SANDBOX_ISOLATION_BLOCKS_CANDIDATE"
else:
    verdict = "CHILD_FRAME_ISOLATION_BLOCKS_CANDIDATE"

result = {
    "captureSha256": hashlib.sha256(capture.read_bytes()).hexdigest(),
    "records": len(records),
    "completeSessionId": session_id,
    "chainTip": previous,
    "actualAccounts": identity["accounts"],
    "chainId": identity["chainId"],
    "finalExposure": exposed,
    "verdict": verdict,
}
print(json.dumps(result, indent=2))
