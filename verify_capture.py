from pathlib import Path
import hashlib
import json
import sys

capture = Path(sys.argv[1] if len(sys.argv) > 1 else "evidence.json")
raw = capture.read_bytes()
evidence = json.loads(raw)
assert evidence["format"] == "oneinch-web-context-matrix-v2", "unexpected evidence format"
assert evidence["noSignatureOrTransaction"] is True, "safety-boundary marker missing"
assert evidence["parentOrigin"] == "https://nasserddineb.github.io", "wrong parent origin"
assert evidence["childOrigin"] == "https://nasserddineb.github.io.", "wrong child origin"
session_id = evidence["sessionId"]
records = evidence["records"]
assert len(records) == 13, "complete evidence must contain exactly 13 records"
assert sorted(record["clientSequence"] for record in records) == list(range(1, 14)), "client sequence is not exactly 1..13"
assert all(record["sessionId"] == session_id for record in records), "session mismatch"

def probes(mode):
    found = []
    for record in records:
        data = record.get("data", {})
        if record.get("kind") in ("top-probe", "child-probe") and data.get("mode") == mode:
            found.append(data)
    assert sorted(probe["delayMs"] for probe in found) == [0, 500, 1500, 3000], f"incomplete {mode} probe set"
    return found

top = probes("top")
control = probes("control")
sandbox = probes("sandbox")
assert all(probe["origin"] == "https://nasserddineb.github.io" for probe in top), "wrong top probe origin"
assert all(probe["origin"] == "https://nasserddineb.github.io." for probe in control), "wrong control child origin"
assert all(probe["origin"] == "https://nasserddineb.github.io." for probe in sandbox), "wrong sandbox child URL origin"
assert all(probe["parentObservedEventOrigin"] == "https://nasserddineb.github.io." for probe in control), "control event origin invalid"
assert all(probe["parentObservedEventOrigin"] == "null" for probe in sandbox), "sandbox did not have an opaque messaging origin"
identity_records = [record for record in records if record["kind"] == "wallet-identity"]
assert len(identity_records) == 1, "expected one wallet identity record"
identity = identity_records[0]["data"]
assert isinstance(identity["accounts"], list) and identity["accounts"], "no wallet account captured"
assert isinstance(identity["chainId"], str) and identity["chainId"].startswith("0x"), "invalid chain id"

final = {
    mode: next(probe for probe in values if probe["delayMs"] == 3000)
    for mode, values in (("top", top), ("control", control), ("sandbox", sandbox))
}
exposed = {mode: probe["postEvmMessageType"] == "function" for mode, probe in final.items()}
if not exposed["top"]:
    verdict = "INVALID_ENVIRONMENT_TOP_BRIDGE_ABSENT"
elif exposed["sandbox"]:
    verdict = "CANDIDATE_SURVIVES_SANDBOX_ADMISSION_GATE"
elif exposed["control"]:
    verdict = "SANDBOX_ISOLATION_BLOCKS_CANDIDATE"
else:
    verdict = "CHILD_FRAME_ISOLATION_BLOCKS_CANDIDATE"

result = {
    "evidenceSha256": hashlib.sha256(raw).hexdigest(),
    "records": len(records),
    "sessionId": session_id,
    "actualAccounts": identity["accounts"],
    "chainId": identity["chainId"],
    "finalExposure": exposed,
    "verdict": verdict,
}
print(json.dumps(result, indent=2))
