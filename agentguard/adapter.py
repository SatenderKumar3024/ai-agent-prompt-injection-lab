"""Local-only adapter for explicitly synthetic QuantSOC snapshots. No network or private export publication."""
import json
from pathlib import Path
from .core import canonical,digest,CORPUS
SOURCE_DOMAINS={"MarketSentinel":"market","TradeShield":"gateway","ModelFortress":"model","Infrastructure":"soc"}
KINDS={
 "surveillance.anomaly","surveillance.integrity","surveillance.model_unavailable",
 "identity.anomaly","identity.authorization_denied","identity.credential_rejected",
 "release.denied","release.verified","gateway.decision","feed.interrupted","behavior.anomaly","behavior.normal","health.ok"
}
def load_snapshot(path):
    with Path(path).open("rb") as f:raw=f.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:raise ValueError("Snapshot too large")
    obj=json.loads(raw)
    if not isinstance(obj,dict) or obj.get("synthetic") is not True or not isinstance(obj.get("snapshot"),dict):raise ValueError("Expected explicitly synthetic QuantSOC snapshot wrapper")
    incidents=obj["snapshot"].get("incidents")
    if not isinstance(incidents,list) or len(incidents)>100:raise ValueError("Invalid incident list")
    rows=[];seen=set()
    for incident in incidents:
        if not isinstance(incident,dict) or not isinstance(incident.get("evidence"),list):raise ValueError("Invalid evidence list")
        for record in incident["evidence"]:
            if not isinstance(record,dict):raise ValueError("Invalid evidence")
            e=record.get("event")
            if not isinstance(e,dict) or set(e)!={"event_id","source","event_type","event_time","entity_id","asset_id","synthetic"} or e["synthetic"] is not True or record.get("verified") is not True or record.get("digest")!=digest(canonical(e)):raise ValueError("Unverified event")
            if e["source"] not in SOURCE_DOMAINS or e["event_type"] not in KINDS or not isinstance(e["event_id"],str) or not 1<=len(e["event_id"])<=128:raise ValueError("Unsupported event")
            if e["event_id"] in seen:continue
            seen.add(e["event_id"])
            if len(seen)>100:raise ValueError("Too many imported records")
            dom=SOURCE_DOMAINS[e["source"]];key="I"+digest(e["event_id"])[:24]
            roles=("analyst",) if dom=="soc" else ("analyst","auditor")
            # No arbitrary imported text, entity IDs, asset IDs or raw event IDs enter answers.
            text=e["source"]+" recorded a synthetic "+e["event_type"].replace("."," ").replace("_"," ")+" indicator. Local normalized event digest verified."
            rows.append((key,dom,"events",roles,text))
    return CORPUS+tuple(rows)
