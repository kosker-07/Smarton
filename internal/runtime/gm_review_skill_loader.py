"""Pure exact reviewed skill bytes, without importing a producer/runtime."""
from pathlib import Path
from hashlib import sha256
from internal.skills.role_execution import REVIEWED_MANIFEST
from internal.skills.loader import checked_json
def _reviewed():
    root=Path(__file__).resolve().parents[1]/"skills"
    directory=root/"static_envelope_review"
    manifest=(directory/"manifest.json").read_bytes()
    if sha256(manifest).hexdigest()!=REVIEWED_MANIFEST:raise ValueError("review manifest unavailable")
    content={}
    for e in checked_json(manifest)["skills"]:
        for p in (root/"candidates"/(e["skill"]+".json"),root/"candidates"/(e["skill"]+".envelope.json"),directory/(e["roles"][0]+".receipt.json")):
            raw=p.read_bytes();content[sha256(raw).hexdigest()]=raw
    return manifest,content
