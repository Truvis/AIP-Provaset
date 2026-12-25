"""Sign a copy of content/detections with a throwaway key. Test helper, scratch only."""
import sys, json, hashlib, base64, pathlib, shutil, datetime
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
src, dst, version = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3])
key = Ed25519PrivateKey.generate()
pub = {"key_id": "e2e-1", "algorithm": "ed25519", "public_key": base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()}
for d in ("detections", "keys"): (dst / d).mkdir(parents=True, exist_ok=True)
(dst / "keys/e2e-1.json").write_text(json.dumps(pub))
trust = dst.parent / "trust"; trust.mkdir(exist_ok=True); (trust / "e2e-1.json").write_text(json.dumps(pub))
now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
entries = []
for f in sorted((src / "detections").glob("*.json")):
    raw = f.read_bytes(); shutil.copy(f, dst / "detections"); d = json.loads(raw)
    entries.append({"id": d["id"], "path": f"detections/{f.name}", "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "tier": d["validation"]["tier"]})
fmt = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
idx = json.dumps({"schema_version": "1.0", "content_version": version, "generated_at": fmt(now), "expires_at": fmt(now + datetime.timedelta(days=14)), "min_engine": "0.1.0", "entries": entries, "revoked": []}, indent=2).encode()
(dst / "index.json").write_bytes(idx)
(dst / "index.json.sig").write_text(json.dumps({"key_id": "e2e-1", "algorithm": "ed25519", "signature": base64.b64encode(key.sign(idx)).decode()}))
