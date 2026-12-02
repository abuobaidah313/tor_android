import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from release import ABIS

out = Path("out")
manifest = {"interface": 1, "minSdk": 24, "version": os.environ["VERSION"],
            "suite": os.environ["SUITE"], "commit": os.environ["REV"], "assets": {}}
for abi in ABIS:
    lib = out / f"{abi}.so"
    with lib.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    manifest["assets"][abi] = {"sha256": digest, "size": lib.stat().st_size}
    lib.rename(out / f"{digest}.so")
payload = json.dumps(manifest, separators=(",", ":")).encode()
with tempfile.TemporaryDirectory() as directory:
    key = Path(directory) / "key.pem"
    key.write_bytes(base64.b64decode(os.environ.pop("SIGNING_KEY"), validate=True))
    message = Path(directory) / "payload"
    message.write_bytes(payload)
    signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                         "-inkey", str(key), "-in", str(message)])
envelope = {k: base64.b64encode(v).decode() for k, v in
            (("payload", payload), ("signature", signature))}
(out / "engine.json").write_text(json.dumps(envelope))
