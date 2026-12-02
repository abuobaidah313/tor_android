import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import shutil
import tempfile

from release import ABIS

out = Path("out")
manifest = {"interface": 1, "minSdk": 24, "version": os.environ["VERSION"],
            "suite": os.environ["SUITE"], "commit": os.environ["REV"], "assets": {}}
for abi in ABIS:
    lib = out / f"{abi}.so"
    with lib.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    filename = f"tor-engine-{abi}-v{manifest['version']}.so"
    manifest["assets"][abi] = {"filename": filename, "sha256": digest, "size": lib.stat().st_size}
    lib.rename(out / filename)
    # The first engine-only app requests the digest filename even with a newer manifest.
    shutil.copyfile(out / filename, out / f"{digest}.so")
payload = json.dumps(manifest, separators=(",", ":")).encode()
with tempfile.TemporaryDirectory() as directory:
    key = Path(directory) / "key.pem"
    key.write_bytes(base64.b64decode(os.environ.pop("SIGNING_KEY").strip(), validate=True))
    public_der = subprocess.check_output(["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"])
    expected = base64.b64decode(Path("engine-signing-public.txt").read_text().strip(), validate=True)
    if public_der != bytes.fromhex("302a300506032b6570032100") + expected:
        raise ValueError("Signing key does not match the public key pinned by the app")
    message = Path(directory) / "payload"
    message.write_bytes(payload)
    signature = subprocess.check_output(["openssl", "pkeyutl", "-sign", "-rawin",
                                         "-inkey", str(key), "-in", str(message)])
envelope = {k: base64.b64encode(v).decode() for k, v in
            (("payload", payload), ("signature", signature))}
(out / "engine.json").write_text(json.dumps(envelope))
(out / "checksums.json").write_text(json.dumps(manifest, indent=2) + "\n")
