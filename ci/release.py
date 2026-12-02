"""Select a stable Arti tag confirmed by both official Tor Project sources."""
import json
import os
from pathlib import Path
import re
import sys
import tomllib
from urllib.request import Request, urlopen

API = "https://gitlab.torproject.org/api/v4/projects/tpo%2Fcore%2Farti"
BLOG = "https://blog.torproject.org/category/releases/"
ABIS = ("arm64-v8a", "armeabi-v7a", "x86_64")


def read(url):
    with urlopen(Request(url, headers={"User-Agent": "tor_android-release-check"}), timeout=45) as response:
        return response.read().decode()


def discover():
    tags = json.loads(read(API + "/repository/tags?search=%5Earti-v&per_page=50"))
    stable = {tag["name"][6:]: tag["commit"]["id"] for tag in tags
              if re.fullmatch(r"arti-v\d+\.\d+\.\d+", tag["name"])}
    announced = re.findall(r"\bArti\s+(\d+\.\d+\.\d+)\s+released\b", read(BLOG), flags=re.I)
    version_key = lambda v: tuple(map(int, v.split(".")))
    suite = max(stable, key=version_key)
    if not announced or suite != max(announced, key=version_key):
        raise SystemExit("Tor release tag and announcement do not agree yet")
    commit = stable[suite]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Invalid upstream revision")
    manifest = read(API + "/repository/files/crates%2Farti-client%2FCargo.toml/raw?ref=" + commit)
    version = tomllib.loads(manifest)["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise ValueError("Not a stable client version")
    return dict(suite=suite, commit=commit, version=version)


def prepare(version):
    manifest = Path("engine/Cargo.toml")
    text = manifest.read_text()
    # Use source from the exact confirmed tag for every direct Arti dependency.
    def pin(match):
        crate = match[1]
        path = Path("upstream/crates") / crate
        package = tomllib.loads((path / "Cargo.toml").read_text())["package"]
        if package["name"] != crate:
            raise ValueError(crate)
        tail = match[2].strip()
        options = (tail[tail.index(","):-1] if tail.startswith("{") and "," in tail else "")
        return f'{crate} = {{ path = "../{path.as_posix()}"{options} }}'
    text = re.sub(r"^(arti-client|safelog|tor-[\w-]+)\s*=\s*(.+)$", pin, text, flags=re.M)
    manifest.write_text(text)
    source = Path("engine/src/lib.rs")
    source.write_text(re.sub(r'const ARTI_COMPONENT_VERSION: &str = "[\d.]+";',
                             f'const ARTI_COMPONENT_VERSION: &str = "{version}";', source.read_text()))


if __name__ == "__main__":
    if sys.argv[1] == "discover":
        result = discover()
        print(json.dumps(result))
        if "GITHUB_OUTPUT" in os.environ:
            with open(os.environ["GITHUB_OUTPUT"], "a") as output:
                for k, value in result.items():
                    print(f"{k}={value}", file=output)
    elif sys.argv[1] == "prepare":
        prepare(sys.argv[2])
