"""Collect locked dependency metadata and available notices for release review.

This is a review aid, not a license compatibility decision or a complete SBOM.
It includes build/test and non-host dependencies; optional npm packages absent
on this platform remain explicit gaps. No project license is selected.
"""

import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def notice_files(directory, declared=None):
    """Read conventional notice files, refusing paths outside the package."""
    directory = directory.resolve()
    candidates = set()
    if directory.is_dir():
        for parent in [directory, directory / "licenses", directory / "LICENSES"]:
            if parent.is_dir():
                for path in parent.iterdir():
                    if path.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT")):
                        candidates.add(path)
    if declared:
        candidates.add(directory / declared)
    result = []
    for path in sorted(candidates):
        resolved = path.resolve()
        if not resolved.is_relative_to(directory) or not resolved.is_file():
            continue
        raw = resolved.read_bytes()
        result.append({
            "file": path.relative_to(directory).as_posix(),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "text": raw.decode("utf-8", errors="replace"),
        })
    return result


def npm_name(path):
    return path.rsplit("node_modules/", 1)[-1]


def inventory():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--format-version", "1",
        "--manifest-path", str(ROOT / "src-tauri/Cargo.toml"),
    ], cwd=ROOT))  # JSON bytes are UTF-8; never use Windows' locale encoding.
    packages = []
    for package in metadata["packages"]:
        if package["id"] in metadata["workspace_members"]:
            continue
        packages.append({
            "ecosystem": "cargo",
            "name": package["name"],
            "version": package["version"],
            "license": package["license"],
            "source": package["source"],
            "repository": package["repository"],
            "installed": True,
            "notices": notice_files(Path(package["manifest_path"]).parent, package["license_file"]),
        })
    lock = json.loads((ROOT / "package-lock.json").read_bytes())
    for path, package in lock["packages"].items():
        if not path:
            continue
        directory = ROOT / path
        packages.append({
            "ecosystem": "npm",
            "name": package.get("name", npm_name(path)),
            "version": package["version"],
            "license": package.get("license"),
            "source": package.get("resolved"),
            "integrity": package.get("integrity"),
            "dependency_path": path,
            "development": package.get("dev", False),
            "optional": package.get("optional", False),
            "installed": directory.is_dir(),
            "notices": notice_files(directory),
        })
    return sorted(packages, key=lambda p: (p["ecosystem"], p["name"], p["version"]))


def main():
    packages = inventory()
    notices = [
        "LEAKLINE THIRD-PARTY NOTICE COLLECTION — REVIEW REQUIRED\n",
        "Project license: undecided. This collection does not grant rights to Leakline.\n",
        "Includes build/test and non-host dependencies; presence does not prove inclusion in a binary.\n",
        "Review declared license alternatives, source/notice obligations, and gaps before distribution.\n",
    ]
    for package in packages:
        notices.append(f"\n=== {package['ecosystem']}:{package['name']}@{package['version']} ===\n")
        notices.append(f"Declared license: {package['license'] or 'UNKNOWN'}\n")
        if not package["notices"]:
            notices.append("NOTICE TEXT NOT COLLECTED — manual review required.\n")
        for notice in package["notices"]:
            notices.append(f"\n--- {notice['file']} (SHA-256 {notice['sha256']}) ---\n")
            notices.append(notice.pop("text") + "\n")
    report = {
        "schema_version": 1,
        "project_license": "undecided",
        "review_required": True,
        "scope": "Full Cargo resolved graph and npm lock, including build/test and non-host packages",
        "lock_sha256": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                        for name in ["package-lock.json", "src-tauri/Cargo.lock"]},
        "packages": packages,
    }
    output = ROOT / "release-metadata"
    output.mkdir(exist_ok=True)
    (output / "dependency-inventory.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (output / "THIRD_PARTY_NOTICES.txt").write_text("".join(notices), encoding="utf-8")
    missing = sum(not p["notices"] or not p["license"] for p in packages)
    print(f"Inventoried {len(packages)} dependencies; {missing} have missing declarations or notice text.")
    print("Review required. Output: release-metadata/")


if __name__ == "__main__":
    main()
