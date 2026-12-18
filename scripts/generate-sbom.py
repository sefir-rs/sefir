#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 SBOM from `cargo metadata --locked` (stdlib only)."""
import json
import subprocess
import sys
import uuid

def main() -> int:
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--locked"],
            text=True,
        )
    )
    components = []
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        component = {
            "type": "library",
            "name": package["name"],
            "version": package["version"],
            "bom-ref": f"{package['name']}@{package['version']}",
        }
        if package.get("license"):
            component["licenses"] = [{"expression": package["license"]}]
        if package.get("repository"):
            component["externalReferences"] = [
                {"type": "vcs", "url": package["repository"]}
            ]
        components.append(component)
    root = next(
        (p for p in metadata["packages"] if p.get("id") == metadata["resolve"]["root"]),
        None,
    )
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "sefir-generate-sbom", "version": "0.1.0"}]},
            "component": {
                "type": "application",
                "name": root["name"] if root else "sefir-workspace",
                "version": root["version"] if root else "0.0.0",
            },
        },
        "components": components,
    }
    json.dump(bom, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
