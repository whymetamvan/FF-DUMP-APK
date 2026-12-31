
import os
import json
import hashlib
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(".")
OUTPUT = Path("scanner_output")

OUTPUT.mkdir(exist_ok=True)

IMPORTANT_FILES = {
    "AndroidManifest.xml",
    "resources.arsc",
    "global-metadata.dat",
    "libil2cpp.so",
    "libunity.so",
    "libmain.so",
    "apktool.yml",
}

EXTENSIONS = {
    ".dex",
    ".so",
    ".apk",
    ".xapk",
    ".obb",
    ".json",
    ".xml",
    ".dat",
    ".bytes",
    ".bundle",
    ".bin",
    ".config",
}

EXCLUDED_DIRS = {
    ".git",
    ".github",
    "scanner_output",
    "__pycache__",
}

def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def classify(path):
    name = path.name.lower()
    ext = path.suffix.lower()

    if name == "global-metadata.dat":
        return "IL2CPP_METADATA"

    if name.startswith("classes") and name.endswith(".dex"):
        return "ANDROID_DEX"

    if name == "androidmanifest.xml":
        return "ANDROID_MANIFEST"

    if ext == ".so":
        if "arm64-v8a" in str(path):
            return "NATIVE_ARM64"
        if "armeabi-v7a" in str(path):
            return "NATIVE_ARM32"
        return "NATIVE_LIBRARY"

    if ext in {".apk", ".xapk", ".obb"}:
        return "ANDROID_PACKAGE"

    if "assets" in path.parts:
        return "GAME_ASSET"

    if ext in {".json", ".xml", ".config"}:
        return "CONFIGURATION"

    if ext in {".bundle", ".bytes", ".dat", ".bin"}:
        return "GAME_DATA"

    if name in IMPORTANT_FILES:
        return "IMPORTANT_FILE"

    return "OTHER"


def main():
    records = []

    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue

        relative = path.relative_to(ROOT)

        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue

        if path.suffix.lower() not in EXTENSIONS:
            if path.name not in IMPORTANT_FILES:
                continue

        try:
            size = path.stat().st_size

            record = {
                "path": relative.as_posix(),
                "name": path.name,
                "extension": path.suffix.lower(),
                "size_bytes": size,
                "sha256": sha256_file(path),
                "category": classify(relative),
            }

            records.append(record)

        except (OSError, PermissionError) as error:
            print(f"[SKIP] {relative}: {error}")

    records.sort(key=lambda x: (x["category"], x["path"]))

    report = {
        "project": "Free Fire 1.135.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_files": len(records),
        "files": records,
    }

    json_path = OUTPUT / "analysis_report.json"

    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    txt_path = OUTPUT / "analysis_report.txt"

    with txt_path.open("w", encoding="utf-8") as file:
        file.write("FREE FIRE FILE SCANNER\n")
        file.write("=" * 60 + "\n\n")
        file.write(f"Total files: {len(records)}\n\n")

        categories = {}

        for record in records:
            categories.setdefault(record["category"], []).append(record)

        for category, items in categories.items():
            file.write(f"\n[{category}] ({len(items)} files)\n")
            file.write("-" * 60 + "\n")

            for item in items:
                file.write(
                    f"{item['path']} | "
                    f"{item['size_bytes']} bytes\n"
                )

    print(f"[DONE] Files scanned: {len(records)}")
    print(f"[DONE] {json_path}")
    print(f"[DONE] {txt_path}")


if __name__ == "__main__":
    main()
