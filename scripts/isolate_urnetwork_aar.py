"""Prepare the URnetwork SDK AAR for this app.

Drops the gomobile `go.*` runtime classes (the app already ships one, patched to pick its
library by process), keeps only the arm64 library and renames libgojni.so to libgourn.so so
it can never collide with the Xray (libgojni) or Psiphon (libgopsi) Go runtimes.
"""
from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = Path(os.environ.get("UR_SDK_SRC", ROOT / "app" / "libs" / "urnetwork-sdk.aar"))
DST = Path(os.environ.get("UR_SDK_DST", ROOT / "app" / "build" / "generated" / "pow-aars" / "urnetwork-isolated.aar"))


def rewrite_jar(src: bytes) -> bytes:
    dst_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(src), "r") as zin, zipfile.ZipFile(dst_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            name = info.filename.replace("\\", "/")
            if name == "go" or name.startswith("go/"):
                continue
            zout.writestr(info, zin.read(info.filename))
    return dst_buf.getvalue()


def main() -> None:
    DST.parent.mkdir(parents=True, exist_ok=True)
    dst_buf = io.BytesIO()
    with zipfile.ZipFile(SRC, "r") as zin, zipfile.ZipFile(dst_buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("jni/") and not name.startswith("jni/arm64-v8a/"):
                continue
            payload = zin.read(info.filename)
            if name == "classes.jar":
                payload = rewrite_jar(payload)
            elif name.endswith("libgojni.so"):
                name = name.replace("libgojni.so", "libgourn.so")
            info.filename = name
            zout.writestr(info, payload)
    DST.write_bytes(dst_buf.getvalue())
    print(f"wrote {DST} ({DST.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
