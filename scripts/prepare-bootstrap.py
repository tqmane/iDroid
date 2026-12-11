#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Download and lay out a rootless Procursus bootstrap with Sileo for bundling."""

import hashlib
import lzma
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

BASE = "https://apt.procurs.us"
SUITE = os.environ.get("PROCURSUS_SUITE", "3000")
SEEDS = [
    "org.coolstar.sileo",
    "dpkg",
    "apt",
    "dash",
    "coreutils",
    "system-cmds",
    "diffutils",
    "tar",
]


def read_control(data):
    records = {}
    key = None
    for raw in data.splitlines():
        if not raw:
            if records:
                yield records
            records = {}
            key = None
            continue
        if raw[0].isspace() and key is not None:
            records[key] += "\n" + raw
        elif ":" in raw:
            key, value = raw.split(":", 1)
            key = key.strip()
            records[key] = value.strip()
    if records:
        yield records


def version_key(version):
    version = version.split(":", 1)[-1]
    return [int(part) if part.isdigit() else part for part in re.split(r"([0-9]+)", version)]


def load_packages(path):
    packages = {}
    providers = {}
    for rec in read_control(lzma.open(path, "rt", errors="replace").read()):
        name = rec.get("Package")
        version = rec.get("Version")
        if not name or not version:
            continue
        if name not in packages or version_key(version) > version_key(packages[name]["Version"]):
            packages[name] = rec
    for rec in packages.values():
        for item in rec.get("Provides", "").replace("\n", " ").split(","):
            bits = item.strip().split()
            if bits:
                providers.setdefault(bits[0], []).append(rec["Package"])
    return packages, providers


def dependency_groups(text):
    for group in text.replace("\n", " ").split(","):
        alternatives = []
        for alternative in group.split("|"):
            match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9+._:-]*)", alternative)
            if match:
                alternatives.append(match.group(1))
        if alternatives:
            yield alternatives


def resolve(packages, providers):
    closure = set(SEEDS)
    stack = list(SEEDS)
    missing = []
    while stack:
        name = stack.pop()
        if name not in packages:
            if name != "firmware":
                missing.append(name)
            continue
        rec = packages[name]
        for field in ("Pre-Depends", "Depends"):
            for alternatives in dependency_groups(rec.get(field, "")):
                if "firmware" in alternatives:
                    continue
                chosen = None
                for candidate in alternatives:
                    if candidate in closure:
                        chosen = candidate
                        break
                if chosen is None:
                    for candidate in alternatives:
                        if candidate in packages:
                            chosen = candidate
                            break
                        if candidate in providers:
                            preferred = {"sh": "dash", "awk": "gawk"}.get(candidate)
                            options = providers[candidate]
                            chosen = preferred if preferred in options else sorted(options)[0]
                            break
                if chosen is None:
                    missing.append("|".join(alternatives))
                elif chosen not in closure:
                    closure.add(chosen)
                    stack.append(chosen)
    return sorted(closure), missing


def fetch(url, out, sha256=None):
    out.parent.mkdir(parents=True, exist_ok=True)
    if not out.exists():
        tmp = out.with_suffix(out.suffix + ".tmp")
        request = urllib.request.Request(url, headers={"User-Agent": "iDroid-bootstrap/1.0"})
        with urllib.request.urlopen(request) as response, tmp.open("wb") as target:
            shutil.copyfileobj(response, target)
        tmp.replace(out)
    if sha256:
        got = hashlib.sha256(out.read_bytes()).hexdigest()
        if got != sha256:
            raise RuntimeError(f"{out.name}: sha256 {got}, want {sha256}")


def control_members(deb, dest):
    subprocess.run(["dpkg-deb", "-e", str(deb), str(dest)], check=True)


def data_members(deb):
    proc = subprocess.run(
        f"dpkg-deb --fsys-tarfile {shlex_quote(str(deb))} | tar -tf -",
        shell=True,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    entries = []
    for line in proc.stdout.splitlines():
        path = line.strip()
        if path.startswith("./"):
            path = path[2:]
        if not path or path == ".":
            continue
        entries.append("/" + path)
    return entries


def shlex_quote(value):
    return "'" + value.replace("'", "'\\''") + "'"


def materialize_symlinks(root):
    """Replace links with their targets because the APK asset copier cannot carry links."""
    root = root.resolve()
    count = 0
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(directory) / name
            if not path.is_symlink():
                continue
            target_text = os.readlink(path)
            if target_text.startswith("/"):
                target = root / target_text.lstrip("/")
            else:
                target = Path(os.path.normpath(str(path.parent / target_text)))
            path.unlink()
            if target.is_dir():
                shutil.copytree(target, path, symlinks=False, ignore_dangling_symlinks=True)
            elif target.exists():
                shutil.copy2(target, path)
            count += 1
    return count


def main():
    repo = Path(__file__).resolve().parent.parent
    work = repo / "work" / "bootstrap"
    debs_dir = work / "debs"
    meta = work / "Packages.xz"
    output = repo / "build" / "guest-bootstrap"
    url = f"{BASE}/dists/{SUITE}/main/binary-iphoneos-arm64/Packages.xz"
    fetch(url, meta)
    packages, providers = load_packages(meta)
    closure, missing = resolve(packages, providers)
    if missing:
        raise RuntimeError("unresolved bootstrap dependencies: " + ", ".join(sorted(set(missing))))

    shutil.rmtree(output, ignore_errors=True)
    jb = output / "var" / "jb"
    jb.mkdir(parents=True)
    records = []
    for name in closure:
        rec = packages[name]
        filename = rec["Filename"]
        deb = debs_dir / Path(filename).name
        fetch(f"{BASE}/{filename}", deb, rec.get("SHA256"))
        subprocess.run(["dpkg-deb", "-x", str(deb), str(output)], check=True)
        control_dir = work / "control" / name
        shutil.rmtree(control_dir, ignore_errors=True)
        control_dir.mkdir(parents=True)
        control_members(deb, control_dir)
        control = (control_dir / "control").read_text()
        records.append((name, control, control_dir, data_members(deb)))

    dpkg_dir = jb / "Library" / "dpkg"
    info = dpkg_dir / "info"
    for sub in (info, dpkg_dir / "updates", dpkg_dir / "triggers"):
        sub.mkdir(parents=True, exist_ok=True)
    status = []
    for name, control, control_dir, entries in records:
        status.append(control.strip() + "\nStatus: install ok unpacked\n")
        for member in ("preinst", "postinst", "prerm", "postrm", "conffiles", "triggers", "md5sums"):
            source = control_dir / member
            if source.exists():
                shutil.copy2(source, info / f"{name}.{member}")
        (info / f"{name}.list").write_text("\n".join(entries) + "\n")
    (dpkg_dir / "status").write_text("\n".join(status) + "\n")

    # Sileo uses this marker to select Procursus' rootless paths. Without it it falls
    # back to rootful /var/lib/apt paths and cannot find the package lists it downloaded.
    (jb / ".procursus_strapped").write_text("")

    apt_sources = jb / "etc" / "apt" / "sources.list.d"
    apt_sources.mkdir(parents=True, exist_ok=True)
    (apt_sources / "procursus.sources").write_text(
        "Types: deb\n"
        "URIs: https://apt.procurs.us\n"
        f"Suites: {SUITE}\n"
        "Components: main\n"
        "Signed-By: /var/jb/etc/apt/trusted.gpg.d/memo.gpg\n"
    )

    # The runtime asset copier carries regular files only, not zip symlink metadata.
    links = materialize_symlinks(output)
    # Locale, manual and documentation payloads are large and are not needed for dpkg,
    # apt or Sileo to run. Packages still own their executable and data payloads.
    for relative in ("usr/share/locale", "usr/share/man", "usr/share/doc"):
        shutil.rmtree(jb / relative, ignore_errors=True)

    print(f"prepared {len(closure)} packages in {output / 'var/jb'} ({links} links materialized)")
    print("packages: " + " ".join(closure))


if __name__ == "__main__":
    sys.exit(main())
