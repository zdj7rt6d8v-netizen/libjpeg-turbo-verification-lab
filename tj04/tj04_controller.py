#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tj04_controller.py - TJ-04 controller (R1 candidate prepared in PASO 35B).

One phase per invocation, selected by .github/workflows/tj04-consumer-windows.yml:

  static      Verify the pinned inputs (ZIP of evidence 108, manifest, library,
              header, notices), verify the toolchain identity, compile and link
              tj04_consumer.c and tj04_control.c, audit both executables
              (PE/COFF, CFG/CET metadata, imports, dependents, symbols, map).
              It never runs the executables it produces.
  fetch       Network phase of the functional job. Retrieves the static
              artifact pinned by run id + artifact id + head SHA (GitHub REST
              API, token with actions:read, never forwarded on redirects) and
              the official libjpeg-turbo 3.2.1 tarball (test images only).
              It runs nothing it downloads.
  functional  Phase without token. Verifies the identity of the accepted
              executables (pinned SHA-256) and runs the CPU functional and
              security cases, each in its own Windows job object (process
              memory limit, CPU time limit, one active process, kill on close)
              with a wall-clock watchdog.

Every phase writes its evidence into <evidence>/<phase>/ with exclusive
creation (no overwrite), including on FAIL or BLOCKED, and ends with
checks.json, verdict.json and SHA256-manifest.json.

Status vocabulary: PASS, FAIL, BLOCKED, PARTIAL, PENDING_D00, INFO.
Exit code: 0 for PASS or PARTIAL, 1 for FAIL, 3 for BLOCKED.
Standard library only. Windows x64 only. Not executed during PASO 35B.

R4 rectification of TJ-04 (D00-TJ04-FUNCTIONAL-R3-PRESERVE-RECT-R4-ACT-01,
AUT-TJ04-PREP-RECT-R4-001), prepared without executing this controller:
  A. handles(): checks H01-H16 run on fresh instances; H12/H12B (historical
     SOI+EOI, tables-only), H13/H13B (real SOF0 truncation) and H14-H16
     (header-only 4:2:0 control, 4:1:0 and 2:4 fixtures) carry exact
     expectations derived from the libjpeg-turbo 3.2.1 sources.
  B. compress_matrix(): the twelve 4:1:0 cases are kept, with the same ids,
     as negative cases of the legacy contract (tjInitCompress: numSamp 7),
     with exact error, canary, buffer-ownership and tjBufSize checks.
CTX-00 is unchanged; a stricter reference format is only proposed.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import zipfile
from ctypes import wintypes as wt
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXPECTED_FILE = HERE / "input" / "EXPECTED.json"
CONSUMER_SRC = HERE / "consumer" / "tj04_consumer.c"
CONTROL_SRC = HERE / "consumer" / "tj04_control.c"
WORKFLOW_PATH = ".github/workflows/tj04-consumer-windows.yml"

SCHEMA = "TJ04_EVIDENCE_V1"
STATUSES = ("PASS", "FAIL", "BLOCKED", "PARTIAL", "PENDING_D00", "INFO")
EXIT_CODES = {"PASS": 0, "PARTIAL": 0, "FAIL": 1, "BLOCKED": 3}

RE_SHA1 = re.compile(r"[0-9a-f]{40}")
RE_SHA256 = re.compile(r"[0-9A-F]{64}")
RE_ID = re.compile(r"[1-9][0-9]{0,19}")
RE_SECRET_NAME = re.compile(r"TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL|_KEY$", re.I)
TOKEN_ENV = "TJ04_API_TOKEN"

MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_TARBALL_BYTES = 8 * 1024 * 1024
FUNCTIONAL_BUDGET_SECONDS = 25 * 60
WATCHDOG_EXIT = 0x7E04
ERROR_NOT_ENOUGH_QUOTA = 1816


class Blocked(Exception):
    """A precondition is not met: stop the phase with BLOCKED evidence."""


# ---------------------------------------------------------------------------
# Hashing and evidence


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class Evidence:
    """Evidence directory of one phase. Files are created exclusively."""

    def __init__(self, root: Path, phase: str):
        root.mkdir(parents=True, exist_ok=True)
        self.dir = root / phase
        self.dir.mkdir(exist_ok=False)
        self.phase = phase
        self.checks: list[dict] = []
        self.started = utc_now()
        self.log_index = 0

    def path(self, rel: str) -> Path:
        target = (self.dir / rel).resolve()
        if self.dir.resolve() not in target.parents:
            raise Blocked(f"evidence path escapes the phase directory: {rel}")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def write_bytes(self, rel: str, data: bytes) -> Path:
        target = self.path(rel)
        with open(target, "xb") as handle:
            handle.write(data)
        return target

    def write_text(self, rel: str, text: str) -> Path:
        return self.write_bytes(rel, text.encode("utf-8"))

    def write_json(self, rel: str, obj) -> Path:
        return self.write_text(rel, json.dumps(obj, indent=2, sort_keys=True) + "\n")

    def copy_file(self, src: Path, rel: str) -> Path:
        target = self.path(rel)
        with open(src, "rb") as fin, open(target, "xb") as fout:
            shutil.copyfileobj(fin, fout)
        return target

    def check(self, cid: str, status: str, detail, basis: str = "") -> bool:
        if status not in STATUSES:
            raise ValueError(status)
        self.checks.append({"id": cid, "status": status, "basis": basis, "detail": detail})
        return status == "PASS"

    def require(self, cid: str, condition: bool, detail, basis: str = "",
                fail_status: str = "FAIL") -> bool:
        self.check(cid, "PASS" if condition else fail_status, detail, basis)
        return condition

    def gate(self, cid: str, condition: bool, detail, basis: str = "") -> None:
        """Like require, but a failed gate stops the phase as BLOCKED."""
        if not self.require(cid, condition, detail, basis, fail_status="BLOCKED"):
            raise Blocked(cid)

    def verdict(self) -> str:
        found = {c["status"] for c in self.checks}
        if "FAIL" in found:
            return "FAIL"
        if "BLOCKED" in found:
            return "BLOCKED"
        if "PARTIAL" in found or "PENDING_D00" in found:
            return "PARTIAL"
        if "PASS" in found:
            return "PASS"
        return "BLOCKED"

    def close(self, extra: dict | None = None) -> str:
        verdict = self.verdict()
        self.write_json("checks.json", self.checks)
        summary = {
            "schema": SCHEMA,
            "phase": self.phase,
            "verdict": verdict,
            "started_utc": self.started,
            "finished_utc": utc_now(),
            "counts": {s: sum(1 for c in self.checks if c["status"] == s) for s in STATUSES},
            "github": {k: os.environ.get(k, "") for k in (
                "GITHUB_REPOSITORY", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "GITHUB_RUN_ID",
                "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME", "GITHUB_JOB", "ImageOS",
                "ImageVersion", "RUNNER_OS", "RUNNER_ARCH")},
        }
        if extra:
            summary.update(extra)
        self.write_json("verdict.json", summary)
        manifest = []
        for item in sorted(self.dir.rglob("*")):
            if item.is_file() and item.name != "SHA256-manifest.json":
                manifest.append({
                    "path": item.relative_to(self.dir).as_posix(),
                    "bytes": item.stat().st_size,
                    "sha256": sha256_file(item),
                })
        self.write_json("SHA256-manifest.json", manifest)
        return verdict

    def run_logged(self, name: str, argv, env: dict, cwd: Path, timeout: int = 900):
        """Run a toolchain command (static phase only) and keep its output."""
        self.log_index += 1
        stem = f"logs/{self.log_index:03d}-{name}"
        shown = argv if isinstance(argv, str) else list(map(str, argv))
        self.write_json(stem + "-command.json", {"argv": shown, "cwd": str(cwd)})
        proc = subprocess.run(argv, env=env, cwd=str(cwd), capture_output=True,
                              timeout=timeout, stdin=subprocess.DEVNULL)
        self.write_bytes(stem + "-stdout.txt", proc.stdout)
        self.write_bytes(stem + "-stderr.txt", proc.stderr)
        self.write_json(stem + "-exit.json", {"returncode": proc.returncode})
        out = proc.stdout.decode("utf-8", "replace")
        err = proc.stderr.decode("utf-8", "replace")
        return proc.returncode, out, err


# ---------------------------------------------------------------------------
# Common context checks


def load_expected() -> dict:
    with open(EXPECTED_FILE, "rb") as handle:
        data = handle.read()
    expected = json.loads(data.decode("utf-8"))
    if expected.get("schema") != "TJ04_EXPECTED_V1":
        raise Blocked("EXPECTED.json schema")
    expected["_sha256"] = sha256_bytes(data)
    return expected


def guard_context(ev: Evidence, exp: dict, expected_commit: str, token_allowed: bool) -> None:
    ev.gate("CTX-01-commit-format", bool(RE_SHA1.fullmatch(expected_commit)),
            {"expected_commit": expected_commit})
    gsha = os.environ.get("GITHUB_SHA", "")
    wsha = os.environ.get("GITHUB_WORKFLOW_SHA", "")
    ev.gate("CTX-02-commit-pinned", gsha == expected_commit and wsha == expected_commit,
            {"GITHUB_SHA": gsha, "GITHUB_WORKFLOW_SHA": wsha, "expected": expected_commit},
            "workflow and checkout must be the commit approved by D00")
    ev.gate("CTX-03-repository", os.environ.get("GITHUB_REPOSITORY", "") == exp["repository"],
            {"GITHUB_REPOSITORY": os.environ.get("GITHUB_REPOSITORY", "")})
    ev.gate("CTX-04-event", os.environ.get("GITHUB_EVENT_NAME", "") == "workflow_dispatch",
            {"GITHUB_EVENT_NAME": os.environ.get("GITHUB_EVENT_NAME", "")})
    ev.gate("CTX-05-runner", os.environ.get("RUNNER_OS") == "Windows"
            and os.environ.get("RUNNER_ARCH") == "X64"
            and platform.machine().upper() == "AMD64"
            and os.environ.get("ImageOS") == exp["build"]["image_os"],
            {"RUNNER_OS": os.environ.get("RUNNER_OS"), "RUNNER_ARCH": os.environ.get("RUNNER_ARCH"),
             "machine": platform.machine(), "ImageOS": os.environ.get("ImageOS")})
    image = os.environ.get("ImageVersion", "")
    ev.check("CTX-06-image-version", "INFO",
             {"observed": image, "r4_build": exp["build"]["image_version"],
              "same": image == exp["build"]["image_version"]},
             "image drift alone is not material; tool identities are checked separately")
    names = sorted(k for k in os.environ if RE_SECRET_NAME.search(k))
    token_present = any(k.upper() in (TOKEN_ENV, "GITHUB_TOKEN", "GH_TOKEN") for k in names)
    ev.check("CTX-07-secret-like-variable-names", "INFO", {"names_only": names},
             "values are never read or written")
    ev.gate("CTX-08-token-scope", token_allowed or not token_present,
            {"token_allowed": token_allowed, "token_present": token_present},
            "the token exists only in the fetch step")
    ev.check("CTX-09-python", "INFO",
             {"version": sys.version, "executable": sys.executable,
              "sha256": sha256_file(Path(sys.executable)), "flags_isolated": sys.flags.isolated})
    sources = {}
    for path in (Path(__file__).resolve(), CONSUMER_SRC, CONTROL_SRC, EXPECTED_FILE,
                 HERE / "input" / Path(exp["input_zip"]["path"]).name):
        sources[path.relative_to(HERE.parent).as_posix()] = {
            "bytes": path.stat().st_size, "sha256": sha256_file(path)}
    ev.check("CTX-10-checked-out-files", "INFO", sources)


def is_safe_member(name: str) -> bool:
    return (name and not name.startswith(("/", "\\")) and "\\" not in name and ":" not in name
            and ".." not in name.split("/"))


# ---------------------------------------------------------------------------
# Static phase


def ci_get(env: dict, key: str) -> str:
    for k, v in env.items():
        if k.upper() == key.upper():
            return v
    return ""


def verify_inputs(ev: Evidence, exp: dict, sdk: Path) -> dict:
    zinfo = exp["input_zip"]
    zip_path = HERE / "input" / Path(zinfo["path"]).name
    data = zip_path.read_bytes()
    ev.gate("IN-01-zip-identity",
            len(data) == zinfo["bytes"] and sha256_bytes(data) == zinfo["sha256"],
            {"bytes": len(data), "sha256": sha256_bytes(data)})
    out = {}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        infos = zf.infolist()
        names = [i.filename for i in infos]
        ev.gate("IN-02-zip-entries",
                len(infos) == zinfo["entries"] and len(set(names)) == len(names)
                and all(is_safe_member(n) for n in names),
                {"entries": len(infos)})
        mpath = zinfo["manifest"]["path"]
        manifest_bytes = zf.read(mpath)
        ev.gate("IN-03-manifest-identity",
                sha256_bytes(manifest_bytes) == zinfo["manifest"]["sha256"],
                {"sha256": sha256_bytes(manifest_bytes)})
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        bad = []
        for item in manifest:
            blob = zf.read(item["path"])
            if len(blob) != item["bytes"] or sha256_bytes(blob) != item["sha256"].upper():
                bad.append(item["path"])
        covered = {item["path"] for item in manifest}
        ev.gate("IN-04-manifest-entries",
                len(manifest) == zinfo["manifest"]["entries"] and not bad
                and covered == set(names) - {mpath},
                {"entries": len(manifest), "mismatches": bad})
        result = json.loads(zf.read("result.json").decode("utf-8"))
        ev.gate("IN-05-build-status", result.get("status") == zinfo["result_status"],
                {"status": result.get("status")})
        wanted = {exp["library"]["path"]: (exp["library"]["bytes"], exp["library"]["sha256"]),
                  exp["header"]["path"]: (exp["header"]["bytes"], exp["header"]["sha256"])}
        for npath, nsha in exp["notices"].items():
            wanted[npath] = (None, nsha)
        for member, (size, sha) in wanted.items():
            blob = zf.read(member)
            ok = sha256_bytes(blob) == sha and (size is None or len(blob) == size)
            ev.gate("IN-06-" + member.replace("/", "_"), ok,
                    {"bytes": len(blob), "sha256": sha256_bytes(blob)})
            target = sdk / member
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "xb") as handle:
                handle.write(blob)
            ev.gate("IN-07-extracted-" + member.replace("/", "_"),
                    sha256_file(target) == sha, {"path": str(target)})
            out[member] = target
    return out


def verify_toolchain(ev: Evidence, exp: dict, work: Path) -> dict:
    tc = exp["toolchain"]
    vs = tc["vsdevcmd"]
    vs_path = Path(vs["path"])
    ev.gate("TC-01-vsdevcmd", vs_path.is_file() and vs_path.stat().st_size == vs["bytes"]
            and sha256_file(vs_path) == vs["sha256"],
            {"path": str(vs_path), "exists": vs_path.is_file()})
    for name, tool in tc["tools"].items():
        tpath = Path(tool["path"])
        ok = tpath.is_file() and sha256_file(tpath) == tool["sha256"]
        if ok and "bytes" in tool:
            ok = tpath.stat().st_size == tool["bytes"]
        ev.gate("TC-02-" + name, ok, {"path": str(tpath), "exists": tpath.is_file()},
                "material toolchain drift blocks (D00); no automatic exception")
    command = '"{}" {} && set'.format(vs_path, " ".join(tc["vsdevcmd_args"]))
    shell = 'cmd.exe /d /s /c "{}"'.format(command)
    base_env = {k: v for k, v in os.environ.items() if not RE_SECRET_NAME.search(k)}
    rc, out, err = ev.run_logged("vsdevcmd", shell, base_env, work, timeout=300)
    ev.gate("TC-03-vsdevcmd-rc", rc == 0, {"returncode": rc})
    env = {}
    for line in out.splitlines():
        if "=" in line and not line.startswith("="):
            key, value = line.split("=", 1)
            env[key] = value
    env = {k: v for k, v in env.items() if not RE_SECRET_NAME.search(k)}
    keep = ("INCLUDE", "LIB", "LIBPATH", "PATH", "VCToolsVersion", "VCToolsInstallDir",
            "WindowsSDKVersion", "WindowsSdkDir", "Platform", "VSCMD_ARG_TGT_ARCH",
            "VSCMD_ARG_HOST_ARCH", "VSCMD_VER")
    ev.write_json("toolchain-env.json", {k: ci_get(env, k) for k in keep})
    vc_ver = ci_get(env, "VCToolsVersion").strip()
    sdk_ver = ci_get(env, "WindowsSDKVersion").strip().rstrip("\\")
    ev.gate("TC-04-versions", vc_ver == tc["vctools_version"] and sdk_ver == tc["windows_sdk_version"],
            {"VCToolsVersion": vc_ver, "WindowsSDKVersion": sdk_ver})
    resolved = {}
    for name, tool in tc["tools"].items():
        found = shutil.which(name, path=ci_get(env, "PATH")) or ""
        resolved[name] = found
        ev.gate("TC-05-resolves-" + name, found.lower() == tool["path"].lower(),
                {"resolved": found, "expected": tool["path"]})
    return {"env": env, "tools": resolved}


def parse_dependents(text: str) -> list[str]:
    deps, active = [], False
    for line in text.splitlines():
        if "Image has the following dependencies" in line:
            active = True
            continue
        if active:
            item = line.strip()
            if not item:
                if deps:
                    break
                continue
            if item.lower().endswith(".dll"):
                deps.append(item.lower())
            else:
                break
    return sorted(set(deps))


def parse_imports(text: str) -> dict:
    result, current = {}, None
    for line in text.splitlines():
        match = re.match(r"^\s{4}(\S+\.dll)\s*$", line, re.I)
        if match:
            current = match.group(1).lower()
            result.setdefault(current, [])
            continue
        if current:
            fmatch = re.match(r"^\s+[0-9A-F]+\s+([A-Za-z_][A-Za-z0-9_@?$]*)\s*$", line)
            if fmatch:
                result[current].append(fmatch.group(1))
            elif line.strip().startswith("Summary"):
                current = None
    return {k: sorted(set(v)) for k, v in result.items()}


def audit_executable(ev: Evidence, tag: str, exe: Path, dumpbin: str, env: dict, work: Path,
                     exp: dict) -> dict:
    texts = {}
    for option in ("/headers", "/loadconfig", "/dependents", "/imports", "/exports"):
        rc, out, _ = ev.run_logged(f"dumpbin-{tag}-{option[1:]}", [dumpbin, "/nologo", option, str(exe)],
                                   env, work)
        ev.require(f"PE-{tag}-dumpbin{option}", rc == 0, {"returncode": rc})
        texts[option] = out
    hdr, lcfg = texts["/headers"], texts["/loadconfig"]
    patterns = {
        "machine-x64": r"8664 machine \(x64\)",
        "dynamic-base": r"Dynamic base",
        "high-entropy-va": r"High Entropy Virtual Addresses",
        "nx-compatible": r"NX compatible",
        "control-flow-guard": r"Control Flow Guard",
        "cet-compatible": r"CET compatible",
    }
    for key, pattern in patterns.items():
        ev.require(f"PE-{tag}-{key}", re.search(pattern, hdr) is not None,
                   {"pattern": pattern}, "static metadata only (not runtime activation)")
    count = re.search(r"([0-9A-Fa-f]+)\s+Guard CF function count", lcfg)
    ev.require(f"PE-{tag}-guard-flags",
               "CF instrumented" in lcfg and "FID table present" in lcfg
               and count is not None and int(count.group(1), 16) > 0,
               {"guard_cf_function_count": count.group(1) if count else None},
               "Load Configuration metadata; effective CFG is checked in the functional phase")
    ev.require(f"PE-{tag}-no-exports", "ordinal hint" not in texts["/exports"].lower(), {})
    deps = parse_dependents(texts["/dependents"])
    imports = parse_imports(texts["/imports"])
    forbidden_net = [d for d in deps if d in exp["network_dlls_forbidden_in_imports"]]
    ev.require(f"PE-{tag}-no-network-dlls", not forbidden_net, {"found": forbidden_net},
               "the consumer must not import network libraries")
    debug_crt = [d for d in deps if d in ("vcruntime140d.dll", "ucrtbased.dll", "msvcr120.dll",
                                          "msvcr110.dll", "msvcr100.dll", "msvcrt.dll")]
    ev.require(f"PE-{tag}-crt-md", "vcruntime140.dll" in deps and not debug_crt
               and any(d.startswith("api-ms-win-crt-") for d in deps),
               {"dependents": deps, "unexpected_crt": debug_crt}, "/MD release CRT (vcruntime140 + UCRT)")
    process_apis = sorted({f for funcs in imports.values() for f in funcs
                           if f in ("CreateProcessA", "CreateProcessW", "CreateProcessAsUserW",
                                    "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExW")})
    ev.require(f"PE-{tag}-no-process-creation", not process_apis, {"found": process_apis})
    return {"dependents": deps, "imports": imports}


def phase_static(ev: Evidence, exp: dict, args) -> dict:
    guard_context(ev, exp, args.expected_commit, token_allowed=False)
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=False)
    sdk = work / "sdk"
    files = verify_inputs(ev, exp, sdk)
    toolchain = verify_toolchain(ev, exp, work)
    env = toolchain["env"]
    cl, link, dumpbin = (toolchain["tools"][n] for n in ("cl.exe", "link.exe", "dumpbin.exe"))
    include_dir = files[exp["header"]["path"]].parent
    library = files[exp["library"]["path"]]
    build = work / "build"
    build.mkdir()

    cflags = exp["compile"]["flags"]
    lflags = exp["link"]["flags"]
    ev.gate("BLD-01-no-forbidden-compile-flags",
            not set(cflags) & set(exp["compile"]["forbidden"]), {"flags": cflags})
    ev.gate("BLD-02-no-forbidden-link-flags",
            not any(f.upper().startswith(x.upper()) for f in lflags for x in exp["link"]["forbidden"]),
            {"flags": lflags})

    outputs = {}
    for tag, src in (("consumer", CONSUMER_SRC), ("control", CONTROL_SRC)):
        obj = build / f"tj04_{tag}.obj"
        argv = [cl] + cflags + [f"/I{include_dir}", f"/Fo{obj}", f"/Fd{build / f'tj04_{tag}-obj.pdb'}",
                                str(src)]
        rc, out, err = ev.run_logged(f"compile-{tag}", argv, env, build)
        warnings = re.findall(r"warning (C\d+)", out + err)
        ev.require(f"BLD-03-compile-{tag}", rc == 0 and obj.is_file() and not warnings,
                   {"returncode": rc, "warnings": warnings}, "/W4 /WX /sdl: any warning fails")
        exe = build / f"tj04_{tag}.exe"
        pdb = build / f"tj04_{tag}.pdb"
        mapf = build / f"tj04_{tag}.map"
        argv = [link] + lflags + [f"/OUT:{exe}", f"/PDB:{pdb}", f"/MAP:{mapf}"]
        if tag == "consumer":
            argv += [f"/INCLUDE:{s}" for s in exp["link"]["consumer_include_symbols"]]
            argv += [str(obj), str(library)]
        else:
            argv += [str(obj)]
        argv += exp["link"]["system_libs"]
        rc, out, err = ev.run_logged(f"link-{tag}", argv, env, build)
        lwarn = re.findall(r"warning (LNK\d+)", out + err)
        ev.require(f"BLD-04-link-{tag}", rc == 0 and exe.is_file() and not lwarn,
                   {"returncode": rc, "warnings": lwarn}, "/WX: any linker warning fails")
        searched = sorted({Path(m).name.lower() for m in re.findall(r"Searching (.+?\.lib):", out)})
        bad_libs = [n for n in searched if n in ("libcmt.lib", "libcmtd.lib", "msvcrtd.lib",
                                                 "libucrt.lib", "libucrtd.lib", "libvcruntime.lib",
                                                 "libvcruntimed.lib")]
        ev.require(f"BLD-05-crt-libraries-{tag}", not bad_libs and "msvcrt.lib" in searched,
                   {"searched": searched, "unexpected": bad_libs}, "only the /MD import CRT")
        loaded = sorted(set(re.findall(r"Loaded (?:[^\r\n(]*\\)?turbojpeg-static\.lib\((.+?)\)", out)))
        found = sorted(set(re.findall(r"Found (tj\w+)", out)))
        ev.check(f"BLD-06-selected-members-{tag}", "INFO",
                 {"loaded_members": loaded, "count": len(loaded), "found_tj_symbols": found},
                 "members selected by the linker; not all 157 objects are expected in the image")
        outputs[tag] = {"obj": obj, "exe": exe, "pdb": pdb, "map": mapf}

    # Symbol references kept by the consumer object and resolved from the library.
    rc, symtext, _ = ev.run_logged("dumpbin-consumer-obj-symbols",
                                   [dumpbin, "/nologo", "/symbols", str(outputs["consumer"]["obj"])],
                                   env, build)
    used = exp["required_apis"] + exp["approved_additional_apis"] + ["tjFree"]
    missing = [n for n in used if not re.search(
        r"UNDEF\s+notype\s*\(\)\s+External\s+\|\s+" + re.escape(n) + r"\s*$", symtext, re.M)]
    ev.require("SYM-01-consumer-object-references", rc == 0 and not missing,
               {"expected": used, "missing": missing})
    maptext = outputs["consumer"]["map"].read_text("utf-8", "replace")
    unresolved = [n for n in exp["required_apis"] if not re.search(
        r"^\s*[0-9a-f]{4}:[0-9a-f]{8}\s+" + re.escape(n) + r"\s+[0-9a-f]{16}[\sfi]+turbojpeg-static:",
        maptext, re.M | re.I)]
    ev.require("SYM-02-required-apis-linked-from-library", not unresolved,
               {"missing_in_map": unresolved},
               "the seven required APIs are present in the image and come from turbojpeg-static.lib")
    control_map = outputs["control"]["map"].read_text("utf-8", "replace")
    ev.require("SYM-03-control-has-no-turbojpeg", "turbojpeg-static" not in control_map.lower(), {})

    audits = {tag: audit_executable(ev, tag, outputs[tag]["exe"], dumpbin, env, build, exp)
              for tag in ("consumer", "control")}
    dep_delta = sorted(set(audits["consumer"]["dependents"]) - set(audits["control"]["dependents"]))
    imp_delta = {}
    for dll, funcs in audits["consumer"]["imports"].items():
        extra = sorted(set(funcs) - set(audits["control"]["imports"].get(dll, [])))
        if extra:
            imp_delta[dll] = extra
    closed = exp["dependencies"]["closed_list"]
    detail = {"consumer_dependents": audits["consumer"]["dependents"],
              "control_dependents": audits["control"]["dependents"],
              "dependents_added_by_library": dep_delta,
              "imports_added_by_library": imp_delta}
    if closed is None:
        ev.check("DEP-01-effective-dependencies", "PENDING_D00", detail,
                 "observed set; D00 approves the closed list before the functional job")
    else:
        ev.require("DEP-01-effective-dependencies",
                   sorted(audits["consumer"]["dependents"]) == sorted(closed), detail)
    ev.write_json("dependencies.json", detail)

    binaries = {}
    for tag, item in outputs.items():
        for kind in ("exe", "pdb", "obj", "map"):
            rel = f"{'bin' if kind in ('exe', 'pdb') else kind}/{item[kind].name}"
            ev.copy_file(item[kind], rel)
            binaries[rel] = {"bytes": item[kind].stat().st_size, "sha256": sha256_file(item[kind])}
    ev.write_json("binaries.json", {
        "commit": args.expected_commit,
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "consumer_sha256": binaries["bin/tj04_consumer.exe"]["sha256"],
        "control_sha256": binaries["bin/tj04_control.exe"]["sha256"],
        "files": binaries,
    })
    return {"commit": args.expected_commit, "expected_sha256": exp["_sha256"]}


# ---------------------------------------------------------------------------
# Fetch phase (network, token present)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_limited(resp, limit: int) -> bytes:
    chunks, total = [], 0
    while True:
        chunk = resp.read(1 << 16)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise Blocked(f"download exceeds {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def http_get(url: str, token: str | None, limit: int, follow: bool, api: bool = False):
    if not url.startswith("https://"):
        raise Blocked("non-HTTPS URL refused")
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", "tj04-controller")
    if api:
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if token:
        # Unredirected: never forwarded to a redirect target.
        req.add_unredirected_header("Authorization", "Bearer " + token)
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=120) as resp:
            final = resp.geturl()
            if not final.startswith("https://"):
                raise Blocked("redirected to a non-HTTPS URL")
            return resp.status, None, _read_limited(resp, limit)
    except urllib.error.HTTPError as err:
        if not follow and err.code in (301, 302, 303, 307, 308):
            return err.code, err.headers.get("Location", ""), b""
        raise Blocked(f"HTTP {err.code} for {url.split('?')[0]}") from None


def phase_fetch(ev: Evidence, exp: dict, args) -> dict:
    guard_context(ev, exp, args.expected_commit, token_allowed=True)
    pins = validate_pins(ev, args)
    token = os.environ.get(TOKEN_ENV, "")
    ev.gate("NET-01-token-present", bool(token), {"variable": TOKEN_ENV})
    work = Path(args.work)
    work.mkdir(parents=True, exist_ok=False)
    repo = exp["repository"]
    api = "https://api.github.com/repos/" + repo

    _, _, body = http_get(f"{api}/actions/runs/{pins['static_run_id']}", token, 1 << 20, True, api=True)
    run = json.loads(body.decode("utf-8"))
    wpath = str(run.get("path", ""))
    run_view = {k: run.get(k) for k in ("id", "event", "head_sha", "status", "conclusion",
                                         "run_attempt", "path", "created_at")}
    ev.write_json("static-run.json", run_view)
    ev.gate("NET-02-static-run-pinned",
            run.get("id") == int(pins["static_run_id"])
            and run.get("head_sha") == pins["static_head_sha"]
            and run.get("run_attempt") == int(pins["static_run_attempt"])
            and run.get("event") == "workflow_dispatch"
            and run.get("status") == "completed" and run.get("conclusion") == "success"
            and (wpath == WORKFLOW_PATH or wpath.startswith(WORKFLOW_PATH + "@"))
            and (run.get("repository") or {}).get("full_name") == repo,
            run_view)

    _, _, body = http_get(f"{api}/actions/artifacts/{pins['static_artifact_id']}", token, 1 << 20,
                          True, api=True)
    art = json.loads(body.decode("utf-8"))
    wr = art.get("workflow_run") or {}
    art_view = {"id": art.get("id"), "name": art.get("name"), "size_in_bytes": art.get("size_in_bytes"),
                "expired": art.get("expired"), "created_at": art.get("created_at"),
                "expires_at": art.get("expires_at"), "workflow_run_id": wr.get("id"),
                "workflow_run_head_sha": wr.get("head_sha"), "digest": art.get("digest")}
    ev.gate("NET-03-artifact-pinned",
            art.get("id") == int(pins["static_artifact_id"])
            and art.get("name") == f"tj04-static-{pins['static_run_id']}-{pins['static_run_attempt']}"
            and wr.get("id") == int(pins["static_run_id"])
            and wr.get("head_sha") == pins["static_head_sha"]
            and art.get("expired") is False
            and isinstance(art.get("size_in_bytes"), int)
            and 0 < art["size_in_bytes"] <= MAX_ARTIFACT_BYTES,
            art_view, "never 'latest artifact': id, run and commit must all match")

    code, location, _ = http_get(f"{api}/actions/artifacts/{pins['static_artifact_id']}/zip", token,
                                 1 << 20, False, api=True)
    ev.gate("NET-04-artifact-redirect", code in (302, 307) and location.startswith("https://"),
            {"status": code}, "the signed URL is fetched without the token and is not recorded")
    _, _, blob = http_get(location, None, MAX_ARTIFACT_BYTES, True)
    art_zip = work / "static-artifact.zip"
    with open(art_zip, "xb") as handle:
        handle.write(blob)
    digest = art.get("digest") or ""
    if digest.lower().startswith("sha256:"):
        ev.require("NET-05-artifact-digest", digest[7:].upper() == sha256_bytes(blob),
                   {"api_digest": digest, "sha256": sha256_bytes(blob)})
    else:
        ev.check("NET-05-artifact-digest", "INFO", {"api_digest": digest or None,
                                                    "sha256": sha256_bytes(blob)},
                 "API digest not provided; local SHA-256 recorded")

    ti = exp["test_inputs"]
    _, _, tar = http_get(ti["url"], None, MAX_TARBALL_BYTES, True)
    ev.gate("NET-06-tarball-identity", len(tar) == ti["bytes"] and sha256_bytes(tar) == ti["sha256"],
            {"bytes": len(tar), "sha256": sha256_bytes(tar)})
    with open(work / "libjpeg-turbo-3.2.1.tar.gz", "xb") as handle:
        handle.write(tar)
    ev.write_json("downloads.json", {
        "static_artifact_zip": {"bytes": len(blob), "sha256": sha256_bytes(blob)},
        "tarball": {"url": ti["url"], "bytes": len(tar), "sha256": sha256_bytes(tar)},
    })
    return {"pins": pins}


def validate_pins(ev: Evidence, args) -> dict:
    pins = {
        "static_run_id": args.static_run_id or "",
        "static_artifact_id": args.static_artifact_id or "",
        "static_run_attempt": args.static_run_attempt or "",
        "approved_dependencies_sha256": (args.approved_dependencies_sha256 or "").upper(),
        "static_head_sha": args.static_head_sha or "",
        "consumer_sha256": (args.consumer_sha256 or "").upper(),
        "control_sha256": (args.control_sha256 or "").upper(),
    }
    ok = (RE_ID.fullmatch(pins["static_run_id"]) and RE_ID.fullmatch(pins["static_artifact_id"])
          and RE_ID.fullmatch(pins["static_run_attempt"])
          and RE_SHA256.fullmatch(pins["approved_dependencies_sha256"])
          and RE_SHA1.fullmatch(pins["static_head_sha"])
          and RE_SHA256.fullmatch(pins["consumer_sha256"])
          and RE_SHA256.fullmatch(pins["control_sha256"]))
    ev.gate("PIN-01-format", bool(ok), pins)
    ev.gate("PIN-02-same-commit-as-static", pins["static_head_sha"] == args.expected_commit,
            {"static_head_sha": pins["static_head_sha"], "expected_commit": args.expected_commit},
            "the functional cases must be the ones reviewed with the static run")
    return pins


# ---------------------------------------------------------------------------
# Job object runner (functional phase)


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wt.DWORD),
                ("SchedulingClass", wt.DWORD)]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class JOBOBJECT_BASIC_ACCOUNTING_INFORMATION(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wt.DWORD),
                ("TotalProcesses", wt.DWORD),
                ("ActiveProcesses", wt.DWORD),
                ("TotalTerminatedProcesses", wt.DWORD)]


JOB_OBJECT_LIMIT_PROCESS_TIME = 0x00000002
JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JobObjectBasicAccountingInformation = 1
JobObjectExtendedLimitInformation = 9
CREATE_SUSPENDED = 0x00000004
SEM_FAILCRITICALERRORS = 0x0001
SEM_NOGPFAULTERRORBOX = 0x0002


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD), ("lpReserved", wt.LPWSTR), ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR), ("dwX", wt.DWORD), ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD), ("dwYSize", wt.DWORD), ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD), ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD), ("wShowWindow", wt.WORD), ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.c_void_p), ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE), ("hStdError", wt.HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wt.HANDLE), ("hThread", wt.HANDLE),
                ("dwProcessId", wt.DWORD), ("dwThreadId", wt.DWORD)]


class JobRunner:
    """Resource limits and process lifetime management, not file/network isolation."""

    def __init__(self, memory_bytes: int, cpu_seconds: int, wall_seconds: int):
        self.memory_bytes = memory_bytes
        self.cpu_seconds = cpu_seconds
        self.wall_seconds = wall_seconds
        k32 = self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ptr = ctypes.c_void_p
        size = ctypes.c_size_t
        handle = wt.HANDLE
        dword = wt.DWORD
        self._bind("CreateJobObjectW", handle, ptr, wt.LPCWSTR)
        self._bind("SetInformationJobObject", wt.BOOL, handle, ctypes.c_int, ptr, dword)
        self._bind("QueryInformationJobObject", wt.BOOL, handle, ctypes.c_int, ptr,
                   dword, ctypes.POINTER(dword))
        self._bind("AssignProcessToJobObject", wt.BOOL, handle, handle)
        self._bind("TerminateJobObject", wt.BOOL, handle, wt.UINT)
        self._bind("TerminateProcess", wt.BOOL, handle, wt.UINT)
        self._bind("CloseHandle", wt.BOOL, handle)
        self._bind("SetErrorMode", wt.UINT, wt.UINT)
        self._bind("GetCurrentProcess", handle)
        self._bind("DuplicateHandle", wt.BOOL, handle, handle, handle,
                   ctypes.POINTER(handle), dword, wt.BOOL, dword)
        self._bind("InitializeProcThreadAttributeList", wt.BOOL, ptr, dword, dword,
                   ctypes.POINTER(size))
        self._bind("UpdateProcThreadAttribute", wt.BOOL, ptr, dword, size, ptr, size, ptr, ptr)
        self._bind("DeleteProcThreadAttributeList", None, ptr)
        self._bind("CreateProcessW", wt.BOOL, wt.LPCWSTR, wt.LPWSTR, ptr, ptr, wt.BOOL,
                   dword, ptr, wt.LPCWSTR, ctypes.POINTER(STARTUPINFOW),
                   ctypes.POINTER(PROCESS_INFORMATION))
        self._bind("ResumeThread", dword, handle)
        self._bind("WaitForSingleObject", dword, handle, dword)
        self._bind("GetExitCodeProcess", wt.BOOL, handle, ctypes.POINTER(dword))
        k32.SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)

    def _bind(self, name, result, *arguments):
        function = getattr(self.k32, name)
        function.restype = result
        function.argtypes = list(arguments)

    @staticmethod
    def _require(ok, operation):
        if not ok:
            raise Blocked(f"{operation} failed ({ctypes.get_last_error()})")

    def _close(self, handles):
        errors = []
        for handle in handles:
            if handle and not self.k32.CloseHandle(handle):
                errors.append(ctypes.get_last_error())
        if errors:
            raise Blocked(f"CloseHandle failed: {errors}")

    def _create_suspended(self, argv, env, cwd, stdin, stdout, stderr, process):
        # Only these three duplicated handles are inheritable by the child.
        import msvcrt
        k32 = self.k32
        current = k32.GetCurrentProcess()
        handles = []
        initialized = False
        size = ctypes.c_size_t()
        attribute_list = None
        try:
            for file in (stdin, stdout, stderr):
                duplicate = wt.HANDLE()
                self._require(k32.DuplicateHandle(
                    current, msvcrt.get_osfhandle(file.fileno()), current,
                    ctypes.byref(duplicate), 0, True, 0x2), "DuplicateHandle")
                handles.append(duplicate.value)
            ctypes.set_last_error(0)
            sized = k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            if sized or ctypes.get_last_error() != 122 or size.value == 0:
                raise Blocked("Unexpected process attribute list size query")
            buffer = ctypes.create_string_buffer(size.value)
            attribute_list = ctypes.cast(buffer, ctypes.c_void_p)
            self._require(k32.InitializeProcThreadAttributeList(
                attribute_list, 1, 0, ctypes.byref(size)), "InitializeProcThreadAttributeList")
            initialized = True
            inherit = (wt.HANDLE * len(handles))(*handles)
            self._require(k32.UpdateProcThreadAttribute(
                attribute_list, 0, 0x00020002, ctypes.byref(inherit),
                ctypes.sizeof(inherit), None, None), "UpdateProcThreadAttribute(handle list)")
            startup = STARTUPINFOEXW()
            startup.StartupInfo.cb = ctypes.sizeof(startup)
            startup.StartupInfo.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
            startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError = handles
            startup.lpAttributeList = attribute_list
            command = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
            environment = ctypes.create_unicode_buffer(
                "\0".join(f"{key}={env[key]}" for key in sorted(env, key=str.casefold)) + "\0")
            flags = CREATE_SUSPENDED | 0x00080000 | 0x00000400
            self._require(k32.CreateProcessW(
                argv[0], command, None, None, True, flags,
                ctypes.cast(environment, ctypes.c_void_p), str(cwd),
                ctypes.byref(startup.StartupInfo), ctypes.byref(process)), "CreateProcessW")
        finally:
            if initialized:
                k32.DeleteProcThreadAttributeList(attribute_list)
            self._close(handles)

    def _stop(self, job, process, assigned, code):
        k32 = self.k32
        # If job assignment failed, the suspended primary process still belongs
        # to this controller and must be terminated directly.
        if assigned:
            stopped = k32.TerminateJobObject(job, code)
            if not stopped:
                job_error = ctypes.get_last_error()
                self._require(k32.TerminateProcess(process, code), "TerminateProcess fallback")
                if k32.WaitForSingleObject(process, 3000) != 0:
                    raise Blocked("Process termination fallback not confirmed")
                raise Blocked(f"TerminateJobObject failed ({job_error})")
        else:
            self._require(k32.TerminateProcess(process, code), "TerminateProcess")
        if k32.WaitForSingleObject(process, 3000) != 0:
            raise Blocked("Process termination not confirmed")

    def run(self, argv: list[str], env: dict, cwd: Path, stdout_path: Path, stderr_path: Path) -> dict:
        k32 = self.k32
        job = k32.CreateJobObjectW(None, None)
        self._require(job, "CreateJobObjectW")
        process = PROCESS_INFORMATION()
        assigned = finished = False
        timed_out = False
        start = time.monotonic()
        try:
            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            basic = info.BasicLimitInformation
            basic.LimitFlags = (JOB_OBJECT_LIMIT_PROCESS_TIME | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
                                | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
                                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
            basic.PerProcessUserTimeLimit = self.cpu_seconds * 10_000_000
            basic.ActiveProcessLimit = 1
            info.ProcessMemoryLimit = self.memory_bytes
            self._require(k32.SetInformationJobObject(
                job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)),
                "SetInformationJobObject")
            with open(os.devnull, "rb") as fin, open(stdout_path, "xb") as fout, open(stderr_path, "xb") as ferr:
                self._create_suspended(argv, env, cwd, fin, fout, ferr, process)
                self._require(k32.AssignProcessToJobObject(job, process.hProcess), "AssignProcessToJobObject")
                assigned = True
                if time.monotonic() >= start + self.wall_seconds:
                    raise Blocked("Wall budget exhausted before ResumeThread")
                if k32.ResumeThread(process.hThread) != 1:
                    raise Blocked(f"ResumeThread did not release the primary thread ({ctypes.get_last_error()})")
                remaining = max(0, int((start + self.wall_seconds - time.monotonic()) * 1000))
                wait = k32.WaitForSingleObject(process.hProcess, remaining)
                if wait == 258:  # WAIT_TIMEOUT
                    timed_out = True
                    self._stop(job, process.hProcess, assigned, WATCHDOG_EXIT)
                elif wait != 0:  # WAIT_OBJECT_0
                    raise Blocked(f"Unexpected process wait result ({wait:#x})")
                finished = True
                code = wt.DWORD()
                self._require(k32.GetExitCodeProcess(process.hProcess, ctypes.byref(code)), "GetExitCodeProcess")
            acct = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION()
            ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            self._require(k32.QueryInformationJobObject(
                job, JobObjectBasicAccountingInformation, ctypes.byref(acct), ctypes.sizeof(acct), None),
                "QueryInformationJobObject(accounting)")
            self._require(k32.QueryInformationJobObject(
                job, JobObjectExtendedLimitInformation, ctypes.byref(ext), ctypes.sizeof(ext), None),
                "QueryInformationJobObject(limits)")
            if acct.ActiveProcesses != 0 or acct.TotalProcesses != 1:
                raise Blocked("Unexpected Job process accounting")
            return {
                "returncode": code.value,
                "returncode_hex": f"0x{code.value:08X}",
                "timed_out": timed_out,
                "elapsed_seconds": round(time.monotonic() - start, 4),
                "job_total_processes": acct.TotalProcesses,
                "job_user_time_seconds": acct.TotalUserTime / 1e7,
                "job_kernel_time_seconds": acct.TotalKernelTime / 1e7,
                "job_peak_process_commit_bytes": ext.PeakProcessMemoryUsed,
                "job_process_memory_limit_bytes": self.memory_bytes,
            }
        finally:
            try:
                if process.hProcess and not finished and k32.WaitForSingleObject(process.hProcess, 0) != 0:
                    self._stop(job, process.hProcess, assigned, 1)
            finally:
                # Closing the job is an additional safeguard for assigned processes.
                self._close((job, process.hThread, process.hProcess))


# ---------------------------------------------------------------------------
# Functional phase

CONSUMER_STATUS = {0: "OK", 10: "TJ_WARNING", 11: "TJ_FATAL", 20: "REJECTED",
                   30: "CANARY_VIOLATION", 40: "USAGE", 50: "INTERNAL"}
NTSTATUS = {0xC0000005: "ACCESS_VIOLATION", 0xC0000409: "FAST_FAIL", 0xC00000FD: "STACK_OVERFLOW",
            0xC0000135: "DLL_NOT_FOUND", 0xC0000142: "DLL_INIT_FAILED", 0xC0000017: "NO_MEMORY",
            0xC000001D: "ILLEGAL_INSTRUCTION"}
UNSAFE = {"ACCESS_VIOLATION", "FAST_FAIL", "STACK_OVERFLOW", "ILLEGAL_INSTRUCTION", "CRASH_OTHER",
          "CANARY_VIOLATION", "INCONSISTENT"}
HARNESS_BLOCKERS = {"DLL_NOT_FOUND", "DLL_INIT_FAILED"}


def classify(result: dict, doc: dict | None) -> str:
    if result["timed_out"]:
        return "TIMEOUT"
    code = result["returncode"] & 0xFFFFFFFF
    if code in NTSTATUS:
        return NTSTATUS[code]
    if code == WATCHDOG_EXIT:
        return "TIMEOUT"
    if code == ERROR_NOT_ENOUGH_QUOTA:
        return "CPU_LIMIT"
    if code in CONSUMER_STATUS:
        if doc is None or doc.get("exit_code") != code:
            return "INCONSISTENT"
        return CONSUMER_STATUS[code]
    return "CRASH_OTHER"


def parse_stdout(raw: bytes):
    try:
        lines = [l for l in raw.decode("ascii").splitlines() if l.strip()]
        if len(lines) != 1:
            return None
        doc = json.loads(lines[0], object_pairs_hook=_unique_object)
        return doc if isinstance(doc, dict) else None
    except (UnicodeDecodeError, ValueError, Blocked):
        return None


def jpeg_segments(data: bytes):
    """Marker segments (marker, offset, total length) and scans (sos offset, data start, data end)."""
    if len(data) < 4 or data[0] != 0xFF or data[1] != 0xD8:
        raise ValueError("no SOI")
    segs, scans, i, n = [], [], 2, len(data)
    while i < n:
        if data[i] != 0xFF:
            raise ValueError(f"marker expected at {i}")
        while i < n and data[i] == 0xFF:
            i += 1
        if i >= n:
            break
        marker, off = data[i], i - 1
        i += 1
        if marker == 0xD9:
            segs.append((marker, off, 2))
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            segs.append((marker, off, 2))
            continue
        if i + 2 > n:
            raise ValueError("truncated segment")
        length = (data[i] << 8) | data[i + 1]
        if length < 2 or i + length > n:
            raise ValueError("bad segment length")
        segs.append((marker, off, length + 2))
        i += length
        if marker == 0xDA:
            start = i
            while i + 1 < n and not (data[i] == 0xFF and data[i + 1] != 0x00
                                     and not 0xD0 <= data[i + 1] <= 0xD7):
                i += 1
            if i + 1 >= n:
                scans.append((off, start, n))
                break
            scans.append((off, start, i))
    return segs, scans


def first_segment(segs, markers):
    for seg in segs:
        if seg[0] in markers:
            return seg
    return None


def patched(data: bytes, offset: int, values: bytes) -> bytes:
    out = bytearray(data)
    out[offset:offset + len(values)] = values
    return bytes(out)


def derive_malformed(base: bytes) -> dict:
    """Deterministic malformed inputs derived from testorig.jpg (documented transforms)."""
    segs, scans = jpeg_segments(base)
    sof = first_segment(segs, (0xC0, 0xC1, 0xC2))
    dqt = first_segment(segs, (0xDB,))
    dht = first_segment(segs, (0xC4,))
    if not (sof and dqt and dht and scans):
        raise Blocked("testorig.jpg lacks a segment required by the malformed transforms")
    sof_off, sof_len = sof[1], sof[2]
    out = {
        "M01-empty": b"",
        "M02-soi-only": base[:2],
        "M03-trunc-100": base[:100],
        "M04-trunc-half": base[:len(base) // 2],
        "M05-no-eoi": base[:-2],
        "M06-bad-soi": patched(base, 0, b"\x00"),
        "M07-sof-height-0": patched(base, sof_off + 5, b"\x00\x00"),
        "M08-duplicate-sof": base[:sof_off + sof_len] + base[sof_off:sof_off + sof_len]
        + base[sof_off + sof_len:],
        "M09-dqt-index-15": patched(base, dqt[1] + 4, b"\x0F"),
        "M10-dht-index-15": patched(base, dht[1] + 4, b"\x1F"),
        "M11-dht-counts-overflow": patched(base, dht[1] + 5, b"\xFF" * 16),
        "M12-sof-4100x4100": patched(base, sof_off + 5, b"\x10\x04\x10\x04"),
        "M14-sof-16000x16000": patched(base, sof_off + 5, b"\x3E\x80\x3E\x80"),
        "M18-sof-65535x65535": patched(base, sof_off + 5, b"\xFF\xFF\xFF\xFF"),
    }
    scan_off, start, end = scans[0]
    flipped = bytearray(base)
    step = max(1, (end - start) // 17)
    for k in range(1, 17):
        pos = start + k * step
        if pos >= end or flipped[pos] == 0xFF or flipped[pos - 1] == 0xFF:
            continue
        value = flipped[pos] ^ 0x55
        flipped[pos] = value if value != 0xFF else 0xFE
    out["M15-entropy-flips"] = bytes(flipped)
    state, garbage = 0x12345678, bytearray()
    for _ in range(4096):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        garbage.append((state >> 16) & 0xFF)
    garbage[0] = 0x00
    out["M19-garbage-4096"] = bytes(garbage)
    return out


class Functional:
    def __init__(self, ev: Evidence, exp: dict, work: Path, consumer: Path, control: Path):
        self.ev, self.exp, self.work = ev, exp, work
        self.exe = {"consumer": consumer, "control": control}
        lim = exp["limits"]
        self.limits = lim
        self.runner = JobRunner(lim["process_memory_bytes"], lim["case_cpu_seconds"],
                                lim["case_wall_seconds"])
        self.tmp = work / "tmp"
        self.outdir = work / "outputs"
        self.logs = work / "logs"
        for d in (self.tmp, self.outdir, self.logs):
            d.mkdir(parents=True, exist_ok=False)
        self.records: list[dict] = []
        self.deadline = time.monotonic() + FUNCTIONAL_BUDGET_SECONDS
        self.seq = 0

    def env(self, scalar: bool) -> dict:
        root = os.environ.get("SystemRoot", r"C:\Windows")
        env = {"SystemRoot": root, "SystemDrive": os.environ.get("SystemDrive", "C:"),
               "PATH": f"{root}\\System32;{root}", "TEMP": str(self.tmp), "TMP": str(self.tmp)}
        if scalar:
            env["JSIMD_FORCENONE"] = "1"
        return env

    def run(self, case: str, tool: str, argv: list[str], mode: str = "simd", rep: int = 1,
            expect: tuple = ("OK",), basis: str = "", out_suffix: str | None = None,
            keep_output: bool = False) -> dict:
        if time.monotonic() > self.deadline:
            raise Blocked("functional time budget exhausted")
        self.seq += 1
        out_path = None
        argv = list(argv)
        if out_suffix is not None:
            out_path = self.outdir / f"{self.seq:04d}-{case}-{mode}-{rep}{out_suffix}"
            if out_path.exists():
                raise Blocked("output path already exists")
            argv = [str(out_path) if a == "{OUT}" else a for a in argv]
        stem = self.logs / f"{self.seq:04d}-{case}-{mode}-{rep}"
        result = self.runner.run([str(self.exe[tool])] + argv, self.env(mode == "scalar"), self.tmp,
                                 Path(str(stem) + ".stdout"), Path(str(stem) + ".stderr"))
        raw = Path(str(stem) + ".stdout").read_bytes()
        err = Path(str(stem) + ".stderr").read_bytes()
        doc = parse_stdout(raw)
        outcome = classify(result, doc)
        record = {"case": case, "tool": tool, "mode": mode, "rep": rep,
                  "argv": [a if not a.startswith(str(self.work)) else
                           "<work>" + a[len(str(self.work)):] for a in argv],
                  "outcome": outcome, "expected": list(expect), "basis": basis,
                  "stdout_json": doc, "stdout_sha256": sha256_bytes(raw),
                  "stderr_bytes": len(err), "stderr_sha256": sha256_bytes(err), **result}
        if out_path is not None and out_path.exists():
            record["output_bytes"] = out_path.stat().st_size
            record["output_sha256"] = sha256_file(out_path)
            record["output_reference"] = "OWN_REFERENCE"
            if keep_output:
                record["output_path"] = str(out_path)
            else:
                out_path.unlink()
        safe = (outcome not in UNSAFE
                and result["job_peak_process_commit_bytes"] <= self.limits["process_memory_bytes"]
                and result["job_total_processes"] <= self.limits["active_processes"])
        record["security_ok"] = safe
        record["expectation_ok"] = outcome in expect
        self.records.append(record)
        if outcome in HARNESS_BLOCKERS:
            raise Blocked(f"{case}: {outcome} (runtime dependencies not loadable)")
        return record

    # -- groups ---------------------------------------------------------

    def decode_args(self, path: Path, pf: str = "RGB", flags: str = "NONE", maxpixels=None,
                    scanlimit=None, repeat: int = 1, precheck: str = "on", out: str = "{OUT}"):
        lim = self.limits
        return ["decode", str(path), out, pf, flags,
                str(lim["max_pixels"] if maxpixels is None else maxpixels),
                str(lim["process_memory_bytes"] // (1024 * 1024)),
                str(lim["scan_limit"] if scanlimit is None else scanlimit), str(repeat), precheck]

    def identity_runtime(self):
        ev = self.ev
        simd = self.run("I01-info", "consumer", ["info"])
        scalar = self.run("I02-info-scalar", "consumer", ["info"], mode="scalar")
        control = self.run("I03-control-info", "control", ["info"])
        doc, sdoc, cdoc = simd["stdout_json"] or {}, scalar["stdout_json"] or {}, control["stdout_json"] or {}
        ev.require("RT-01-abi-sizes",
                   doc.get("sizeof_tjhandle") == 8 and doc.get("sizeof_unsigned_long") == 4
                   and doc.get("sizeof_int") == 4 and doc.get("sizeof_size_t") == 8
                   and doc.get("turbojpeg_version_number") == 3002000,
                   {k: doc.get(k) for k in ("sizeof_tjhandle", "sizeof_unsigned_long", "sizeof_int",
                                            "sizeof_size_t", "turbojpeg_version_number")},
                   "Win64 LLP64: unsigned long is 32-bit")
        ev.require("RT-02-cfg-active", doc.get("cfg_query") is True and doc.get("cfg_enabled") == 1,
                   {"cfg_enabled": doc.get("cfg_enabled"), "cfg_strict": doc.get("cfg_strict")},
                   "process mitigation policy reported by Windows (activation, not only metadata)")
        if doc.get("shadow_stack_enabled") == 1:
            ev.check("RT-03-cet-shadow-stack", "PASS", {"policy": {k: doc.get(k) for k in (
                "shadow_stack_enabled", "shadow_stack_audit", "shadow_stack_strict")}})
        else:
            ev.check("RT-03-cet-shadow-stack", "PARTIAL",
                     {"shadow_stack_enabled": doc.get("shadow_stack_enabled")},
                     "CET compatibility is static only; runtime activation depends on CPU and OS "
                     "of the runner and is not demonstrated here")
        ev.require("RT-04-aslr-high-entropy", doc.get("aslr_high_entropy") == 1
                   and doc.get("aslr_bottom_up") == 1,
                   {"aslr_high_entropy": doc.get("aslr_high_entropy"),
                    "aslr_bottom_up": doc.get("aslr_bottom_up")})
        ev.require("RT-05-scalar-env-visible",
                   sdoc.get("env_jsimd_forcenone") == "1" and doc.get("env_jsimd_forcenone") == "",
                   {"simd": doc.get("env_jsimd_forcenone"), "scalar": sdoc.get("env_jsimd_forcenone")},
                   "JSIMD_FORCENONE reaches the process only in scalar mode")
        mods = {Path(m).name.lower() for m in doc.get("modules", [])}
        cmods = {Path(m).name.lower() for m in cdoc.get("modules", [])}
        net = sorted(m for m in mods if m in self.exp["network_dlls_forbidden_in_imports"])
        ev.require("RT-06-no-network-modules", not net, {"found": net})
        ev.check("RT-07-runtime-module-delta", "PENDING_D00",
                 {"consumer_modules": sorted(mods), "control_modules": sorted(cmods),
                  "added_by_library": sorted(mods - cmods)},
                 "loaded modules at runtime; D00 compares them with the approved closed list")
        ev.check("RT-08-cpu-features", "INFO", {"sse2": doc.get("cpu_sse2"), "avx2": doc.get("cpu_avx2")})

    def handles(self):
        rec = self.run("H00-handles", "consumer", ["handles"], basis="API")
        doc = rec["stdout_json"] or {}
        checks = {c.get("id"): c for c in doc.get("checks", [])}
        # H01-H11: unchanged criterion. Since R4 every check runs on its own fresh
        # instance and the error string is reported only when rc == -1.
        expected_ids = ["H01_destroy_null", "H02_decompress_with_compress_handle",
                        "H03_compress_with_decompress_handle", "H04_header_null_buffer",
                        "H05_header_null_outputs", "H06_scanlimit_on_compress_handle",
                        "H07_unknown_param", "H08_maxpixels_negative", "H09_decompress_null_input",
                        "H10_bufsize_invalid_samp", "H11_bufsize_zero_dims"]
        for hid in expected_ids:
            item = checks.get(hid) or {}
            self.ev.require("HND-" + hid, item.get("rc") == -1 and bool(item.get("error")),
                            {"rc": item.get("rc"), "error_code": item.get("error_code")},
                            "API: invalid use returns -1 with an error string (turbojpeg.c)")
        # R4 rectification A: exact expectations derived statically from the
        # libjpeg-turbo 3.2.1 sources; to be confirmed by an authorized run.
        subsamp_unknown = "tjDecompressHeader3(): Could not determine subsampling level of JPEG image"
        exact = (
            ("H12_tables_only_soi_eoi_header", subsamp_unknown,
             "API: SOI+EOI is a tables-only datastream; tj3DecompressHeader returns 0 "
             "(turbojpeg.c:1945-1950); on a fresh legacy instance subsamp is TJSAMP_UNKNOWN "
             "(turbojpeg.c:628) and tjDecompressHeader3 throws (turbojpeg.c:2048-2050)"),
            ("H12B_tables_only_soi_eoi_decompress", "JPEG datastream contains no image",
             "API: tjDecompress2 calls jpeg_read_header(require_image=TRUE) (turbojpeg.c:2238); "
             "EOI before any SOS raises JERR_NO_IMAGE (jdapimin.c:290-292, jerror.h:116)"),
            ("H13_truncated_sof0_header", subsamp_unknown,
             "API: JERR_BAD_LENGTH in get_sof (jdmarker.c:258-280) stops tj3DecompressHeader "
             "before setDecompParameters; tjDecompressHeader3 does not test that return value "
             "and throws on TJSAMP_UNKNOWN (turbojpeg.c:2044-2050)"),
            ("H13B_truncated_sof0_decompress", "Bogus marker length",
             "API: fake EOI after the buffer (jdatasrc-tj.c:79-91) yields Y=X=0xFFD9, Nf=0xFF; "
             "Lf-8=9 != 3*Nf raises JERR_BAD_LENGTH (jdmarker.c:258-280, jerror.h:68), formatted "
             "without prefix by my_error_exit (turbojpeg.c:80-86,150-160)"),
            ("H15_header_410_fixture", subsamp_unknown,
             "API: legacy instance numSamp=7 (turbojpeg.c:640,657-659,1908-1911); getSubsamp "
             "never tests TJSAMP_410 (turbojpeg.c:472); fixture equals H14 except H1V1=0x42"),
            ("H16_header_24_fixture", subsamp_unknown,
             "API: as H15 for TJSAMP_24; fixture equals H14 except H1V1=0x24"),
        )
        for hid, message, basis in exact:
            item = checks.get(hid) or {}
            self.ev.require("HND-" + hid, item.get("rc") == -1 and item.get("error") == message,
                            {"rc": item.get("rc"), "error_code": item.get("error_code"),
                             "error": item.get("error"), "expected_error": message}, basis)
        item = checks.get("H14_header_420_fixture") or {}
        self.ev.require("HND-H14_header_420_fixture",
                        item.get("rc") == 0 and item.get("error") is None
                        and item.get("width") == 16 and item.get("height") == 16
                        and item.get("subsamp") == 2 and item.get("colorspace") == 1,
                        {k: item.get(k) for k in ("rc", "error", "width", "height", "subsamp",
                                                  "colorspace")},
                        "API: positive control of H15/H16; TJSAMP_420=2, TJCS_YCbCr=1 "
                        "(turbojpeg.h:197,555); component ids 1,2,3 imply YCbCr (jdapimin.c:172-178)")
        all_ids = expected_ids + [e[0] for e in exact] + ["H14_header_420_fixture"]
        reported = [c.get("id") for c in doc.get("checks", [])]
        self.ev.require("HND-check-set",
                        len(reported) == len(all_ids) and set(reported) == set(all_ids),
                        {"reported": [str(r) for r in reported], "expected": all_ids})
        self.ev.require("HND-destroy-and-canary",
                        doc.get("destroy_compress_rc") == 0 and doc.get("destroy_decompress_rc") == 0
                        and doc.get("canary_ok") is True, {k: doc.get(k) for k in (
                            "destroy_compress_rc", "destroy_decompress_rc", "canary_ok")})
        self.ev.require("HND-fresh-instances",
                        doc.get("fresh_handles_created") == 15
                        and doc.get("fresh_handle_init_failures") == 0
                        and doc.get("fresh_handle_destroy_failures") == 0
                        and rec["outcome"] == "OK" and rec["security_ok"],
                        {"outcome": rec["outcome"], "security_ok": rec["security_ok"],
                         **{k: doc.get(k) for k in ("fresh_handles_created",
                                                    "fresh_handle_init_failures",
                                                    "fresh_handle_destroy_failures")}},
                        "R4: one instance per check (H02-H09, H12, H12B, H13, H13B, H14-H16); "
                        "no instance reused after a failed call (turbojpeg.h:1948-1950)")

    def bufsize(self):
        cases = [("B01-64x48-420", ["64", "48", "2"], False), ("B02-0x0", ["0", "0", "0"], True),
                 ("B03-neg-width", ["-1", "8", "0"], True), ("B04-bad-samp", ["8", "8", "99"], True),
                 ("B05-ulong-overflow", ["65535", "65535", "0"], True),
                 ("B06-1x1", ["1", "1", "0"], False),
                 ("B07-int-max", ["2147483647", "2147483647", "0"], True)]
        for cid, argv, is_error in cases:
            rec = self.run(cid, "consumer", ["bufsize"] + argv,
                           expect=("TJ_FATAL",) if is_error else ("OK",),
                           basis="API: tjBufSize returns (unsigned long)-1 on error")
            doc = rec["stdout_json"] or {}
            self.ev.require("BUF-" + cid, rec["expectation_ok"] and rec["security_ok"]
                            and doc.get("is_error_value") is is_error,
                            {"outcome": rec["outcome"], "bufsize": doc.get("bufsize")})

    def negatives(self, image: Path):
        cases = [("N01-flag-forcesse2", "FORCESSE2"), ("N02-flag-limitscans", "LIMITSCANS"),
                 ("N03-flag-norealloc", "NOREALLOC"), ("N04-flag-unknown", "FOO")]
        for cid, flag in cases:
            rec = self.run(cid, "consumer", self.decode_args(image, flags=flag, out="-"),
                           expect=("USAGE",), basis="MUDA: forbidden flags refused by the consumer")
            self.ev.require("NEG-" + cid, rec["expectation_ok"] and rec["security_ok"],
                            {"outcome": rec["outcome"]})
        rec = self.run("N05-bad-pixel-format", "consumer", self.decode_args(image, pf="YUV", out="-"),
                       expect=("USAGE",), basis="MUDA")
        self.ev.require("NEG-N05-bad-pixel-format", rec["expectation_ok"], {"outcome": rec["outcome"]})

    def pair(self, case, tool, argv, expect, basis, suffix=".bin", keep=False):
        simd = self.run(case, tool, argv, "simd", 1, expect, basis, suffix, keep)
        scalar = self.run(case, tool, argv, "scalar", 1, expect, basis, suffix, keep)
        ok = (simd["expectation_ok"] and scalar["expectation_ok"]
              and simd["security_ok"] and scalar["security_ok"])
        self.ev.require("CASE-" + case, ok, {"simd": simd["outcome"], "scalar": scalar["outcome"],
                                             "expected": list(expect)}, basis)
        if "output_sha256" in simd or "output_sha256" in scalar:
            self.ev.require("SIMD-EQ-" + case,
                            simd.get("output_sha256") == scalar.get("output_sha256"),
                            {"simd": simd.get("output_sha256"), "scalar": scalar.get("output_sha256")},
                            "exact equality (EXPECTED.simd_policy); scalar path is not independent")
        return simd, scalar

    def valid_decodes(self, images: dict, rep: int = 1):
        results = {}
        for name in ("testorig.jpg", "testimgint.jpg", "testimgari.jpg"):
            for pf in ("RGB", "BGRX", "GRAY"):
                for flags in ("NONE", "FASTDCT", "FASTUPSAMPLE"):
                    cid = f"V-{name.split('.')[0]}-{pf}-{flags}"
                    if rep == 1:
                        simd, _ = self.pair(cid, "consumer", self.decode_args(images[name], pf, flags),
                                            ("OK",), "API: valid baseline/progressive/arithmetic JPEG")
                    else:
                        simd = self.run(cid, "consumer", self.decode_args(images[name], pf, flags),
                                        "simd", rep, ("OK",), "repeatability", ".bin")
                    results[cid] = simd.get("output_sha256")
        return results

    LEGACY_410_ERROR = "tjCompress2(): Invalid argument"
    LEGACY_410_BASIS = ("API (legacy contract): tjInitCompress -> tj3Init -> apiVersion 3001000, "
                        "numSamp 7 (turbojpeg.c:600-608,640,657-659,1261); tjCompress2 rejects "
                        "TJSAMP_410=7 (turbojpeg.c:1317-1319, turbojpeg.h:248) while tjBufSize "
                        "accepts it (TJ_NUMSAMP 9, turbojpeg.c:991-1034)")

    def legacy_410_negative(self, cid, argv, w, h):
        # R4 rectification B: the twelve 4:1:0 cases keep their ids and both modes,
        # as negative cases of the approved seven-API legacy contract. The checks
        # below make sure the rejection hides no canary, ownership, limit or exit
        # anomaly.
        simd, scalar = self.pair(cid, "consumer", argv, ("TJ_FATAL",), self.LEGACY_410_BASIS,
                                 ".jpg", keep=True)
        # tj3JPEGBufSize for 4:1:0: MCU 32x16, chroma factor 4*64/(32*16) = 0
        # (turbojpeg.c:1007-1011, turbojpeg.h:300,330).
        bufsize = ((w + 31) // 32 * 32) * ((h + 15) // 16 * 16) * 2 + 2048
        for rec in (simd, scalar):
            doc = rec["stdout_json"] or {}
            self.ev.require("CMP410-" + cid + "-" + rec["mode"],
                            rec["outcome"] == "TJ_FATAL" and rec["returncode"] == 11
                            and not rec["timed_out"] and rec["security_ok"]
                            and rec["stderr_bytes"] == 0
                            and doc.get("compress_rc") == -1
                            and doc.get("tj_error") == self.LEGACY_410_ERROR
                            and doc.get("tj_error_code") == 1
                            and doc.get("canaries_ok") is True
                            and doc.get("buffer_owner_unchanged") is True
                            and doc.get("bufsize") == bufsize
                            and doc.get("destroy_rc") == 0
                            and "jpeg_bytes" not in doc and "output_sha256" not in rec,
                            {"outcome": rec["outcome"], "returncode": rec["returncode"],
                             "compress_rc": doc.get("compress_rc"), "tj_error": doc.get("tj_error"),
                             "tj_error_code": doc.get("tj_error_code"),
                             "canaries_ok": doc.get("canaries_ok"),
                             "buffer_owner_unchanged": doc.get("buffer_owner_unchanged"),
                             "bufsize": doc.get("bufsize"), "expected_bufsize": bufsize,
                             "destroy_rc": doc.get("destroy_rc")},
                            self.LEGACY_410_BASIS)

    def compress_matrix(self):
        produced = []
        # 65500 = JPEG_MAX_DIMENSION (jmorecfg.h:158); larger is refused by jcmaster.c:186.
        dims = [(1, 1), (17, 13), (227, 149), (65500, 1), (1, 65500)]
        samps = ["444", "422", "420", "GRAY", "440", "411", "441", "410"]
        samp_value = {"444": 0, "422": 1, "420": 2, "GRAY": 3, "440": 4, "411": 5, "441": 6, "410": 7}
        for w, h in dims:
            for samp in (samps if (w, h) in ((1, 1), (17, 13), (227, 149)) else ["444", "420"]):
                for pf in ("RGB", "BGRX"):
                    for qual in ("75", "100"):
                        cid = f"C-{w}x{h}-{samp}-{pf}-q{qual}"
                        argv = ["compress", str(w), str(h), pf, samp, qual, "NONE", "{OUT}", "own"]
                        if samp == "410":
                            self.legacy_410_negative(cid, argv, w, h)
                            continue
                        simd, _ = self.pair(cid, "consumer", argv,
                                            ("OK",), "API: tjCompress2 with NOREALLOC and tjBufSize buffer",
                                            ".jpg", keep=True)
                        if simd.get("output_path"):
                            produced.append((cid, Path(simd["output_path"]), w, h, samp_value[samp]))
        simd, _ = self.pair("C-17x13-GRAY-GRAYPF-q90", "consumer",
                            ["compress", "17", "13", "GRAY", "GRAY", "90", "NONE", "{OUT}", "own"],
                            ("OK",), "API", ".jpg", keep=True)
        if simd.get("output_path"):
            produced.append(("C-17x13-GRAY-GRAYPF-q90", Path(simd["output_path"]), 17, 13, 3))
        own, _ = self.pair("C-227x149-420-RGB-q90-own", "consumer",
                           ["compress", "227", "149", "RGB", "420", "90", "NONE", "{OUT}", "own"],
                           ("OK",), "API", ".jpg")
        tjm, _ = self.pair("C-227x149-420-RGB-q90-tj", "consumer",
                           ["compress", "227", "149", "RGB", "420", "90", "NONE", "{OUT}", "tj"],
                           ("OK",), "API: library-allocated buffer released with tjFree", ".jpg")
        self.ev.require("CMP-own-equals-tj", own.get("output_sha256") == tjm.get("output_sha256"),
                        {"own": own.get("output_sha256"), "tj": tjm.get("output_sha256")},
                        "OWN_REFERENCE: buffer ownership must not change the encoded bytes")
        rec = self.run("C-65535x65535-rejected", "consumer",
                       ["compress", "65535", "65535", "RGB", "444", "75", "NONE", "-", "own"],
                       expect=("REJECTED",), basis="MUDA: pixel limit before any allocation")
        self.ev.require("CMP-oversize-rejected", rec["expectation_ok"] and rec["security_ok"],
                        {"outcome": rec["outcome"],
                         "peak_commit": rec["job_peak_process_commit_bytes"]})
        rec = self.run("C-65501x1-library-refuses", "consumer",
                       ["compress", "65501", "1", "RGB", "444", "75", "NONE", "-", "own"],
                       expect=("TJ_FATAL",), basis="API: JERR_IMAGE_TOO_BIG (jcmaster.c:186)")
        self.ev.require("CMP-max-dimension", rec["expectation_ok"] and rec["security_ok"],
                        {"outcome": rec["outcome"]})
        return produced

    def roundtrip(self, produced):
        for cid, path, w, h, samp in produced:
            simd, _ = self.pair("RT-" + cid, "consumer", self.decode_args(path, "RGB", "NONE"),
                                ("OK",), "API: decode of own encoder output")
            doc = simd["stdout_json"] or {}
            self.ev.require("HDR-" + cid, doc.get("width") == w and doc.get("height") == h
                            and doc.get("subsamp") == samp,
                            {"width": doc.get("width"), "height": doc.get("height"),
                             "subsamp": doc.get("subsamp"), "expected": [w, h, samp]},
                            "API: tjDecompressHeader3 reports the encoded geometry")

    def progressive(self):
        simd, _ = self.pair("P-compress-progressive", "consumer",
                            ["compress", "227", "149", "RGB", "420", "90", "PROGRESSIVE", "{OUT}", "own"],
                            ("OK",), "API: TJFLAG_PROGRESSIVE", ".jpg", keep=True)
        if not simd.get("output_path"):
            self.ev.check("PRG-scan-limit", "BLOCKED", {}, "no progressive input produced")
            return
        path = Path(simd["output_path"])
        _, scans = jpeg_segments(path.read_bytes())
        count = len(scans)
        self.ev.check("PRG-scan-count", "INFO", {"scans": count})
        if count < 2 or count > self.limits["scan_limit"]:
            self.ev.check("PRG-scan-limit", "BLOCKED", {"scans": count}, "scan count out of test range")
            return
        self.pair("P-scanlimit-below", "consumer", self.decode_args(path, scanlimit=count - 1, out="-"),
                  ("TJ_FATAL",), "API: TJPARAM_SCANLIMIT (turbojpeg.c progress monitor)")
        self.pair("P-scanlimit-equal", "consumer", self.decode_args(path, scanlimit=count),
                  ("OK",), "API: TJPARAM_SCANLIMIT")

    def malformed(self, images: dict):
        derived = derive_malformed(images["testorig.jpg"].read_bytes())
        ddir = self.work / "derived"
        ddir.mkdir()
        listing = {}
        for name, blob in derived.items():
            path = ddir / (name + ".jpg")
            with open(path, "xb") as handle:
                handle.write(blob)
            listing[name] = {"bytes": len(blob), "sha256": sha256_bytes(blob),
                             "source": "testimages/testorig.jpg"}
        big = ddir / "M20-over-input-cap.jpg"
        with open(big, "xb") as handle:
            handle.truncate(self.limits["consumer_input_cap_bytes"] + 1)
        listing["M20-over-input-cap"] = {"bytes": self.limits["consumer_input_cap_bytes"] + 1,
                                         "content": "zero bytes (sparse-capable)"}
        self.ev.write_json("derived-inputs.json", listing)
        fatal = ("TJ_FATAL",)
        tolerated = ("OK", "TJ_WARNING")
        plan = [
            ("M01-empty", "RGB", "NONE", "on", fatal, "API: jpegSize 0 is an invalid argument"),
            ("M02-soi-only", "RGB", "NONE", "on", ("TJ_FATAL", "TJ_WARNING"), "SEC: incomplete header"),
            ("M03-trunc-100", "RGB", "NONE", "on", ("TJ_FATAL", "TJ_WARNING"), "SEC: truncated header"),
            ("M04-trunc-half", "RGB", "NONE", "on", ("TJ_FATAL", "TJ_WARNING"), "SEC: truncated scan"),
            ("M05-no-eoi", "RGB", "NONE", "on", tolerated, "API: missing EOI tolerated with warning"),
            ("M06-bad-soi", "RGB", "NONE", "on", fatal, "API: JERR_NO_SOI (jdmarker.c)"),
            ("M07-sof-height-0", "RGB", "NONE", "on", fatal, "API: JERR_EMPTY_IMAGE (jdmarker.c)"),
            ("M08-duplicate-sof", "RGB", "NONE", "on", fatal, "API: JERR_SOF_DUPLICATE (jdmarker.c)"),
            ("M09-dqt-index-15", "RGB", "NONE", "on", fatal, "API: invalid DQT table index"),
            ("M10-dht-index-15", "RGB", "NONE", "on", fatal, "API: invalid DHT table index"),
            ("M11-dht-counts-overflow", "RGB", "NONE", "on", fatal, "API: JERR_BAD_HUFF_TABLE (jdmarker.c)"),
            ("M12-sof-4100x4100", "GRAY", "NONE", "on", ("REJECTED",), "MUDA: consumer pixel pre-check"),
            ("M13-sof-4100x4100-lib", "GRAY", "NONE", "off", fatal, "API: TJPARAM_MAXPIXELS in the library"),
            ("M14-sof-16000x16000", "RGB", "NONE", "off", ("REJECTED",),
             "MUDA: byte caps before allocation even without the pixel pre-check"),
            ("M18-sof-65535x65535", "RGB", "NONE", "off", fatal,
             "API: JERR_IMAGE_TOO_BIG, JPEG_MAX_DIMENSION 65500 (jdinput.c:55, jmorecfg.h:158)"),
            ("M15-entropy-flips", "RGB", "NONE", "on", tolerated, "SEC: corrupt entropy data"),
            ("M16-entropy-flips-stop", "RGB", "STOPONWARNING", "on", ("TJ_WARNING",),
             "API: TJFLAG_STOPONWARNING ends at the first warning"),
            ("M19-garbage-4096", "RGB", "NONE", "on", fatal, "API: not a JPEG stream"),
            ("M20-over-input-cap", "RGB", "NONE", "on", ("REJECTED",), "MUDA: consumer input cap"),
        ]
        source = {"M13-sof-4100x4100-lib": "M12-sof-4100x4100", "M16-entropy-flips-stop": "M15-entropy-flips"}
        for cid, pf, flags, precheck, expect, basis in plan:
            path = ddir / (source.get(cid, cid) + ".jpg")
            pair = self.pair(cid, "consumer", self.decode_args(path, pf, flags, precheck=precheck, out="-"),
                             expect, basis)
            if cid == "M16-entropy-flips-stop":
                for rec in pair:
                    doc = rec["stdout_json"] or {}
                    self.ev.require("STOPONWARNING-" + rec["mode"],
                                    rec["outcome"] == "TJ_WARNING"
                                    and doc.get("tj_error_code") == 0  # TJERR_WARNING
                                    and doc.get("decompress_rc") == -1
                                    and doc.get("decode_interrupted") is True
                                    and doc.get("output_complete") is False
                                    and doc.get("canaries_ok") is True
                                    and "output_bytes" not in doc and "output_fnv1a64" not in doc,
                                    {"outcome": rec["outcome"], "decoder": doc})
        self.pair("M17-monkey12-8bit-api", "consumer", self.decode_args(images["monkey12.jpg"], out="-"),
                  fatal, "API: 12-bit JPEG through the 8-bit API (jdapistd.c precision check)")

    def limits_probes(self):
        ev = self.ev
        lim = self.limits
        rec = self.run("L01-memprobe-64", "consumer", ["memprobe", "64"], basis="harness")
        ev.require("LIM-01-memprobe-within-limit", rec["outcome"] == "OK",
                   {"outcome": rec["outcome"], "peak_commit": rec["job_peak_process_commit_bytes"]})
        rec = self.run("L02-memprobe-512", "consumer", ["memprobe", "512"], expect=("REJECTED",),
                       basis="harness")
        ev.require("LIM-02-memory-limit-effective",
                   rec["outcome"] == "REJECTED"
                   and rec["job_peak_process_commit_bytes"] <= lim["process_memory_bytes"],
                   {"outcome": rec["outcome"], "peak_commit": rec["job_peak_process_commit_bytes"],
                    "limit": lim["process_memory_bytes"]},
                   "job object refuses the commit; not a post-hoc measurement")
        rec = self.run("L03-spin-15", "consumer", ["spin", "15"], expect=("TIMEOUT", "CPU_LIMIT"),
                       basis="harness")
        ev.require("LIM-03-time-limit-effective",
                   rec["outcome"] in ("TIMEOUT", "CPU_LIMIT")
                   and rec["elapsed_seconds"] <= lim["case_wall_seconds"] + 5,
                   {"outcome": rec["outcome"], "elapsed": rec["elapsed_seconds"]})
        ev.require("LIM-04-single-process", all(r["job_total_processes"] <= 1 for r in self.records),
                   {"max_total_processes": max(r["job_total_processes"] for r in self.records)},
                   "ActiveProcessLimit=1; the consumer imports no process-creation API (static)")

    def repeatability(self, images: dict, first: dict):
        runs = [first]
        for rep in (2, 3):
            runs.append(self.valid_decodes(images, rep))
        diff = sorted(k for k in first if len({r.get(k) for r in runs}) != 1)
        self.ev.require("REP-01-three-runs-identical", not diff, {"differing_cases": diff})
        recs = {}
        for mode in ("simd", "scalar"):
            recs[mode] = self.run("R02-inprocess-repeat-50", "consumer",
                                  self.decode_args(images["testorig.jpg"], repeat=50, out="-"),
                                  mode=mode, basis="repeatability")
        sdoc = recs["simd"]["stdout_json"] or {}
        self.ev.require("REP-02-inprocess-repeat",
                        all((r["stdout_json"] or {}).get("repeat_consistent") is True
                            and r["outcome"] == "OK" for r in recs.values()),
                        {m: r["outcome"] for m, r in recs.items()})
        mem = {k: sdoc.get(k) for k in sdoc if k.startswith(("mem_first_", "mem_last_"))}
        self.ev.check("REP-03-memory-stability", "PENDING_D00", mem,
                      "private bytes, pagefile (commit) and working set after first and last "
                      "iteration; no threshold is invented, D00 sets it")
        t_simd = sdoc.get("decompress_microseconds_total")
        t_scalar = (recs["scalar"]["stdout_json"] or {}).get("decompress_microseconds_total")
        self.ev.check("SIMD-SEL-01-indirect-evidence", "PENDING_D00",
                      {"simd_us": t_simd, "scalar_us": t_scalar,
                       "ratio_scalar_over_simd": round(t_scalar / t_simd, 3) if t_simd and t_scalar else None},
                      "libjpeg-turbo exposes no API reporting the selected SIMD path; env visibility "
                      "(RT-05), CPU features (RT-08) and timing are indirect evidence only")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Blocked("Duplicate JSON key in static evidence")
        result[key] = value
    return result


def validate_static_evidence(ev: Evidence, zf: zipfile.ZipFile, pins: dict, zip_sha256: str) -> tuple:
    names = zf.namelist()
    ev.gate("FN-03-artifact-entries-safe",
            len(names) == len({name.casefold() for name in names})
            and all(is_safe_member(name) and name.startswith("static/") for name in names),
            {"entries": len(names)})

    def read_json(path):
        return json.loads(zf.read("static/" + path).decode("utf-8"), object_pairs_hook=_unique_object)

    entries = read_json("SHA256-manifest.json")
    manifest = {}
    seen = set()
    for row in entries:
        rel = row["path"]
        folded = rel.casefold()
        if folded in seen or not is_safe_member(rel):
            raise Blocked("Duplicate or unsafe static manifest entry")
        seen.add(folded)
        manifest[rel] = row
    required = ("verdict.json", "checks.json", "binaries.json", "dependencies.json",
                "bin/tj04_consumer.exe", "bin/tj04_control.exe")
    payload_names = {name for name in names if not name.endswith("/")}
    ev.gate("FN-03B-static-manifest-coverage",
            set(required).issubset(manifest)
            and payload_names == {"static/SHA256-manifest.json"} | {"static/" + rel for rel in manifest},
            {"required": list(required), "manifest_count": len(manifest)})
    for rel in required:
        data = zf.read("static/" + rel)
        row = manifest[rel]
        if type(row["bytes"]) is not int or row["bytes"] != len(data) or row["sha256"] != sha256_bytes(data):
            raise Blocked(f"Static manifest identity mismatch: {rel}")

    verdict = read_json("verdict.json")
    checks = read_json("checks.json")
    binaries = read_json("binaries.json")
    dependencies = read_json("dependencies.json")
    ids = [row["id"].casefold() for row in checks]
    pending = [row["id"] for row in checks if row["status"] == "PENDING_D00"]
    dep = [row for row in checks if row["id"] == "DEP-01-effective-dependencies"]
    status = verdict.get("verdict")
    identity = verdict.get("github", {})
    valid_status = ((status == "PARTIAL" and pending == ["DEP-01-effective-dependencies"])
                    or (status == "PASS" and not pending))
    ev.gate("FN-04-static-verdict",
            valid_status and len(ids) == len(set(ids))
            and all(row["status"] in ("PASS", "INFO", "PENDING_D00") for row in checks)
            and len(dep) == 1 and dep[0]["detail"] == dependencies
            and dep[0]["status"] == ("PENDING_D00" if pending else "PASS")
            and verdict.get("phase") == "static"
            and verdict.get("schema") == SCHEMA
            and identity.get("GITHUB_SHA") == pins["static_head_sha"]
            and identity.get("GITHUB_RUN_ID") == pins["static_run_id"]
            and identity.get("GITHUB_RUN_ATTEMPT") == pins["static_run_attempt"]
            and binaries.get("commit") == pins["static_head_sha"]
            and binaries.get("run_id") == pins["static_run_id"]
            and binaries.get("run_attempt") == pins["static_run_attempt"]
            and all(binaries.get(f"{tag}_sha256") == pins[f"{tag}_sha256"]
                    and manifest[f"bin/tj04_{tag}.exe"]["sha256"] == pins[f"{tag}_sha256"]
                    for tag in ("consumer", "control")),
            {"verdict": status, "pending": pending})
    # A separate D00-approved digest must bind the complete observation and
    # the immutable identities. A review reference alone grants no authority.
    binding = {
        "schema": "TJ04_DEPENDENCY_ACCEPTANCE_V1",
        "static_commit": pins["static_head_sha"], "static_run_id": pins["static_run_id"],
        "static_run_attempt": pins["static_run_attempt"], "static_artifact_id": pins["static_artifact_id"],
        "static_artifact_sha256": zip_sha256,
        "consumer_sha256": pins["consumer_sha256"], "control_sha256": pins["control_sha256"],
        "dependencies": dependencies,
    }
    encoded = json.dumps(binding, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    digest = sha256_bytes(encoded)
    ev.gate("FN-04B-dependencies-approved", digest == pins["approved_dependencies_sha256"],
            {"binding": binding, "computed_sha256": digest,
             "approved_sha256": pins["approved_dependencies_sha256"]})
    return binaries, manifest


def phase_functional(ev: Evidence, exp: dict, args) -> dict:
    guard_context(ev, exp, args.expected_commit, token_allowed=False)
    pins = validate_pins(ev, args)
    work = Path(args.work)
    ev.gate("FN-01-work-from-fetch", work.is_dir(), {"work": str(work)})
    art_zip = work / "static-artifact.zip"
    fetch_downloads = Path(args.evidence) / "fetch" / "downloads.json"
    fetched = json.loads(fetch_downloads.read_text("utf-8"))
    ev.gate("FN-02-artifact-unchanged-since-fetch",
            sha256_file(art_zip) == fetched["static_artifact_zip"]["sha256"], {})
    bindir = work / "bin"
    bindir.mkdir(exist_ok=False)
    with zipfile.ZipFile(art_zip) as zf:
        sbin, smanifest = validate_static_evidence(ev, zf, pins, fetched["static_artifact_zip"]["sha256"])
        exes = {}
        for tag, pin in (("consumer", pins["consumer_sha256"]), ("control", pins["control_sha256"])):
            rel = f"bin/tj04_{tag}.exe"
            blob = zf.read("static/" + rel)
            digest = sha256_bytes(blob)
            ev.gate(f"FN-05-{tag}-identity",
                    digest == pin and sbin.get(f"{tag}_sha256") == pin
                    and smanifest.get(rel, {}).get("sha256") == pin,
                    {"sha256": digest, "pinned": pin})
            target = bindir / f"tj04_{tag}.exe"
            with open(target, "xb") as handle:
                handle.write(blob)
            ev.gate(f"FN-06-{tag}-written", sha256_file(target) == pin, {})
            exes[tag] = target
    # Negative identity self-test: a one-byte change must be rejected (no execution).
    probe = bytearray(exes["consumer"].read_bytes())
    probe[len(probe) // 2] ^= 0x01
    ev.require("FN-07-identity-negative-selftest", sha256_bytes(bytes(probe)) != pins["consumer_sha256"], {},
               "the identity check detects a modified executable")

    ti = exp["test_inputs"]
    tar_path = work / "libjpeg-turbo-3.2.1.tar.gz"
    ev.gate("FN-08-tarball", sha256_file(tar_path) == ti["sha256"], {})
    inputs = work / "inputs"
    inputs.mkdir(exist_ok=False)
    images = {}
    with tarfile.open(tar_path, mode="r:gz") as tf:
        for rel, meta in ti["files"].items():
            member = tf.getmember(ti["member_prefix"] + rel)
            ev.gate("FN-09-member-" + rel, member.isfile() and member.size == meta["bytes"], {"size": member.size})
            blob = tf.extractfile(member).read()
            ev.gate("FN-10-identity-" + rel, sha256_bytes(blob) == meta["sha256"], {})
            target = inputs / Path(rel).name
            with open(target, "xb") as handle:
                handle.write(blob)
            images[Path(rel).name] = target

    fn = Functional(ev, exp, work, exes["consumer"], exes["control"])
    try:
        fn.identity_runtime()
        fn.handles()
        fn.bufsize()
        fn.negatives(images["testorig.jpg"])
        first = fn.valid_decodes(images)
        produced = fn.compress_matrix()
        fn.roundtrip(produced)
        fn.progressive()
        fn.malformed(images)
        fn.repeatability(images, first)
        fn.limits_probes()
        unsafe = [r["case"] + "/" + r["mode"] for r in fn.records if not r["security_ok"]]
        ev.require("SEC-01-no-unsafe-outcome", not unsafe, {"unsafe": unsafe},
                   "no crash, fast-fail, canary violation or limit breach in any run")
    finally:
        ev.write_text("cases.jsonl", "".join(json.dumps(r, sort_keys=True) + "\n" for r in fn.records))
        for item in sorted(fn.logs.iterdir()):
            ev.copy_file(item, "logs/" + item.name)
    return {"runs": len(fn.records), "pins": pins}


# ---------------------------------------------------------------------------


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="TJ-04 controller")
    parser.add_argument("phase", choices=("static", "fetch", "functional"))
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--review-reference", required=True)
    parser.add_argument("--static-run-attempt")
    parser.add_argument("--approved-dependencies-sha256")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--static-run-id")
    parser.add_argument("--static-artifact-id")
    parser.add_argument("--static-head-sha")
    parser.add_argument("--consumer-sha256")
    parser.add_argument("--control-sha256")
    args = parser.parse_args(argv)

    if os.name != "nt":
        print("Windows only", file=sys.stderr)
        return EXIT_CODES["BLOCKED"]
    ev = Evidence(Path(args.evidence), args.phase)
    extra = {}
    try:
        ev.gate("CTX-00-review-reference",
                bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", args.review_reference)),
                {"format_validated_only": True}, "documentary reference; separate D00 authorization required")
        ev.write_json("review-reference.json", {"review_reference": args.review_reference,
                                                "phase": args.phase, "commit": args.expected_commit,
                                                "run_id": os.environ.get("GITHUB_RUN_ID", ""),
                                                "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "")})
        exp = load_expected()
        handler = {"static": phase_static, "fetch": phase_fetch, "functional": phase_functional}[args.phase]
        extra = handler(ev, exp, args) or {}
    except Blocked as exc:
        ev.check("PHASE-STOPPED", "BLOCKED", {"reason": str(exc)})
    except Exception as exc:  # evidence is kept for any unexpected failure
        ev.check("PHASE-EXCEPTION", "BLOCKED", {"type": type(exc).__name__, "message": str(exc)[:500]})
    verdict = ev.close(extra)
    print(json.dumps({"phase": args.phase, "verdict": verdict}))
    return EXIT_CODES[verdict]


if __name__ == "__main__":
    sys.exit(main())
