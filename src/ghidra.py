"""Ghidra integration for Tori-Hanzo — optional reverse-engineering triage.

When a finding points at a running process, the question "what is this binary
actually doing?" cannot be answered from `ps` output.  This module hands the
binary to Ghidra's headless analyzer, which decompiles it to pseudo-C and
reports functions, imports, strings, memory sections and (optionally) the
decompiled source of the functions that call risky APIs.  The result is cached
by SHA-256 and surfaced as a `binary_triage` finding.

Design vows (same as the rest of the agent):
  * never raises — every failure becomes {"ok": False, "error": ...};
  * read-only with respect to the host — Ghidra writes only under state/;
  * bounded — file-size cap, analysis timeout, process timeout, one run at a
    time (a lock file keeps two JVMs off an 8 GB machine);
  * private — nothing leaves the box; the triage JSON is 0600 and the daily
    report only ever sees the hash prefix, never the file contents.

Ghidra itself is NOT bundled.  Install it separately (Apache-2.0, NSA) and
point `ghidra_home` (or GHIDRA_INSTALL_DIR) at the unpacked release.
"""

from __future__ import annotations

import hashlib
import math
import os
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import monitor
from state import atomic_write_json, read_json

EXPORT_SCRIPT = "ToriHanzoExport.java"

# Import-name fragments grouped by the behaviour they enable.  Matching is
# case-insensitive substring over the imported symbol name.
RISKY_IMPORTS = {
    "execution": ("execve", "execl", "execvp", "system", "popen", "fork",
                  "posix_spawn", "createprocess", "shellexecute"),
    "network": ("socket", "connect", "bind", "listen", "accept", "send",
                "recv", "getaddrinfo", "gethostby", "internetopen",
                "urldownload", "winhttp", "wininet", "wsaconnect"),
    "dynamic_loading": ("dlopen", "dlsym", "loadlibrary", "getprocaddress",
                         "mmap", "mprotect"),
    "process_injection": ("ptrace", "process_vm", "writeprocessmemory",
                          "virtualallocex", "createremotethread",
                          "setprocessaffinity"),
    "crypto": ("cryptencrypt", "cryptdecrypt", "cryptderivekey",
               "evp_encrypt", "evp_decrypt", "rsa_", "aes_"),
    "persistence": ("createservice", "openscmanager", "startservice",
                    "regsetvalue", "regopenkey", "setserviceobjectsecurity"),
    "identity": ("setuid", "setgid", "seteuid", "setegid", "setreuid"),
    "anti_analysis": ("isdebuggerpresent", "checkremotedebuggerpresent",
                       "ntqueryinformationprocess", "outputdebugstring"),
}

# Strings that suggest persistence, droppers or shell glue.  Matched as
# lowercase substrings.
PERSISTENCE_STRINGS = (
    "crontab", "/etc/cron", "systemd", "/etc/init", ".bashrc", ".profile",
    "authorized_keys", "ld_preload", "ld.so.preload", "/dev/shm", "/tmp/",
    "curl ", "wget ", "base64 -d", "base64 --decode", "nohup", "setsid",
    "chmod +x", "chattr +i", "history -c", "ssh-keygen", "nc -e", "/bin/sh -c",
)


# ----------------------------------------------------------------------
# availability
# ----------------------------------------------------------------------
def headless_path(cfg) -> Path | None:
    """Locate Ghidra's analyzeHeadless launcher, or None."""
    home = getattr(cfg, "ghidra_home", "") or os.environ.get("GHIDRA_INSTALL_DIR", "")
    if home:
        p = Path(home).expanduser() / "support" / "analyzeHeadless"
        if p.is_file():
            return p
        # allow pointing straight at the support dir or the launcher itself
        alt = Path(home).expanduser()
        if alt.name == "analyzeHeadless" and alt.is_file():
            return alt
        alt2 = alt / "analyzeHeadless"
        if alt2.is_file():
            return alt2
    found = shutil.which("analyzeHeadless")
    return Path(found) if found else None


def status(cfg) -> dict:
    """Cheap availability check for the portal/CLI — never raises."""
    headless = headless_path(cfg)
    java = shutil.which("java")
    scripts = Path(cfg.base_dir) / "ghidra_scripts" / EXPORT_SCRIPT
    ok = bool(headless and java and scripts.is_file()
              and getattr(cfg, "ghidra_enabled", True))
    return {
        "ok": ok,
        "enabled": bool(getattr(cfg, "ghidra_enabled", True)),
        "headless": str(headless) if headless else None,
        "java": java,
        "export_script": str(scripts) if scripts.is_file() else None,
        "auto_triage": bool(getattr(cfg, "ghidra_auto_triage", False)),
        "hint": None if ok else _missing_hint(headless, java, scripts),
    }


def _missing_hint(headless, java, scripts) -> str:
    if headless is None:
        return ("Ghidra not found — set ghidra_home (or GHIDRA_INSTALL_DIR) "
                "to the unpacked release")
    if java is None:
        return "Java not found — install a JDK 17+ (apt install openjdk-17-jdk-headless)"
    if not scripts.is_file():
        return f"export script missing: {scripts}"
    return "Ghidra triage disabled in config"


# ----------------------------------------------------------------------
# small pure helpers
# ----------------------------------------------------------------------
def shannon_entropy(path: Path, cap: int = 8 * 1024 * 1024) -> float | None:
    """Byte-frequency entropy of the first `cap` bytes.  Packed/encrypted
    payloads sit near 8.0; normal compiled code sits around 5-6.5."""
    try:
        counts = [0] * 256
        total = 0
        with open(path, "rb") as fh:
            while total < cap:
                chunk = fh.read(min(65536, cap - total))
                if not chunk:
                    break
                total += len(chunk)
                for b in chunk:
                    counts[b] += 1
        if not total:
            return None
        h = 0.0
        for c in counts:
            if not c:
                continue
            p = c / total
            h -= p * math.log2(p)
        return round(h, 3)
    except OSError:
        return None


def resolve_pid_exe(pid: int) -> str | None:
    """/proc/<pid>/exe — the binary behind a process finding (read-only)."""
    try:
        return os.readlink(f"/proc/{int(pid)}/exe")
    except (OSError, ValueError):
        return None


def _valid_target(path: Path, max_mb: int) -> tuple[bool, str]:
    if not path.is_absolute():
        return False, "path must be absolute"
    try:
        st = path.stat()
    except OSError as exc:
        return False, f"cannot stat: {exc.strerror or exc}"
    if not path.is_file():
        return False, "not a regular file"
    if st.st_size == 0:
        return False, "empty file"
    if st.st_size > max_mb * 1024 * 1024:
        return False, f"file larger than cap ({max_mb} MB)"
    return True, ""


# ----------------------------------------------------------------------
# risk scoring (pure — unit-tested)
# ----------------------------------------------------------------------
def risk_report(analysis: dict, entropy: float | None) -> dict:
    """Turn a Ghidra export + entropy into indicators and a verdict."""
    imports = [str(i) for i in (analysis.get("imports") or [])]
    hay = " ".join(imports).lower()
    categories: dict[str, list[str]] = {}
    for cat, needles in RISKY_IMPORTS.items():
        hits = sorted({n for n in needles if n in hay})
        if hits:
            categories[cat] = hits

    strings = [str(s) for s in (analysis.get("strings") or [])]
    slow = [s for s in strings if any(p in s.lower() for p in PERSISTENCE_STRINGS)]

    wx = [b for b in (analysis.get("sections") or [])
          if b.get("execute") and b.get("write")]

    score = 3 * len(categories)
    if entropy is not None and entropy >= 7.2:
        score += 2
    if wx:
        score += 2
    if slow:
        score += 1
    if categories.get("process_injection") or categories.get("anti_analysis"):
        score += 2

    verdict = "high" if score >= 8 else ("medium" if score >= 4 else "low")
    return {
        "score": score,
        "verdict": verdict,
        "categories": categories,
        "matched_imports": sorted({i for i in imports
                                    if any(n in i.lower()
                                           for ns in RISKY_IMPORTS.values()
                                           for n in ns)}),
        "persistence_strings": slow[:20],
        "wx_sections": [b.get("name") for b in wx],
        "entropy": entropy,
        "functions": analysis.get("function_count", 0),
        "imports": len(imports),
        "strings": len(strings),
        "decompiled": [d.get("name") for d in (analysis.get("decompiled") or [])],
    }


def make_finding(result: dict, source_finding: str | None = None) -> dict:
    """A `binary_triage` finding suitable for state.save_findings()."""
    risk = result.get("risk", {})
    verdict = risk.get("verdict", "low")
    severity = {"high": "high", "medium": "medium", "low": "low"}[verdict]
    cats = ", ".join(sorted(risk.get("categories", {}))) or "no risky imports"
    name = result.get("name") or Path(result.get("path", "?")).name
    sha = (result.get("sha256") or "")[:12]
    summary = (f"Binary triage: {name} ({sha}) — {verdict} risk "
               f"[{cats}]")
    return {
        "id": uuid.uuid4().hex[:12],
        "ts": datetime.now(timezone.utc).isoformat(),
        "type": "binary_triage",
        "severity": severity,
        "summary": summary,
        "details": {
            "path": result.get("path"),
            "sha256": result.get("sha256"),
            "size": result.get("size"),
            "verdict": verdict,
            "score": risk.get("score"),
            "categories": risk.get("categories"),
            "matched_imports": risk.get("matched_imports"),
            "persistence_strings": risk.get("persistence_strings"),
            "entropy": risk.get("entropy"),
            "wx_sections": risk.get("wx_sections"),
            "function_count": risk.get("functions"),
            "decompiled_functions": risk.get("decompiled"),
            "language": result.get("language"),
            "source_finding": source_finding,
        },
        "status": "open",
    }


# ----------------------------------------------------------------------
# the triage run
# ----------------------------------------------------------------------
def _cache_path(state, sha: str) -> Path:
    d = Path(state.dir) / "ghidra"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{sha}.json"


def _read_cache(state, sha: str) -> dict | None:
    data = read_json(_cache_path(state, sha), None)
    if isinstance(data, dict) and data.get("ok"):
        data["cached"] = True
        return data
    return None


def analyze(path: str | Path, cfg, state, run=monitor.run_command,
            force: bool = False) -> dict:
    """Reverse-engineer one binary.  Never raises; returns a result dict."""
    started = time.time()
    path = Path(path).expanduser()
    result = {"ok": False, "path": str(path), "ts": None}

    ok, why = _valid_target(path, getattr(cfg, "ghidra_max_size_mb", 64))
    if not ok:
        result["error"] = why
        return result

    sha = monitor.sha256_file(path)
    if not sha:
        result["error"] = "cannot hash file"
        return result
    result["sha256"] = sha
    result["size"] = path.stat().st_size
    result["name"] = path.name

    if not force:
        cached = _read_cache(state, sha)
        if cached:
            cached["cached"] = True
            return cached

    st = status(cfg)
    if not st["ok"]:
        result["error"] = "ghidra_unavailable"
        result["detail"] = st["hint"]
        return result

    out_json = _cache_path(state, sha)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    if out_json.exists():
        out_json.unlink()

    project_dir = Path(state.dir) / "ghidra" / "projects"
    project_dir.mkdir(parents=True, exist_ok=True)
    scripts_dir = Path(cfg.base_dir) / "ghidra_scripts"

    cmd = [
        str(st["headless"]),
        str(project_dir), "th",
        "-import", str(path),
        "-overwrite",
        "-analysisTimeoutPerFile", str(getattr(cfg, "ghidra_analysis_timeout_sec", 240)),
        "-scriptPath", str(scripts_dir),
        "-postScript", EXPORT_SCRIPT, str(out_json),
        str(getattr(cfg, "ghidra_max_functions", 400)),
        str(getattr(cfg, "ghidra_max_imports", 300)),
        str(getattr(cfg, "ghidra_max_strings", 500)),
        str(getattr(cfg, "ghidra_max_decompiled", 3)),
        "-deleteProject",
    ]

    lock = Path(state.dir) / "ghidra" / "analyze.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
    except FileExistsError:
        # stale lock: steal it after the run timeout
        try:
            if time.time() - lock.stat().st_mtime > getattr(cfg, "ghidra_run_timeout_sec", 600):
                lock.unlink()
        except OSError:
            pass
        result["error"] = "ghidra_busy"
        result["detail"] = "another analysis is running"
        return result

    try:
        rc, stdout, stderr = run(cmd, timeout=getattr(cfg, "ghidra_run_timeout_sec", 600))
        if rc != 0 and not out_json.exists():
            result["error"] = "ghidra_failed"
            tail = (stderr or stdout or "").strip().splitlines()[-5:]
            result["detail"] = " | ".join(tail)[:500]
            return result
        analysis = read_json(out_json, None)
        if not isinstance(analysis, dict):
            result["error"] = "export_missing"
            result["detail"] = f"no JSON at {out_json}"
            return result
    finally:
        try:
            lock.unlink()
        except OSError:
            pass

    ent = shannon_entropy(path)
    risk = risk_report(analysis, ent)
    result.update({
        "ok": True,
        "cached": False,
        "analysis": analysis,
        "risk": risk,
        "language": analysis.get("language"),
        "format": analysis.get("format"),
        "duration_s": round(time.time() - started, 1),
        "ts": datetime.now(timezone.utc).isoformat(),
    })
    atomic_write_json(out_json, result)
    try:
        state.append_event("binary_triage", {
            "sha256": sha, "name": path.name, "verdict": risk["verdict"],
            "score": risk["score"], "duration_s": result["duration_s"]})
    except Exception:
        pass
    return result


def analyze_pid(pid: int, cfg, state, run=monitor.run_command,
                force: bool = False) -> dict:
    """Triage the executable behind a PID (process findings carry a pid)."""
    exe = resolve_pid_exe(pid)
    if not exe:
        return {"ok": False, "error": "pid_unresolvable",
                "detail": f"/proc/{pid}/exe not readable"}
    result = analyze(exe, cfg, state, run=run, force=force)
    result["pid"] = int(pid)
    result["exe"] = exe
    return result


def cached_results(state, limit: int = 50) -> list[dict]:
    """Newest-first cached triage results for the portal."""
    d = Path(state.dir) / "ghidra"
    try:
        files = sorted(d.glob("*.json"), key=lambda p: p.stat().st_mtime,
                       reverse=True)
    except OSError:
        return []
    out = []
    for p in files[:limit]:
        data = read_json(p, None)
        if isinstance(data, dict) and data.get("ok"):
            out.append(data)
    return out
