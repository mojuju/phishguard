"""
Optional cloud sandbox: Hybrid Analysis (CrowdStrike Falcon Sandbox).

A sandbox runs the file inside an isolated virtual machine and watches what it
does (programs it starts, files it changes, servers it contacts). It catches
malware that leaves no trace in the file itself, including new (zero-day) samples.

Privacy by design:
  1. lookup() sends only the file's SHA-256 fingerprint. If the file was analysed
     before, the existing report is used and nothing is uploaded.
  2. submit() uploads the file, and the server only calls it when the user has
     ticked a consent box, because files uploaded to Hybrid Analysis can become
     visible to other researchers. Never upload confidential documents.

Needs a free Hybrid Analysis account and API key in PHISHGUARD_HA_API_KEY.
Optional: PHISHGUARD_HA_ENV picks the virtual machine (default 160, Windows 10 64-bit).
Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
import uuid

from .rules import Flag

BASE = "https://www.hybrid-analysis.com/api/v2"
USER_AGENT = "Falcon Sandbox"
TIMEOUT = 30
DEFAULT_ENV = 160
HEX64 = re.compile(r"^[0-9a-f]{64}$")
JOB_RE = re.compile(r"^[0-9a-zA-Z:]{6,80}$")


class SandboxError(Exception):
    """A problem the user can understand (bad key, rate limit, service down)."""


def api_key() -> str:
    return os.environ.get("PHISHGUARD_HA_API_KEY", "").strip()


def configured() -> bool:
    return bool(api_key())


def environment() -> int:
    try:
        return int(os.environ.get("PHISHGUARD_HA_ENV", DEFAULT_ENV))
    except ValueError:
        return DEFAULT_ENV


def _request(method: str, path: str, body: bytes | None = None, content_type: str | None = None):
    headers = {"api-key": api_key(), "User-Agent": USER_AGENT, "accept": "application/json"}
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(BASE + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        if e.code in (401, 403):
            raise SandboxError("Hybrid Analysis refused the API key, or the key isn't allowed to do this yet "
                               "(new accounts may need to be verified first).") from e
        if e.code == 429:
            raise SandboxError("Hybrid Analysis rate limit reached. Wait a minute and try again.") from e
        raise SandboxError(f"Hybrid Analysis returned HTTP {e.code}.") from e
    except (OSError, ValueError) as e:
        raise SandboxError(f"Couldn't reach Hybrid Analysis: {e}") from e


def _multipart(fields: dict, filename: str, data: bytes) -> tuple[bytes, str]:
    boundary = "----PhishGuard" + uuid.uuid4().hex
    safe_name = re.sub(r'[\r\n"]', "_", filename)[:200] or "sample"
    parts = []
    for k, v in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
                 f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def normalize(summary: dict | None, sha256: str = "") -> dict | None:
    """Keep the parts of a Hybrid Analysis report summary that a person can act on."""
    if not summary:
        return None
    sha = summary.get("sha256") or sha256
    sigs = []
    for s in summary.get("signatures") or []:
        level = s.get("threat_level_human") or {0: "informative", 1: "suspicious", 2: "malicious"}.get(s.get("threat_level"), "")
        if level in ("malicious", "suspicious"):
            sigs.append({"name": s.get("name", ""), "level": level, "description": (s.get("description") or "")[:300]})
    sigs.sort(key=lambda s: s["level"] != "malicious")
    return {
        "status": "done",
        "verdict": (summary.get("verdict") or "no specific threat").lower(),
        "threat_score": summary.get("threat_score"),
        "av_detect": summary.get("av_detect"),
        "family": summary.get("vx_family") or "",
        "environment": summary.get("environment_description") or "",
        "signatures": sigs[:8],
        "link": f"https://www.hybrid-analysis.com/sample/{sha}" if sha else "https://www.hybrid-analysis.com",
    }


def lookup(sha256: str) -> dict | None:
    """Existing sandbox report for this fingerprint, or None. Uploads nothing."""
    sha256 = sha256.lower()
    if not configured() or not HEX64.match(sha256):
        return None
    return normalize(_request("GET", f"/report/{sha256}:{environment()}/summary"), sha256)


def submit(filename: str, data: bytes) -> dict:
    """Upload a file for analysis. Call only after the user agreed to the upload."""
    if not configured():
        raise SandboxError("The cloud sandbox isn't set up. Add a Hybrid Analysis API key (PHISHGUARD_HA_API_KEY).")
    body, ctype = _multipart({"environment_id": environment()}, filename, data)
    res = _request("POST", "/submit/file", body, ctype) or {}
    if not res.get("job_id"):
        raise SandboxError("Hybrid Analysis didn't accept the file.")
    return {"job_id": str(res["job_id"]), "sha256": res.get("sha256", "")}


def report(job_id: str) -> dict:
    """State of a submission; includes the summary once the analysis has finished."""
    if not JOB_RE.match(job_id or ""):
        raise SandboxError("Unknown sandbox job.")
    state = (_request("GET", f"/report/{job_id}/state") or {}).get("state", "UNKNOWN")
    if state == "SUCCESS":
        return normalize(_request("GET", f"/report/{job_id}/summary")) or {"status": "error", "error": "Empty report."}
    if state == "ERROR":
        return {"status": "error", "error": "The sandbox couldn't analyse this file."}
    return {"status": "running", "state": state}


def flags_for(result: dict | None, filename: str) -> list[Flag]:
    if not result or result.get("status") != "done":
        return []
    v = result.get("verdict", "")
    score = result.get("threat_score")
    score_txt = f" (threat score {score}/100)" if score is not None else ""
    if v == "malicious":
        fam = f", identified as {result['family']}" if result.get("family") else ""
        return [Flag("sandbox_malicious", "critical",
                     f"{filename}: behaved like malware when run in the cloud sandbox{score_txt}{fam}")]
    if v == "suspicious":
        return [Flag("sandbox_suspicious", "high", f"{filename}: showed suspicious behaviour in the cloud sandbox{score_txt}")]
    return []
