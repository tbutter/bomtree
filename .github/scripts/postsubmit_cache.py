#!/usr/bin/env python3
"""Plan and publish license-allowlisted Bomtree binaries to the remote cache on postsubmit."""

from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import heapq
import hmac
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from presubmit_changed import (  # noqa: E402
    BUILDABLE_KINDS,
    DEFAULT_BUILD_SECONDS,
    build_time_key,
    discover_refs,
    format_duration,
    format_ref,
    load_build_times,
    lookup_build_time,
    node_enabled_features,
    node_ident,
    resolve_commit,
    run,
    short_hash,
)

EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
HTTP_USER_AGENT = "bomtree-postsubmit-cache/1"
MAX_ERROR_TAIL_LINES = 40
MAX_ERROR_TAIL_CHARS = 4096
DEFAULT_MIN_SHARD_MINUTES = 5.0
BUILD_TIME_EWMA_ALPHA = 0.6
BUILD_TIMES_FORMAT_VERSION = 1
_DURATION_TOKEN_RE = re.compile(r"(\d+)([smhd])")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def save_build_times(
    path: Path,
    arch: str,
    entries: dict[str, dict],
    updated_at: str | None = None,
) -> None:
    """Persist per-arch build-times entries to JSON with sorted keys."""
    ts = updated_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {
        "format_version": BUILD_TIMES_FORMAT_VERSION,
        "arch": arch,
        "updated_at": ts,
        "entries": {k: entries[k] for k in sorted(entries.keys())},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def merge_build_time_samples(
    entries: dict[str, dict],
    samples: list[dict],
    now_iso: str | None = None,
) -> int:
    """Merge successful build-time samples into entries using EWMA. Returns merged count."""
    ts = now_iso or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    merged = 0
    for sample in samples:
        if not isinstance(sample, dict):
            continue
        pkg = (sample.get("package") or "").strip()
        if not pkg:
            continue
        raw_sec = sample.get("build_seconds")
        raw_ms = sample.get("duration_ms")
        sample_sec: float | None = None
        if isinstance(raw_sec, (int, float)) and raw_sec > 0:
            sample_sec = float(raw_sec)
        elif isinstance(raw_ms, (int, float)) and raw_ms > 0:
            sample_sec = float(raw_ms) / 1000.0
        if sample_sec is None or sample_sec <= 0:
            continue
        sample_sec = max(0.01, sample_sec)
        feats = sample.get("features") if isinstance(sample.get("features"), list) else None
        key = build_time_key(pkg, feats)
        prev = entries.get(key)
        prev_sec = prev.get("seconds") if isinstance(prev, dict) else None
        if isinstance(prev_sec, (int, float)) and prev_sec > 0:
            ewma = round(
                BUILD_TIME_EWMA_ALPHA * sample_sec + (1.0 - BUILD_TIME_EWMA_ALPHA) * float(prev_sec),
                2,
            )
            count = int(prev.get("samples", 0) or 0) + 1
        else:
            ewma = round(sample_sec, 2)
            count = 1
        entries[key] = {
            "seconds": ewma,
            "last_seconds": round(sample_sec, 2),
            "samples": count,
            "last_version": str(sample.get("version") or ""),
            "updated_at": ts,
        }
        merged += 1
    return merged


def parse_duration(spec: str) -> timedelta | None:
    raw = (spec or "").strip().lower()
    if not raw or raw == "0":
        return None
    pos = 0
    total_seconds = 0
    for match in _DURATION_TOKEN_RE.finditer(raw):
        if match.start() != pos:
            sys.stderr.write(f"error: invalid duration {spec!r} (expected e.g. '8h', '2d', '1d12h', or '0')\n")
            sys.exit(1)
        total_seconds += int(match.group(1)) * _DURATION_UNITS[match.group(2)]
        pos = match.end()
    if pos != len(raw):
        sys.stderr.write(f"error: invalid duration {spec!r} (expected e.g. '8h', '2d', '1d12h', or '0')\n")
        sys.exit(1)
    if total_seconds <= 0:
        return None
    return timedelta(seconds=total_seconds)


def parse_now_utc(raw: str) -> datetime:
    s = (raw or "").strip()
    if not s:
        return datetime.now(timezone.utc)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        sys.stderr.write(f"error: invalid --now timestamp {raw!r}: {exc}\n")
        sys.exit(1)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def find_commit_before(repo: str, head_sha: str, cutoff_utc: datetime) -> str:
    cutoff_str = cutoff_utc.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    res = run(["git", "-C", repo, "rev-list", "-n", "1", f"--before={cutoff_str}", head_sha], check=False)
    if res.returncode != 0:
        sys.stderr.write(f"error: git rev-list --before={cutoff_str} failed: {res.stderr.strip()}\n")
        sys.exit(res.returncode or 1)
    return res.stdout.strip()


def _hmac_sha256(key: bytes, data: str) -> bytes:
    return hmac.new(key, data.encode("utf-8"), hashlib.sha256).digest()


def _aws_encode_path(p: str) -> str:
    out: list[str] = []
    for seg in p.split("/"):
        seg_out: list[str] = []
        for b in seg.encode("utf-8"):
            c = chr(b)
            if (
                ("A" <= c <= "Z")
                or ("a" <= c <= "z")
                or ("0" <= c <= "9")
                or c in "-_.~%"
            ):
                seg_out.append(c)
            else:
                seg_out.append(f"%{b:02X}")
        out.append("".join(seg_out))
    return "/".join(out)


def _http_head(
    url: str,
    headers: dict[str, str],
    timeout: int = 15,
    retries: int = 2,
) -> tuple[bool, str | None]:
    last_err: str | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, method="HEAD", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if 200 <= resp.status < 300:
                    return True, None
                if resp.status == 404:
                    return False, None
                last_err = f"HEAD {url}: HTTP {resp.status}"
                if resp.status not in (429, 500, 502, 503, 504):
                    return False, last_err
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False, None
            last_err = f"HEAD {url}: HTTP {exc.code}"
            if exc.code not in (429, 500, 502, 503, 504):
                return False, last_err
        except Exception as exc:  # noqa: BLE001
            last_err = f"HEAD {url}: {exc}"
        if attempt < retries:
            time.sleep(0.5 * (3 ** attempt))
    return False, last_err


def probe_cache_hashes(
    cache_url: str,
    hashes: list[str] | set[str],
    workers: int = 24,
) -> tuple[set[str], list[tuple[str, str]]]:
    """Check a collection of input hashes against the cache concurrently.

    Returns ``(cached_hashes, errors)`` where ``errors`` contains ``(input_hash, error_msg)`` pairs.
    """
    unique_hashes = sorted(set(hashes))
    if not cache_url or not unique_hashes:
        return set(), []
    max_workers = max(1, min(workers, len(unique_hashes)))
    cached: set[str] = set()
    errors: list[tuple[str, str]] = []
    if max_workers == 1:
        for h in unique_hashes:
            exists, err = cache_has_realisation(cache_url, h)
            if err:
                errors.append((h, err))
            if exists:
                cached.add(h)
        return cached, errors
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {pool.submit(cache_has_realisation, cache_url, h): h for h in unique_hashes}
        for fut in as_completed(futs):
            h = futs[fut]
            exists, err = fut.result()
            if err:
                errors.append((h, err))
            if exists:
                cached.add(h)
    errors.sort(key=lambda pair: pair[0])
    return cached, errors


def cache_has_realisation(cache_url: str, input_hash: str) -> tuple[bool, str | None]:
    """Check whether realisations/<hex>.json exists in a file://, http(s)://, or s3:// cache."""
    raw = (cache_url or "").strip()
    if not raw:
        return False, "empty cache URL"
    in_hex = trim_hash_prefix(input_hash)
    rel_path = f"realisations/{in_hex}.json"

    if os.path.isabs(raw):
        return (Path(raw) / rel_path).is_file(), None

    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme == "file":
        if not parsed.path:
            return False, f"file:// cache URL missing path: {raw}"
        return (Path(parsed.path) / rel_path).is_file(), None

    if parsed.scheme in ("http", "https"):
        if not parsed.netloc:
            return False, f"HTTP cache URL missing host: {raw}"
        full_url = f"{raw.rstrip('/')}/{rel_path}"
        headers: dict[str, str] = {"User-Agent": HTTP_USER_AGENT}
        token = os.environ.get("BOMTREE_CACHE_TOKEN", "")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return _http_head(full_url, headers)

    if parsed.scheme == "s3":
        bucket = parsed.netloc
        if not bucket:
            return False, f"s3:// cache URL missing bucket: {raw}"
        access_key = os.environ.get("AWS_ACCESS_KEY_ID", "")
        secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
        if not access_key or not secret_key:
            return False, "s3 cache probe requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
        session_token = os.environ.get("AWS_SESSION_TOKEN", "")
        region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1"
        endpoint = os.environ.get("BOMTREE_S3_ENDPOINT", "").rstrip("/")
        prefix = parsed.path.strip("/")
        key = f"{prefix}/{rel_path}" if prefix else rel_path

        if endpoint:
            full_url = f"{endpoint}/{bucket}/{key}"
        else:
            full_url = f"https://{bucket}.s3.{region}.amazonaws.com/{key}"

        u = urllib.parse.urlparse(full_url)
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        headers = {
            "Host": u.netloc,
            "X-Amz-Date": amz_date,
            "X-Amz-Content-Sha256": EMPTY_SHA256,
        }
        sign_header_map = {
            "host": u.netloc.lower(),
            "x-amz-content-sha256": EMPTY_SHA256,
            "x-amz-date": amz_date,
        }
        if session_token:
            headers["X-Amz-Security-Token"] = session_token
            sign_header_map["x-amz-security-token"] = session_token.strip()

        header_keys = sorted(sign_header_map.keys())
        canon_headers = "".join(f"{k}:{sign_header_map[k]}\n" for k in header_keys)
        signed_headers = ";".join(header_keys)
        escaped_path = urllib.parse.quote(u.path or "/", safe="/-_.~%")
        canon_uri = _aws_encode_path(escaped_path) or "/"
        canon_query = urllib.parse.urlencode(
            sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True))
        )
        canon_req = "\n".join(
            ["HEAD", canon_uri, canon_query, canon_headers, signed_headers, EMPTY_SHA256]
        )
        scope = f"{date_stamp}/{region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canon_req.encode("utf-8")).hexdigest(),
            ]
        )
        k_date = _hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
        k_region = _hmac_sha256(k_date, region)
        k_service = _hmac_sha256(k_region, "s3")
        k_signing = _hmac_sha256(k_service, "aws4_request")
        sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={sig}"
        )
        return _http_head(full_url, headers)

    return False, f"unsupported cache URL scheme {parsed.scheme!r} in {raw!r}"


def _normalize_license_atom(raw: str) -> str:
    return " ".join(raw.split())


_SPDX_TOKEN_RE = re.compile(r"\s+|([()])|([A-Za-z0-9.+:-]+)")
_SPDX_KEYWORDS = frozenset({"AND", "OR", "WITH"})


def load_allowlist(path: Path) -> list[str]:
    if not path.is_file():
        sys.stderr.write(f"error: license allowlist file not found: {path}\n")
        sys.exit(1)
    entries: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = _normalize_license_atom(raw)
        if not line or line.startswith("#"):
            continue
        if line not in seen:
            seen.add(line)
            entries.append(line)
    if not entries:
        sys.stderr.write(f"error: license allowlist is empty: {path}\n")
        sys.exit(1)
    return sorted(entries)


def is_license_allowed(expr: str, allowset: set[str] | frozenset[str]) -> bool:
    """Evaluate an SPDX license expression against an allowlist (fail-closed).

    Supports parentheses and case-sensitive ``WITH``, ``AND``, and ``OR`` with
    standard SPDX precedence (``()`` > ``WITH`` > ``AND`` > ``OR``).
    A ``<license> WITH <exception>`` expression is allowed only if the exact
    canonical ``"<license> WITH <exception>"`` atom is present in ``allowset``.
    """
    raw = (expr or "").strip()
    if not raw:
        return False

    tokens: list[str] = []
    pos = 0
    length = len(raw)
    while pos < length:
        match = _SPDX_TOKEN_RE.match(raw, pos)
        if not match:
            return False
        paren = match.group(1)
        ident = match.group(2)
        if paren is not None:
            tokens.append(paren)
        elif ident is not None:
            tokens.append(ident)
        pos = match.end()

    if not tokens:
        return False

    idx = 0

    def peek() -> str | None:
        return tokens[idx] if idx < len(tokens) else None

    def consume() -> str:
        nonlocal idx
        tok = tokens[idx]
        idx += 1
        return tok

    def parse_or() -> bool:
        val = parse_and()
        while peek() == "OR":
            consume()
            rhs = parse_and()
            # Always parse rhs before combining so malformed tails fail closed.
            val = val or rhs
        return val

    def parse_and() -> bool:
        val = parse_atom()
        while peek() == "AND":
            consume()
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        tok = peek()
        if tok is None:
            raise ValueError("unexpected end of expression")
        if tok == "(":
            consume()
            val = parse_or()
            if peek() != ")":
                raise ValueError("missing closing parenthesis")
            consume()
            return val
        if tok == ")" or tok in _SPDX_KEYWORDS:
            raise ValueError(f"unexpected token: {tok!r}")
        lic = consume()
        if peek() == "WITH":
            consume()
            exc = peek()
            if exc is None or exc in ("(", ")") or exc in _SPDX_KEYWORDS:
                raise ValueError("invalid exception identifier")
            consume()
            return f"{lic} WITH {exc}" in allowset
        return lic in allowset

    try:
        allowed = parse_or()
    except ValueError:
        return False

    if idx != len(tokens):
        return False
    return allowed


def parse_package_list(raw: str) -> list[str]:
    return [tok.strip() for tok in re.split(r"[\s,]+", raw.strip()) if tok.strip()]


def trim_hash_prefix(h: str) -> str:
    return h.split(":", 1)[1] if ":" in h else h


def safe_name(s: str) -> str:
    out = re.sub(r"[^a-zA-Z0-9._-]", "_", s)
    return out if out else "unknown"


def all_split_manifests_present(store_dir: Path, outputs: dict[str, str]) -> bool:
    if not outputs:
        return False
    pkg_dir = store_dir / "pkg"
    if not pkg_dir.is_dir():
        return False
    try:
        entries = [de.name for de in os.scandir(pkg_dir)]
    except OSError:
        return False
    for split, out_hash in outputs.items():
        if not out_hash:
            return False
        prefix = trim_hash_prefix(out_hash) + "-"
        suffix = "-" + safe_name(split) + ".manifest"
        if not any(name.startswith(prefix) and name.endswith(suffix) for name in entries):
            return False
    return True


def populate_mirror(repo: str, mirror_dir: Path, commits: list[tuple[str, str]]) -> dict[str, str]:
    """Push commits to a bare mirror repo, handling shallow clones via git archive snapshots.

    Returns a mapping from original commit SHA to the commit SHA usable inside mirror_dir.
    """
    run(["git", "init", "--bare", "--quiet", str(mirror_dir)])
    is_shallow = (
        run(["git", "-C", repo, "rev-parse", "--is-shallow-repository"]).stdout.strip() == "true"
    )
    resolved_map: dict[str, str] = {}
    if not is_shallow:
        refspecs = [f"{sha}:refs/heads/{branch}" for sha, branch in commits]
        run(["git", "-C", repo, "push", "--quiet", str(mirror_dir), *refspecs])
        for sha, _ in commits:
            resolved_map[sha] = sha
        return resolved_map

    snap_env = dict(
        os.environ,
        GIT_AUTHOR_NAME="bomtree-postsubmit",
        GIT_AUTHOR_EMAIL="postsubmit@bomtree.local",
        GIT_AUTHOR_DATE="1970-01-01T00:00:00Z",
        GIT_COMMITTER_NAME="bomtree-postsubmit",
        GIT_COMMITTER_EMAIL="postsubmit@bomtree.local",
        GIT_COMMITTER_DATE="1970-01-01T00:00:00Z",
    )
    with tempfile.TemporaryDirectory(prefix="bomtree-postsubmit-snap-") as snap_root:
        snap_root_path = Path(snap_root)
        for sha, branch in commits:
            if sha in resolved_map:
                run(
                    [
                        "git",
                        "-C",
                        str(mirror_dir),
                        "branch",
                        "-f",
                        branch,
                        resolved_map[sha],
                    ]
                )
                continue
            snap_dir = snap_root_path / branch
            snap_dir.mkdir(parents=True, exist_ok=True)
            arch = subprocess.run(
                ["git", "-C", repo, "archive", "--format=tar", sha],
                capture_output=True,
            )
            if arch.returncode != 0:
                sys.stderr.write(
                    f"error: git archive {sha} failed:\n{arch.stderr.decode('utf-8', 'replace')}\n"
                )
                sys.exit(arch.returncode or 1)
            with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
                tf.extractall(snap_dir)
            run(["git", "-C", str(snap_dir), "init", "-b", branch, "--quiet"], env=snap_env)
            run(["git", "-C", str(snap_dir), "add", "-A"], env=snap_env)
            run(["git", "-C", str(snap_dir), "commit", "--quiet", "-m", f"snapshot {sha}"], env=snap_env)
            snap_sha = run(["git", "-C", str(snap_dir), "rev-parse", "HEAD"]).stdout.strip()
            run(["git", "-C", str(snap_dir), "push", "--quiet", str(mirror_dir), f"{snap_sha}:refs/heads/{branch}"])
            resolved_map[sha] = snap_sha
    return resolved_map


def normalize_overrides(raw: list | None) -> list[dict[str, str]]:
    """Validate and canonicalize override specs of the form {'target': ..., 'replacement': ...}."""
    if not raw:
        return []
    out: list[dict[str, str]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise ValueError(f"invalid override entry (expected object): {entry!r}")
        target = str(entry.get("target") or "").strip()
        replacement = str(entry.get("replacement") or "").strip()
        if not target or not replacement:
            raise ValueError(f"override entry requires non-empty target and replacement: {entry!r}")
        out.append({"target": target, "replacement": replacement})
    return out


def overrides_key(raw: list | None) -> tuple[tuple[str, str], ...]:
    """Return a hashable canonical key for a list of override dicts."""
    return tuple((o["target"], o["replacement"]) for o in normalize_overrides(raw))


def render_workspace_bt(
    repo_url: str,
    rev: str,
    overrides: list[dict[str, str]] | None = None,
) -> str:
    """Render a Bomtree workspace Starlark file with optional overrides."""
    lines = [
        "repos = {",
        '    "bomtree": repo(',
        f"        url = {json.dumps(repo_url)},",
        f"        rev = {json.dumps(rev)},",
        "    ),",
        "}",
    ]
    norm = normalize_overrides(overrides)
    if norm:
        lines.append("")
        lines.append("overrides = [")
        for o in norm:
            lines.append(
                f"    override(target = {json.dumps(o['target'])}, replacement = {json.dumps(o['replacement'])}),"
            )
        lines.append("]")
    return "\n".join(lines) + "\n"


def load_cache_profiles(
    repo: str,
    sha: str,
    profiles_path: str | None,
) -> list[dict]:
    """Load declarative cache override profiles from git commit sha (relative path) or disk (absolute path)."""
    raw_path = (profiles_path or "").strip()
    if not raw_path:
        return []
    p = Path(raw_path)
    content: str | None = None
    if p.is_absolute():
        if not p.is_file():
            return []
        content = p.read_text(encoding="utf-8")
    else:
        rel = p.as_posix().lstrip("./")
        res = run(["git", "-C", repo, "show", f"{sha}:{rel}"], check=False)
        if res.returncode != 0:
            return []
        content = res.stdout

    data = json.loads(content)
    if not isinstance(data, dict):
        raise ValueError(f"cache profiles file {raw_path!r} must be a JSON object")
    raw_profiles = data.get("profiles")
    if raw_profiles is None:
        return []
    if not isinstance(raw_profiles, list):
        raise ValueError(f"cache profiles file {raw_path!r} 'profiles' must be a list")

    profiles: list[dict] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(raw_profiles):
        if not isinstance(entry, dict):
            raise ValueError(f"cache profile #{idx} must be an object")
        name = str(entry.get("name") or "").strip()
        if not name:
            raise ValueError(f"cache profile #{idx} requires a non-empty 'name'")
        if name in seen_names:
            raise ValueError(f"duplicate cache profile name: {name!r}")
        seen_names.add(name)
        overrides = normalize_overrides(entry.get("overrides"))
        if not overrides:
            raise ValueError(f"cache profile {name!r} requires non-empty 'overrides'")
        raw_roots = entry.get("roots")
        if not isinstance(raw_roots, list):
            raise ValueError(f"cache profile {name!r} requires a 'roots' list")
        roots = [str(r).strip() for r in raw_roots if str(r).strip()]
        if not roots:
            raise ValueError(f"cache profile {name!r} requires at least one root")
        profiles.append({"name": name, "overrides": overrides, "roots": roots})
    return profiles


def merge_profile_nodes(
    base_nodes: dict[str, dict],
    profile_name: str,
    overrides: list[dict[str, str]],
    profile_nodes: dict[str, dict],
) -> dict[str, dict]:
    """Merge an override profile's evaluated nodes into base_nodes without node_id collisions.

    Unchanged dependencies whose input_hash already exists in base_nodes are reused directly.
    Overridden/distinct nodes are keyed under ``profile:<name>::<orig_node_id>`` with their
    build_deps and runtime_deps rewritten through the mapping.
    """
    if not profile_nodes:
        return dict(base_nodes)

    norm_overrides = normalize_overrides(overrides)
    existing_by_hash: dict[str, str] = {}
    # Prefer non-profile nodes when mapping input_hash -> existing node_id.
    for nid, n in base_nodes.items():
        if n.get("overrides"):
            continue
        ih = normalize_input_hash(n.get("input_hash", ""))
        if ih and ih not in existing_by_hash:
            existing_by_hash[ih] = nid
    for nid, n in base_nodes.items():
        ih = normalize_input_hash(n.get("input_hash", ""))
        if ih and ih not in existing_by_hash:
            existing_by_hash[ih] = nid

    id_map: dict[str, str] = {}
    for nid, n in profile_nodes.items():
        ih = normalize_input_hash(n.get("input_hash", ""))
        if ih and ih in existing_by_hash:
            id_map[nid] = existing_by_hash[ih]
        else:
            id_map[nid] = f"profile:{profile_name}::{nid}"

    merged = dict(base_nodes)
    for nid, n in profile_nodes.items():
        new_nid = id_map[nid]
        if new_nid in merged:
            continue
        node_copy = dict(n)
        if "build_deps" in node_copy and node_copy["build_deps"] is not None:
            node_copy["build_deps"] = [id_map.get(d, d) for d in node_copy["build_deps"]]
        if "runtime_deps" in node_copy and node_copy["runtime_deps"] is not None:
            node_copy["runtime_deps"] = [id_map.get(d, d) for d in node_copy["runtime_deps"]]
        node_copy["overrides"] = [dict(o) for o in norm_overrides]
        node_copy["profile"] = profile_name
        merged[new_nid] = node_copy
    return merged


def eval_graph(
    bomtree_bin: str,
    store_dir: str,
    arch: str,
    mirror_url: str,
    sha: str,
    ws_path: Path,
    refs: list[str],
    label: str,
    overrides: list[dict[str, str]] | None = None,
) -> tuple[list[str], dict[str, dict]]:
    if not refs:
        return [], {}
    ws_content = render_workspace_bt(mirror_url, sha, overrides)
    ws_path.write_text(ws_content, encoding="utf-8")

    cmd = [bomtree_bin, "eval", "--store", store_dir, "--target", arch, "-f", str(ws_path), *refs]
    res = run(cmd, check=False)
    if res.returncode != 0:
        sys.stderr.write(f"error: bomtree eval failed for {label} ({sha[:12]}, arch={arch}):\n")
        if res.stderr:
            sys.stderr.write(res.stderr)
            if not res.stderr.endswith("\n"):
                sys.stderr.write("\n")
        if res.stdout:
            sys.stderr.write(res.stdout)
            if not res.stdout.endswith("\n"):
                sys.stderr.write("\n")
        sys.exit(res.returncode or 1)

    graph = json.loads(res.stdout)
    return graph.get("roots") or [], graph.get("nodes") or {}


def eval_graph_with_profiles(
    bomtree_bin: str,
    store_dir: str,
    arch: str,
    repo: str,
    orig_sha: str,
    mirror_url: str,
    resolved_sha: str,
    ws_dir: Path,
    refs: list[str],
    label: str,
    profiles_path: str | None = None,
) -> tuple[list[str], dict[str, dict]]:
    """Evaluate default refs plus any override profiles defined at orig_sha."""
    roots, nodes = eval_graph(
        bomtree_bin,
        store_dir,
        arch,
        mirror_url,
        resolved_sha,
        ws_dir / f"{label}.bt",
        refs,
        label,
    )
    profiles = load_cache_profiles(repo, orig_sha, profiles_path)
    for idx, prof in enumerate(profiles):
        prof_name = prof["name"]
        _, prof_nodes = eval_graph(
            bomtree_bin,
            store_dir,
            arch,
            mirror_url,
            resolved_sha,
            ws_dir / f"{label}-profile-{idx}.bt",
            prof["roots"],
            f"{label}:profile:{prof_name}",
            overrides=prof["overrides"],
        )
        nodes = merge_profile_nodes(nodes, prof_name, prof["overrides"], prof_nodes)
    return roots, nodes


def topo_sort_allowed(head_nodes: dict[str, dict], allowed_items: list[dict]) -> list[dict]:
    """Order allowed candidate items so dependencies appear before dependents."""
    by_node_id: dict[str, list[dict]] = {}
    for item in allowed_items:
        by_node_id.setdefault(item["node_id"], []).append(item)

    if not head_nodes or not allowed_items:
        return sorted(allowed_items, key=lambda x: (x["package"], x["version"], x["ref"]))

    def sort_key(nid: str) -> tuple[str, str, str]:
        n = head_nodes[nid]
        return (n.get("package", ""), n.get("version", ""), format_ref(n))

    indegree: dict[str, int] = {nid: 0 for nid in head_nodes}
    dependents: dict[str, list[str]] = {nid: [] for nid in head_nodes}

    for nid, n in head_nodes.items():
        deps = set(n.get("build_deps") or []) | set(n.get("runtime_deps") or [])
        for dep in deps:
            if dep in head_nodes and dep != nid:
                dependents[dep].append(nid)
                indegree[nid] += 1

    heap: list[tuple[tuple[str, str, str], str]] = []
    for nid, deg in indegree.items():
        if deg == 0:
            heapq.heappush(heap, (sort_key(nid), nid))

    ordered_items: list[dict] = []
    emitted_ids: set[str] = set()
    while heap:
        _, nid = heapq.heappop(heap)
        emitted_ids.add(nid)
        if nid in by_node_id:
            for item in sorted(by_node_id[nid], key=lambda x: (x["package"], x["version"], x["ref"])):
                ordered_items.append(item)
        for dep_of in dependents[nid]:
            indegree[dep_of] -= 1
            if indegree[dep_of] == 0:
                heapq.heappush(heap, (sort_key(dep_of), dep_of))

    # Fallback if any cycle exists in head_nodes.
    remaining: list[dict] = []
    for nid, items in by_node_id.items():
        if nid not in emitted_ids:
            remaining.extend(items)
    remaining.sort(key=lambda x: (x["package"], x["version"], x["ref"]))
    ordered_items.extend(remaining)
    return ordered_items


def append_summary(path: str | None, lines: list[str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def write_plan_noop_summary(path: str | None, report: dict) -> None:
    lines = [
        f"### Postsubmit Binary Cache (`{report['arch']}`)",
        "",
        f"- **Mode:** `{report['mode']}`",
        f"- **Head:** `{report['head_sha'][:12]}`",
    ]
    if report.get("base_sha"):
        lines.append(f"- **Base:** `{report['base_sha'][:12]}`")
    if report["mode"] == "backfill":
        lines.append(
            f"- **Age window:** min_age=`{report.get('min_age') or 'none'}` "
            f"(commit `{report['min_sha'][:12] if report.get('min_sha') else 'none'}`), "
            f"max_age=`{report.get('max_age') or 'none'}` "
            f"(commit `{report['max_sha'][:12] if report.get('max_sha') else 'none'}`)"
        )
    lines.extend(
        [
            f"- **Allowlist:** {len(report['allowlist'])} licenses",
            f"- **Max packages:** {report.get('max_packages') or 'unlimited'}",
            f"- **Cache HEAD requests:** {report.get('head_requests', 0)}",
            f"- **Already cached:** {report.get('already_cached_count', 0)}",
            f"- **Selected to build:** {report['allowed_count']}",
            f"- **Deferred (cap):** {report.get('deferred_count', 0)}",
            f"- **Skipped (license not allowlisted):** {report['skipped_count']}",
            "",
            "No uncached allowlisted packages to build and publish — cache push skipped.",
            "",
        ]
    )
    if report.get("already_cached"):
        lines.append("#### Already Cached (via HEAD probe)")
        lines.append("")
        lines.append("| Package | Ref | License | Input Hash |")
        lines.append("| --- | --- | --- | --- |")
        for item in report["already_cached"]:
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"`{item['license']}` | `{short_hash(item['new_input_hash'])}` |"
            )
        lines.append("")
    if report["skipped"]:
        lines.append("#### Skipped (license not in allowlist)")
        lines.append("")
        lines.append("| Package | Ref | License | New Input Hash |")
        lines.append("| --- | --- | --- | --- |")
        for item in report["skipped"]:
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"`{item['license'] or '<empty>'}` | `{short_hash(item['new_input_hash'])}` |"
            )
        lines.append("")
    append_summary(path, lines)


def cmd_plan(args: argparse.Namespace) -> int:
    repo = os.path.abspath(args.repo)
    bomtree_bin = os.path.abspath(args.bomtree)
    store_dir = os.path.abspath(args.store)
    allowlist = load_allowlist(Path(args.allowlist))
    allowset = set(allowlist)

    if args.max_packages < 0:
        sys.stderr.write("error: --max-packages must be >= 0\n")
        return 1

    head_sha = resolve_commit(repo, args.head)
    packages_raw = (args.packages or "").strip()
    min_age_raw = (args.min_age or "").strip()
    max_age_raw = (args.max_age or "").strip()
    min_age_td = parse_duration(min_age_raw)
    max_age_td = parse_duration(max_age_raw)

    mode = args.mode
    if mode == "auto":
        if packages_raw:
            mode = "all" if packages_raw.lower() == "all" else "explicit"
        elif min_age_td is not None or max_age_td is not None:
            mode = "backfill"
        else:
            mode = "diff"

    base_sha = ""
    min_sha = ""
    max_sha = ""
    head_nodes: dict[str, dict] = {}
    candidate_entries: list[tuple[str, dict, str]] = []
    early_exit_noop = False

    if mode == "diff":
        if not args.base:
            sys.stderr.write("error: --base is required in diff mode\n")
            return 1
        base_sha = resolve_commit(repo, args.base)
    elif mode == "backfill":
        now_utc = parse_now_utc(args.now)
        if min_age_td is not None:
            min_sha = find_commit_before(repo, head_sha, now_utc - min_age_td)
            if not min_sha:
                print(
                    f"[{args.arch}] mode=backfill head={head_sha[:12]} min_age={min_age_raw} "
                    f"no commit older than cutoff; skipping eval and HEAD probes"
                )
                early_exit_noop = True
        else:
            min_sha = head_sha
        if not early_exit_noop and max_age_td is not None:
            max_sha = find_commit_before(repo, head_sha, now_utc - max_age_td)
            if max_sha and max_sha == min_sha:
                print(
                    f"[{args.arch}] mode=backfill head={head_sha[:12]} min_sha={min_sha[:12]} "
                    f"max_sha={max_sha[:12]} empty age window; skipping eval and HEAD probes"
                )
                early_exit_noop = True
    elif mode == "explicit":
        explicit_refs = parse_package_list(packages_raw)
        if not explicit_refs:
            sys.stderr.write("error: --packages must be non-empty in explicit mode\n")
            return 1

    if not early_exit_noop:
        with tempfile.TemporaryDirectory(prefix="bomtree-postsubmit-eval-") as tmp:
            tmp_path = Path(tmp)
            mirror_dir = tmp_path / "mirror.git"
            commits: list[tuple[str, str]] = [(head_sha, "postsubmit-head")]
            seen_shas = {head_sha}
            if mode == "diff" and base_sha not in seen_shas:
                commits.append((base_sha, "postsubmit-base"))
                seen_shas.add(base_sha)
            if mode == "backfill":
                if min_sha and min_sha not in seen_shas:
                    commits.append((min_sha, "postsubmit-min"))
                    seen_shas.add(min_sha)
                if max_sha and max_sha not in seen_shas:
                    commits.append((max_sha, "postsubmit-max"))
                    seen_shas.add(max_sha)

            resolved = populate_mirror(repo, mirror_dir, commits)
            mirror_url = "file://" + mirror_dir.as_posix()

            profiles_path = getattr(args, "profiles", "")
            if mode == "diff":
                base_refs = discover_refs(repo, base_sha)
                head_refs = discover_refs(repo, head_sha)
                _, base_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    base_sha,
                    mirror_url,
                    resolved[base_sha],
                    tmp_path,
                    base_refs,
                    "base",
                    profiles_path=profiles_path,
                )
                _, head_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    head_sha,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path,
                    head_refs,
                    "head",
                    profiles_path=profiles_path,
                )
                base_bins = [n for n in base_nodes.values() if n.get("kind") in BUILDABLE_KINDS]
                base_hashes = {n["input_hash"] for n in base_bins}
                base_by_ident = {
                    (node_ident(n), overrides_key(n.get("overrides"))): n["input_hash"]
                    for n in base_bins
                }
                for nid, n in head_nodes.items():
                    if n.get("kind") not in BUILDABLE_KINDS:
                        continue
                    if n["input_hash"] in base_hashes:
                        continue
                    key = (node_ident(n), overrides_key(n.get("overrides")))
                    candidate_entries.append((nid, n, base_by_ident.get(key, "")))
            elif mode == "backfill":
                head_refs = discover_refs(repo, head_sha)
                _, head_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    head_sha,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path,
                    head_refs,
                    "head",
                    profiles_path=profiles_path,
                )
                if min_sha == head_sha:
                    min_nodes = head_nodes
                else:
                    min_refs = discover_refs(repo, min_sha)
                    _, min_nodes = eval_graph_with_profiles(
                        bomtree_bin,
                        store_dir,
                        args.arch,
                        repo,
                        min_sha,
                        mirror_url,
                        resolved[min_sha],
                        tmp_path,
                        min_refs,
                        "min",
                        profiles_path=profiles_path,
                    )
                min_hashes = {
                    n["input_hash"] for n in min_nodes.values() if n.get("kind") in BUILDABLE_KINDS
                }
                max_hashes: set[str] = set()
                if max_sha:
                    max_refs = discover_refs(repo, max_sha)
                    _, max_nodes = eval_graph_with_profiles(
                        bomtree_bin,
                        store_dir,
                        args.arch,
                        repo,
                        max_sha,
                        mirror_url,
                        resolved[max_sha],
                        tmp_path,
                        max_refs,
                        "max",
                        profiles_path=profiles_path,
                    )
                    max_hashes = {
                        n["input_hash"] for n in max_nodes.values() if n.get("kind") in BUILDABLE_KINDS
                    }
                for nid, n in head_nodes.items():
                    if n.get("kind") not in BUILDABLE_KINDS:
                        continue
                    in_hash = n["input_hash"]
                    if in_hash in min_hashes and in_hash not in max_hashes:
                        candidate_entries.append((nid, n, ""))
            elif mode == "all":
                head_refs = discover_refs(repo, head_sha)
                _, head_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    head_sha,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path,
                    head_refs,
                    "head",
                    profiles_path=profiles_path,
                )
                candidate_entries = [
                    (nid, n, "") for nid, n in head_nodes.items() if n.get("kind") in BUILDABLE_KINDS
                ]
            else:
                roots, head_nodes = eval_graph(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path / "head.bt",
                    explicit_refs,
                    "head",
                )
                for nid in roots:
                    n = head_nodes.get(nid)
                    if n and n.get("kind") in BUILDABLE_KINDS:
                        candidate_entries.append((nid, n, ""))

    license_by_input_hash: dict[str, dict] = {}
    for n in head_nodes.values():
        if n.get("kind") not in BUILDABLE_KINDS:
            continue
        in_hash = n.get("input_hash", "")
        if not in_hash:
            continue
        lic = (n.get("license") or "").strip()
        if in_hash not in license_by_input_hash:
            license_by_input_hash[in_hash] = {
                "license": lic,
                "package": n.get("package", ""),
                "version": n.get("version", ""),
                "ref": format_ref(n),
                "features": node_enabled_features(n),
            }

    seen_candidates: set[tuple[str, str]] = set()
    allowed_candidates: list[dict] = []
    skipped: list[dict] = []
    for nid, n, old_hash in candidate_entries:
        pkg_ref = format_ref(n)
        new_hash = n["input_hash"]
        dedup_key = (pkg_ref, new_hash)
        if dedup_key in seen_candidates:
            continue
        seen_candidates.add(dedup_key)
        lic = (n.get("license") or "").strip()
        item = {
            "node_id": nid,
            "ref": pkg_ref,
            "package": n["package"],
            "version": n["version"],
            "license": lic,
            "features": node_enabled_features(n),
            "old_input_hash": old_hash,
            "new_input_hash": new_hash,
        }
        if n.get("overrides"):
            item["overrides"] = [dict(o) for o in n["overrides"]]
        if n.get("profile"):
            item["profile"] = n["profile"]
        if is_license_allowed(lic, allowset):
            allowed_candidates.append(item)
        else:
            skipped.append(item)

    allowed_candidates = topo_sort_allowed(head_nodes, allowed_candidates)
    skipped.sort(key=lambda item: (item["package"], item["version"], item["ref"]))

    check_cache_url = (args.check_cache or "").strip()
    max_packages = int(args.max_packages or 0)
    selected: list[dict] = []
    already_cached: list[dict] = []
    head_requests = 0
    deferred_count = 0

    for idx, item in enumerate(allowed_candidates):
        if max_packages > 0 and len(selected) >= max_packages:
            deferred_count = len(allowed_candidates) - idx
            break
        if check_cache_url:
            head_requests += 1
            exists, probe_err = cache_has_realisation(check_cache_url, item["new_input_hash"])
            if probe_err:
                sys.stderr.write(
                    f"warning: cache HEAD probe failed for {item['ref']} ({short_hash(item['new_input_hash'])}): "
                    f"{probe_err}; treating as uncached\n"
                )
            if exists:
                already_cached.append(item)
                continue
        selected.append(item)

    report = {
        "mode": mode,
        "arch": args.arch,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "min_sha": min_sha,
        "max_sha": max_sha,
        "min_age": min_age_raw if min_age_td is not None else "",
        "max_age": max_age_raw if max_age_td is not None else "",
        "max_packages": max_packages,
        "head_requests": head_requests,
        "already_cached_count": len(already_cached),
        "already_cached": already_cached,
        "deferred_count": deferred_count,
        "allowlist": allowlist,
        "allowed_count": len(selected),
        "skipped_count": len(skipped),
        "allowed": selected,
        "skipped": skipped,
        "license_by_input_hash": license_by_input_hash,
    }

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if len(selected) == 0:
        write_plan_noop_summary(args.summary, report)

    extra_info = ""
    if base_sha:
        extra_info += f" base={base_sha[:12]}"
    if mode == "backfill":
        extra_info += f" min={min_sha[:12] if min_sha else 'none'} max={max_sha[:12] if max_sha else 'none'}"
    print(
        f"[{args.arch}] mode={mode}{extra_info} head={head_sha[:12]} "
        f"allowed={len(selected)} cached={len(already_cached)} deferred={deferred_count} "
        f"skipped={len(skipped)} head_requests={head_requests}"
    )
    for item in selected:
        print(f"  ALLOW {item['ref']} ({item['license']}) {short_hash(item['new_input_hash'])}")
    for item in already_cached:
        print(f"  CACHE {item['ref']} ({item['license']}) {short_hash(item['new_input_hash'])}")
    for item in skipped:
        print(
            f"  SKIP  {item['ref']} ({item['license'] or '<empty>'}) {short_hash(item['new_input_hash'])}"
        )
    return 0


def push_realisation(
    bomtree_bin: str,
    cache_url: str,
    store_dir: str,
    sign_key: str,
    builder_id: str,
    key_id: str,
    in_hash: str,
) -> tuple[bool, str]:
    cmd = [
        bomtree_bin,
        "cache",
        "push",
        "--cache",
        cache_url,
        "--store",
        store_dir,
    ]
    if sign_key:
        cmd.extend([
            "--sign-key",
            sign_key,
            "--builder-id",
            builder_id,
            "--key-id",
            key_id,
        ])
    cmd.append(in_hash)
    res = subprocess.run(cmd, text=True, capture_output=True)
    if res.stdout:
        sys.stdout.write(res.stdout)
        sys.stdout.flush()
    if res.stderr:
        sys.stderr.write(res.stderr)
        sys.stderr.flush()
    if res.returncode != 0:
        detail = (res.stderr or res.stdout or f"exit {res.returncode}").strip().splitlines()
        return False, detail[-1] if detail else f"exit {res.returncode}"
    return True, (res.stdout or "").strip()


def emit_warning(title: str, message: str) -> None:
    clean_title = re.sub(r"[\r\n]+", " ", title).strip()
    clean_msg = re.sub(r"[\r\n]+", " ", message).strip()
    if len(clean_msg) > 300:
        clean_msg = clean_msg[:297] + "..."
    if os.environ.get("GITHUB_ACTIONS") == "true":
        safe_title = (
            clean_title.replace("%", "%25")
            .replace("\r", "%0D")
            .replace("\n", "%0A")
            .replace(":", "%3A")
            .replace(",", "%2C")
        )
        safe_msg = (
            clean_msg.replace("%", "%25")
            .replace("\r", "%0D")
            .replace("\n", "%0A")
        )
        print(f"::warning title={safe_title}::{safe_msg}", flush=True)
    else:
        sys.stderr.write(f"warning: {clean_title}: {clean_msg}\n")
        sys.stderr.flush()


def run_build_streaming(cmd: list[str]) -> tuple[int, str, str, str]:
    """Run bomtree build while streaming stderr live and capturing stdout JSON, last stderr line, and stderr tail."""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    stdout_chunks: list[str] = []

    def _read_stdout() -> None:
        assert proc.stdout is not None
        for chunk in proc.stdout:
            stdout_chunks.append(chunk)

    reader = threading.Thread(target=_read_stdout, daemon=True)
    reader.start()

    last_err_line = ""
    tail_lines: deque[str] = deque(maxlen=MAX_ERROR_TAIL_LINES)
    assert proc.stderr is not None
    for line in proc.stderr:
        sys.stderr.write(line)
        sys.stderr.flush()
        cleaned = line.rstrip("\r\n")
        if cleaned.strip():
            last_err_line = cleaned.strip()
            tail_lines.append(cleaned)

    reader.join()
    rc = proc.wait()
    error_tail = "\n".join(tail_lines)
    if len(error_tail) > MAX_ERROR_TAIL_CHARS:
        error_tail = "... (truncated)\n" + error_tail[-MAX_ERROR_TAIL_CHARS:]
    return rc, "".join(stdout_chunks), last_err_line, error_tail


def cmd_build_and_push(args: argparse.Namespace) -> int:
    plan = json.loads(Path(args.plan_json).read_text(encoding="utf-8"))
    allowlist = {_normalize_license_atom(s) for s in (plan.get("allowlist") or [])}
    lic_map: dict[str, dict] = plan.get("license_by_input_hash") or {}
    allowed_targets: list[dict] = plan.get("allowed") or []
    skipped_targets: list[dict] = plan.get("skipped") or []

    repo = os.path.abspath(args.repo)
    bomtree_bin = os.path.abspath(args.bomtree)
    store_dir = os.path.abspath(args.store)
    store_path = Path(store_dir)
    unsigned = bool(getattr(args, "unsigned", False))
    if not unsigned and not args.sign_key:
        sys.stderr.write("error: --sign-key is required unless --unsigned is set\n")
        return 1
    sign_key = "" if unsigned else os.path.abspath(args.sign_key)
    push_cache_url = (getattr(args, "push_cache", "") or "").strip() or args.cache
    keys_file = os.path.abspath(args.keys)
    head_sha = plan["head_sha"]

    pushed_hashes: set[str] = set()
    pushed_items: list[dict] = []
    node_build_ms: dict[str, int] = {}
    recorded_build_times: list[dict] = []
    recorded_build_hashes: set[str] = set()
    already_cached_items: list[dict] = [
        {
            "package": item["package"],
            "version": item["version"],
            "ref": item["ref"],
            "license": item["license"],
            "status": "cached_head",
            "input_hash": item["new_input_hash"],
        }
        for item in (plan.get("already_cached") or [])
    ]
    skipped_dep_items: list[dict] = []
    seen_skipped_deps: set[str] = set()
    failed_items: list[dict] = []
    deferred_time_items: list[dict] = []
    max_minutes = int(getattr(args, "max_minutes", 0) or 0)
    start_monotonic = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="bomtree-postsubmit-build-") as tmp:
        ws_path = Path(tmp) / "postsubmit.bt"
        ws_url = "file://" + repo
        current_overrides_key: tuple[tuple[str, str], ...] | None = None

        total_targets = len(allowed_targets)
        for idx, target in enumerate(allowed_targets):
            if max_minutes > 0 and (time.monotonic() - start_monotonic) >= max_minutes * 60:
                deferred_time_items = allowed_targets[idx:]
                print(
                    f"Reached soft time limit ({max_minutes}m); deferring "
                    f"{len(deferred_time_items)} remaining target(s).",
                    flush=True,
                )
                break
            target_ref = target["ref"]
            target_hash = target["new_input_hash"]
            target_lic = (target.get("license") or "").strip()
            target_est = target.get("est_seconds")
            target_est_src = (target.get("est_source") or "").strip()
            target_profile = (target.get("profile") or "").strip()
            target_overrides = normalize_overrides(target.get("overrides"))
            target_ov_key = overrides_key(target_overrides)
            if current_overrides_key != target_ov_key:
                ws_path.write_text(
                    render_workspace_bt(ws_url, head_sha, target_overrides),
                    encoding="utf-8",
                )
                current_overrides_key = target_ov_key
            has_est = isinstance(target_est, (int, float)) and target_est > 0
            if not is_license_allowed(target_lic, allowlist):
                sys.stderr.write(
                    f"refusing to build/push {target_ref}: license {target_lic!r} is not in allowlist\n"
                )
                err_msg = f"license {target_lic!r} not in allowlist"
                failed_items.append(
                    {
                        "package": target["package"],
                        "version": target["version"],
                        "ref": target_ref,
                        "input_hash": target_hash,
                        "stage": "allowlist",
                        "error": err_msg,
                    }
                )
                emit_warning(f"Package skipped ({args.arch})", f"{target_ref}: {err_msg}")
                continue

            est_suffix = ""
            if has_est:
                est_label = format_duration(float(target_est))
                if target_est_src == "default":
                    est_suffix = f" [est {est_label} default]"
                else:
                    est_suffix = f" [est {est_label}]"
            profile_suffix = f" [profile: {target_profile}]" if target_profile else ""
            print(
                f"=== Building [{idx + 1}/{total_targets}] {target_ref} ({target_lic}){profile_suffix}{est_suffix} ===",
                flush=True,
            )
            build_cmd = [
                bomtree_bin,
                "build",
                "--store",
                store_dir,
                "--target",
                args.arch,
                "-f",
                str(ws_path),
                "--cache",
                args.cache,
                "--keys",
                keys_file,
                "--json",
                target_ref,
            ]
            # Stream stderr live to the GitHub Actions log while capturing BuildResult JSON on stdout.
            build_t0 = time.monotonic()
            rc, build_stdout, last_err, error_tail = run_build_streaming(build_cmd)
            wall_s = time.monotonic() - build_t0
            wall_ms = max(1, int(round(wall_s * 1000)))
            if rc != 0:
                print(
                    f"=== Failed [{idx + 1}/{total_targets}] {target_ref} "
                    f"after {format_duration(wall_s, precise=True)} ===",
                    flush=True,
                )
                err_msg = f"bomtree build exited with status {rc}"
                if last_err:
                    err_msg = f"{err_msg}: {last_err}"
                failed_items.append(
                    {
                        "package": target["package"],
                        "version": target["version"],
                        "ref": target_ref,
                        "input_hash": target_hash,
                        "stage": "build",
                        "error": err_msg,
                        "error_tail": error_tail,
                    }
                )
                emit_warning(f"Package build failed ({args.arch})", f"{target_ref}: {err_msg}")
                continue

            try:
                build_res = json.loads(build_stdout)
            except json.JSONDecodeError as exc:
                err_msg = f"invalid JSON from bomtree build: {exc}"
                failed_items.append(
                    {
                        "package": target["package"],
                        "version": target["version"],
                        "ref": target_ref,
                        "input_hash": target_hash,
                        "stage": "build",
                        "error": err_msg,
                        "error_tail": error_tail,
                    }
                )
                emit_warning(f"Package build failed ({args.arch})", f"{target_ref}: {err_msg}")
                continue

            nodes = build_res.get("nodes") or {}
            order = build_res.get("order") or list(nodes.keys())
            built_binary_ids = [
                nid
                for nid in order
                if (nodes.get(nid) or {}).get("kind") in BUILDABLE_KINDS
                and (nodes.get(nid) or {}).get("status") == "built"
            ]
            target_status = ""
            for node_id in order:
                nr = nodes.get(node_id)
                if not nr or nr.get("kind") not in BUILDABLE_KINDS:
                    continue
                in_hash = nr.get("input_hash", "")
                status = nr.get("status", "")
                pkg = nr.get("package", "")
                ver = nr.get("version", "")
                if in_hash == target_hash and status:
                    target_status = status

                if status == "built" and in_hash:
                    raw_ms = nr.get("duration_ms")
                    dur_ms: int | None = None
                    if isinstance(raw_ms, (int, float)) and raw_ms > 0:
                        dur_ms = int(round(raw_ms))
                    elif in_hash == target_hash and len(built_binary_ids) == 1:
                        dur_ms = wall_ms
                    if dur_ms is not None and dur_ms > 0:
                        node_build_ms[in_hash] = dur_ms
                        if in_hash not in recorded_build_hashes:
                            recorded_build_hashes.add(in_hash)
                            meta_for_bt = lic_map.get(in_hash) or {}
                            if in_hash == target_hash:
                                bt_feats = target.get("features") if isinstance(target.get("features"), list) else (
                                    meta_for_bt.get("features") if isinstance(meta_for_bt.get("features"), list) else []
                                )
                                bt_ref = target_ref
                                bt_role = "target"
                            else:
                                bt_feats = meta_for_bt.get("features") if isinstance(meta_for_bt.get("features"), list) else []
                                bt_ref = meta_for_bt.get("ref", f"bomtree#{pkg}:{ver}")
                                bt_role = "dependency"
                            recorded_build_times.append(
                                {
                                    "package": pkg,
                                    "version": ver,
                                    "features": list(bt_feats),
                                    "ref": bt_ref,
                                    "input_hash": in_hash,
                                    "role": bt_role,
                                    "duration_ms": dur_ms,
                                    "build_seconds": round(dur_ms / 1000.0, 3),
                                }
                            )

                if not in_hash or in_hash in pushed_hashes:
                    continue

                if status in ("substituted", "cache_hit"):
                    if in_hash == target_hash:
                        already_cached_items.append(
                            {
                                "package": pkg,
                                "version": ver,
                                "ref": target_ref,
                                "license": target_lic,
                                "status": status,
                                "input_hash": in_hash,
                            }
                        )
                    continue

                should_consider = status == "built" or (
                    status == "early_cutoff"
                    and all_split_manifests_present(store_path, nr.get("outputs") or {})
                )
                if not should_consider:
                    continue

                meta = lic_map.get(in_hash)
                if not meta:
                    if in_hash not in seen_skipped_deps:
                        seen_skipped_deps.add(in_hash)
                        print(
                            f"SKIP PUSH {pkg}:{ver} ({short_hash(in_hash)}): missing from license map (fail-closed)",
                            flush=True,
                        )
                        skipped_dep_items.append(
                            {
                                "package": pkg,
                                "version": ver,
                                "ref": f"bomtree#{pkg}:{ver}",
                                "license": "<unknown>",
                                "role": "dependency",
                                "input_hash": in_hash,
                            }
                        )
                    continue

                dep_lic = (meta.get("license") or "").strip()
                if not is_license_allowed(dep_lic, allowlist):
                    if in_hash not in seen_skipped_deps:
                        seen_skipped_deps.add(in_hash)
                        print(
                            f"SKIP PUSH {meta.get('ref', f'bomtree#{pkg}:{ver}')} "
                            f"({dep_lic or '<empty>'}): license not in allowlist",
                            flush=True,
                        )
                        skipped_dep_items.append(
                            {
                                "package": meta.get("package", pkg),
                                "version": meta.get("version", ver),
                                "ref": meta.get("ref", f"bomtree#{pkg}:{ver}"),
                                "license": dep_lic,
                                "role": "dependency",
                                "input_hash": in_hash,
                            }
                        )
                    continue

                ok, msg = push_realisation(
                    bomtree_bin=bomtree_bin,
                    cache_url=push_cache_url,
                    store_dir=store_dir,
                    sign_key=sign_key,
                    builder_id=args.builder_id,
                    key_id=args.key_id,
                    in_hash=in_hash,
                )
                item_ref = meta.get("ref", f"bomtree#{pkg}:{ver}")
                if ok:
                    pushed_hashes.add(in_hash)
                    pushed_entry = {
                        "package": pkg,
                        "version": ver,
                        "ref": item_ref,
                        "license": dep_lic,
                        "role": "target" if in_hash == target_hash else "dependency",
                        "status": status,
                        "input_hash": in_hash,
                    }
                    if in_hash in node_build_ms:
                        pushed_entry["duration_ms"] = node_build_ms[in_hash]
                        pushed_entry["build_seconds"] = round(node_build_ms[in_hash] / 1000.0, 3)
                    pushed_items.append(pushed_entry)
                else:
                    failed_items.append(
                        {
                            "package": pkg,
                            "version": ver,
                            "ref": item_ref,
                            "input_hash": in_hash,
                            "stage": "push",
                            "error": msg,
                        }
                    )
                    emit_warning(f"Package cache push failed ({args.arch})", f"{item_ref}: {msg}")

            if target_status == "built" and target_hash in node_build_ms:
                actual_fmt = format_duration(node_build_ms[target_hash] / 1000.0, precise=True)
                if has_est:
                    print(
                        f"=== Built [{idx + 1}/{total_targets}] {target_ref} in {actual_fmt} "
                        f"(est {format_duration(float(target_est))}) ===",
                        flush=True,
                    )
                else:
                    print(
                        f"=== Built [{idx + 1}/{total_targets}] {target_ref} in {actual_fmt} ===",
                        flush=True,
                    )
            elif target_status in ("substituted", "cache_hit", "early_cutoff"):
                print(
                    f"=== Cached [{idx + 1}/{total_targets}] {target_ref} ({target_status}) ===",
                    flush=True,
                )

    all_skipped = [
        {
            "package": item["package"],
            "version": item["version"],
            "ref": item["ref"],
            "license": item["license"],
            "role": "target",
            "input_hash": item["new_input_hash"],
        }
        for item in skipped_targets
    ] + skipped_dep_items

    total_build_seconds = round(sum(bt["build_seconds"] for bt in recorded_build_times), 2)
    deferred_cap = int(plan.get("deferred_count", 0) or 0)
    lines = [
        f"### Postsubmit Binary Cache (`{args.arch}`)",
        "",
        f"- **Mode:** `{plan.get('mode', '')}`",
        f"- **Head:** `{head_sha[:12]}`",
    ]
    if plan.get("base_sha"):
        lines.append(f"- **Base:** `{plan['base_sha'][:12]}`")
    if plan.get("mode") == "backfill":
        lines.append(
            f"- **Age window:** min_age=`{plan.get('min_age') or 'none'}` "
            f"(commit `{plan['min_sha'][:12] if plan.get('min_sha') else 'none'}`), "
            f"max_age=`{plan.get('max_age') or 'none'}` "
            f"(commit `{plan['max_sha'][:12] if plan.get('max_sha') else 'none'}`)"
        )
    lines.extend(
        [
            f"- **Allowlist:** {len(allowlist)} licenses",
            f"- **Cache HEAD requests:** {plan.get('head_requests', 0)}",
            f"- **Total build time (compiled):** {format_duration(total_build_seconds)} ({len(recorded_build_times)} package(s))",
            f"- **Pushed:** {len(pushed_items)}",
            f"- **Already cached:** {len(already_cached_items)}",
            f"- **Deferred (cap):** {deferred_cap}",
            f"- **Deferred (time limit):** {len(deferred_time_items)}",
            f"- **Skipped (license not allowlisted):** {len(all_skipped)}",
            f"- **Failed:** {len(failed_items)}",
            "",
        ]
    )

    if pushed_items:
        lines.append("#### Pushed")
        lines.append("")
        lines.append("| Package | Ref | Role | Status | Build Time | License | Input Hash |")
        lines.append("| --- | --- | --- | --- | ---: | --- | --- |")
        for item in pushed_items:
            bt_str = format_duration(item.get("build_seconds"), precise=True)
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"{item['role']} | `{item['status']}` | {bt_str} | `{item['license']}` | `{short_hash(item['input_hash'])}` |"
            )
        lines.append("")

    if already_cached_items:
        lines.append("#### Already Cached")
        lines.append("")
        lines.append("| Package | Ref | Status | License | Input Hash |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in already_cached_items:
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"`{item['status']}` | `{item['license']}` | `{short_hash(item['input_hash'])}` |"
            )
        lines.append("")

    if deferred_time_items:
        lines.append("#### Deferred (time limit)")
        lines.append("")
        lines.append("| Package | Ref | License | Input Hash |")
        lines.append("| --- | --- | --- | --- |")
        for item in deferred_time_items:
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"`{item['license']}` | `{short_hash(item['new_input_hash'])}` |"
            )
        lines.append("")

    if all_skipped:
        lines.append("#### Skipped (license not in allowlist)")
        lines.append("")
        lines.append("| Package | Ref | Role | License | Input Hash |")
        lines.append("| --- | --- | --- | --- | --- |")
        for item in all_skipped:
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"{item['role']} | `{item['license'] or '<empty>'}` | `{short_hash(item['input_hash'])}` |"
            )
        lines.append("")

    if failed_items:
        lines.append("#### Failed")
        lines.append("")
        lines.append("| Package | Ref | Stage | Error |")
        lines.append("| --- | --- | --- | --- |")
        for item in failed_items:
            err_msg = re.sub(r"[\r\n]+", " ", item["error"]).replace("|", "\\|").strip()
            lines.append(
                f"| `{item['package']}:{item['version']}` | `{item['ref']}` | "
                f"`{item['stage']}` | {err_msg} |"
            )
        lines.append("")

    append_summary(args.summary, lines)

    out_json = getattr(args, "out_json", "") or ""
    if out_json:
        out_payload = {
            "arch": args.arch,
            "head_sha": head_sha,
            "pushed": pushed_items,
            "already_cached": already_cached_items,
            "failed": failed_items,
            "deferred_time": [
                {
                    "package": item["package"],
                    "version": item["version"],
                    "ref": item["ref"],
                    "license": item["license"],
                    "input_hash": item["new_input_hash"],
                }
                for item in deferred_time_items
            ],
            "skipped": all_skipped,
            "build_times": recorded_build_times,
            "total_build_seconds": total_build_seconds,
        }
        Path(out_json).parent.mkdir(parents=True, exist_ok=True)
        Path(out_json).write_text(json.dumps(out_payload, indent=2) + "\n", encoding="utf-8")

    print(
        f"[{args.arch}] done: pushed={len(pushed_items)} already_cached={len(already_cached_items)} "
        f"deferred_cap={deferred_cap} deferred_time={len(deferred_time_items)} "
        f"skipped={len(all_skipped)} failed={len(failed_items)} "
        f"build_time={format_duration(total_build_seconds)}"
    )
    if failed_items and getattr(args, "continue_on_error", False):
        refs = [item["ref"] for item in failed_items]
        if len(refs) > 10:
            failed_summary = ", ".join(refs[:10]) + f", ... (+{len(refs) - 10} more)"
        else:
            failed_summary = ", ".join(refs)
        emit_warning(
            f"Postsubmit cache finished with {len(failed_items)} failure(s) ({args.arch})",
            f"Continuing despite package failures: {failed_summary}",
        )
        return 0
    return 1 if failed_items else 0


def normalize_input_hash(raw: str) -> str:
    h = (raw or "").strip()
    if not h:
        return ""
    if ":" in h:
        return h
    return f"sha256:{h}"


def load_hash_set(path: str | None) -> set[str]:
    if not path:
        return set()
    p = Path(path)
    if not p.is_file():
        return set()
    result: set[str] = set()
    for raw in p.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        result.add(normalize_input_hash(line))
    return result


def compute_wave(
    head_nodes: dict[str, dict],
    allowset: set[str] | frozenset[str],
    cached_hashes: set[str],
    excluded_failed_hashes: set[str],
    candidate_hashes: set[str] | None = None,
) -> dict:
    """Compute ready, blocked, cached, and failed-excluded allowlisted binary targets.

    Walks ``build_deps | runtime_deps`` through non-allowlisted (or out-of-scope) binary
    nodes (ignoring ``kind == "source"`` nodes and guarding cycles) so a package waits
    for any reachable uncached in-scope allowlisted binary dependency before being scheduled.
    """
    license_by_input_hash: dict[str, dict] = {}
    deps_by_hash: dict[str, set[str]] = {}
    item_by_hash: dict[str, dict] = {}

    # Index binary nodes by input_hash.
    node_hash_by_id: dict[str, str] = {}
    for nid, n in head_nodes.items():
        if n.get("kind") not in BUILDABLE_KINDS:
            continue
        in_hash = normalize_input_hash(n.get("input_hash", ""))
        if not in_hash:
            continue
        node_hash_by_id[nid] = in_hash
        lic = (n.get("license") or "").strip()
        ref = format_ref(n)
        if in_hash not in license_by_input_hash:
            license_by_input_hash[in_hash] = {
                "license": lic,
                "package": n.get("package", ""),
                "version": n.get("version", ""),
                "ref": ref,
                "features": node_enabled_features(n),
            }
        deps_by_hash.setdefault(in_hash, set())
        candidate_item = {
            "node_id": nid,
            "ref": ref,
            "package": n.get("package", ""),
            "version": n.get("version", ""),
            "license": lic,
            "features": node_enabled_features(n),
            "old_input_hash": "",
            "new_input_hash": in_hash,
        }
        if n.get("overrides"):
            candidate_item["overrides"] = [dict(o) for o in n["overrides"]]
        if n.get("profile"):
            candidate_item["profile"] = n["profile"]
        prev = item_by_hash.get(in_hash)
        if prev is None or (
            bool(candidate_item.get("overrides")),
            candidate_item["package"],
            candidate_item["version"],
            candidate_item["ref"],
        ) < (
            bool(prev.get("overrides")),
            prev["package"],
            prev["version"],
            prev["ref"],
        ):
            item_by_hash[in_hash] = candidate_item

    for nid, n in head_nodes.items():
        in_hash = node_hash_by_id.get(nid)
        if not in_hash:
            continue
        for dep_id in set(n.get("build_deps") or []) | set(n.get("runtime_deps") or []):
            dep_hash = node_hash_by_id.get(dep_id)
            if dep_hash and dep_hash != in_hash:
                deps_by_hash[in_hash].add(dep_hash)

    all_allowed_hashes = {
        h
        for h, meta in license_by_input_hash.items()
        if is_license_allowed(meta.get("license") or "", allowset)
    }
    if candidate_hashes is None:
        universe = set(license_by_input_hash.keys())
    else:
        universe = {
            normalize_input_hash(h) for h in candidate_hashes if h
        } & set(license_by_input_hash.keys())
    scoped_hashes = universe & all_allowed_hashes
    norm_cached = {normalize_input_hash(h) for h in cached_hashes} & scoped_hashes
    norm_failed = {normalize_input_hash(h) for h in excluded_failed_hashes} & scoped_hashes

    def reachable_blockers(start_hash: str) -> tuple[set[str], set[str]]:
        """Return (uncached_scoped_blockers, unallowlisted_deps_seen)."""
        blockers: set[str] = set()
        unallowlisted_seen: set[str] = set()
        visited: set[str] = {start_hash}
        stack = list(deps_by_hash.get(start_hash, ()))
        while stack:
            dep_hash = stack.pop()
            if dep_hash in visited:
                continue
            visited.add(dep_hash)
            if dep_hash in scoped_hashes:
                if dep_hash not in norm_cached:
                    blockers.add(dep_hash)
                # Cached in-scope deps are satisfied and do not need deeper traversal.
                continue
            # Non-allowlisted or out-of-scope binary dep: traverse through it so
            # reachable in-scope allowlisted deps behind it still wait.
            if dep_hash not in all_allowed_hashes:
                unallowlisted_seen.add(dep_hash)
            stack.extend(deps_by_hash.get(dep_hash, ()))
        return blockers, unallowlisted_seen

    ready_items: list[dict] = []
    ready_unallowlisted: dict[str, list[str]] = {}
    blocked_items: list[dict] = []
    blocked_by_failed_items: list[dict] = []
    cached_items: list[dict] = []
    failed_items: list[dict] = []
    skipped_items: list[dict] = []

    for h in sorted(universe):
        item = item_by_hash[h]
        if h not in all_allowed_hashes:
            skipped_items.append(item)
            continue
        if h in norm_cached:
            cached_items.append(item)
            continue
        if h in norm_failed:
            failed_items.append(item)
            continue
        blockers, unallowlisted_seen = reachable_blockers(h)
        if not blockers:
            ready_items.append(item)
            ready_unallowlisted[h] = sorted(unallowlisted_seen)
        else:
            blocked_entry = dict(item)
            blocked_entry["blocked_by"] = sorted(blockers)
            blocked_entry["blocked_by_failed"] = bool(blockers & norm_failed)
            blocked_items.append(blocked_entry)
            if blocked_entry["blocked_by_failed"]:
                blocked_by_failed_items.append(blocked_entry)

    key_fn = lambda x: (x["package"], x["version"], x["ref"])
    ready_items.sort(key=key_fn)
    blocked_items.sort(key=key_fn)
    blocked_by_failed_items.sort(key=key_fn)
    cached_items.sort(key=key_fn)
    failed_items.sort(key=key_fn)
    skipped_items.sort(key=key_fn)

    return {
        "total_allowed": len(scoped_hashes),
        "cached": cached_items,
        "failed": failed_items,
        "ready": ready_items,
        "ready_unallowlisted": ready_unallowlisted,
        "blocked": blocked_items,
        "blocked_by_failed": blocked_by_failed_items,
        "skipped": skipped_items,
        "remaining_count": len(scoped_hashes) - len(cached_items),
        "license_by_input_hash": license_by_input_hash,
    }


def pack_shards(
    ready_items: list[dict],
    max_shards: int,
    unallowlisted_by_hash: dict[str, list[str]] | None = None,
    *,
    build_times: dict[str, dict] | None = None,
    min_shard_seconds: float = 0.0,
    default_build_seconds: float = DEFAULT_BUILD_SECONDS,
    license_by_input_hash: dict[str, dict] | None = None,
) -> list[list[dict]]:
    """Deterministically pack ready items into at most max_shards balanced shards.

    When ``build_times is None`` and ``min_shard_seconds <= 0``, preserves legacy
    equal-count chunking sorted by shared unallowlisted dependency signature.

    Otherwise uses Longest Processing Time (LPT) greedy bin packing with a
    ``min_shard_seconds`` target floor per shard, unallowlisted-dep affinity,
    shortest-first ordering within each shard, and heaviest shard first.
    """
    if not ready_items:
        return []
    dep_map = unallowlisted_by_hash or {}

    if build_times is None and min_shard_seconds <= 0:
        if max_shards <= 0 or len(ready_items) <= max_shards:
            ordered = sorted(ready_items, key=lambda x: (x["package"], x["version"], x["ref"]))
            return [[item] for item in ordered]

        ordered = sorted(
            ready_items,
            key=lambda x: (
                tuple(dep_map.get(x["new_input_hash"], ())),
                x["package"],
                x["version"],
                x["ref"],
            ),
        )
        shard_count = max_shards
        base_size, rem = divmod(len(ordered), shard_count)
        shards: list[list[dict]] = []
        idx = 0
        for s in range(shard_count):
            size = base_size + (1 if s < rem else 0)
            shards.append(ordered[idx : idx + size])
            idx += size
        return shards

    bt_entries = build_times or {}
    lic_map = license_by_input_hash or {}

    def item_est_seconds(item: dict) -> float:
        raw_est = item.get("est_seconds")
        if isinstance(raw_est, (int, float)) and raw_est > 0:
            return float(raw_est)
        est, _ = lookup_build_time(
            item.get("package", ""),
            item.get("features") if isinstance(item.get("features"), list) else None,
            bt_entries,
            default_build_seconds,
        )
        return est

    dep_cost_cache: dict[str, float] = {}

    def unallowlisted_dep_cost(dep_hash: str) -> float:
        if dep_hash in dep_cost_cache:
            return dep_cost_cache[dep_hash]
        meta = lic_map.get(dep_hash)
        if isinstance(meta, dict) and meta.get("package"):
            est, _ = lookup_build_time(
                meta.get("package", ""),
                meta.get("features") if isinstance(meta.get("features"), list) else None,
                bt_entries,
                default_build_seconds,
            )
        else:
            est = float(default_build_seconds)
        dep_cost_cache[dep_hash] = est
        return est

    est_by_id: dict[int, float] = {id(it): item_est_seconds(it) for it in ready_items}
    item_ests = [est_by_id[id(it)] for it in ready_items]

    if min_shard_seconds > 0:
        effective_total = sum(min(est, min_shard_seconds) for est in item_ests)
        target_shards = max(1, int(effective_total // min_shard_seconds))
    else:
        target_shards = len(ready_items)

    shard_count = min(len(ready_items), target_shards)
    if max_shards > 0:
        shard_count = min(shard_count, max_shards)
    shard_count = max(1, shard_count)

    ordered = sorted(
        ready_items,
        key=lambda x: (-est_by_id[id(x)], x["package"], x["version"], x["ref"]),
    )
    shard_items: list[list[dict]] = [[] for _ in range(shard_count)]
    shard_loads: list[float] = [0.0] * shard_count
    shard_unallowlisted: list[set[str]] = [set() for _ in range(shard_count)]

    for item in ordered:
        est = est_by_id[id(item)]
        u_deps = dep_map.get(item.get("new_input_hash", ""), ())
        best_shard = 0
        best_key: tuple[float, int, int] | None = None
        best_new_load = 0.0
        for s in range(shard_count):
            added_dep_cost = sum(
                unallowlisted_dep_cost(u) for u in u_deps if u not in shard_unallowlisted[s]
            )
            projected = shard_loads[s] + est + added_dep_cost
            cand_key = (projected, len(shard_items[s]), s)
            if best_key is None or cand_key < best_key:
                best_key = cand_key
                best_shard = s
                best_new_load = projected
        shard_items[best_shard].append(item)
        shard_loads[best_shard] = best_new_load
        shard_unallowlisted[best_shard].update(u_deps)

    packed: list[tuple[float, list[dict]]] = []
    for s in range(shard_count):
        items = shard_items[s]
        if not items:
            continue
        items.sort(key=lambda x: (est_by_id[id(x)], x["package"], x["version"], x["ref"]))
        packed.append((shard_loads[s], items))

    packed.sort(
        key=lambda pair: (
            -pair[0],
            pair[1][0]["package"],
            pair[1][0]["version"],
            pair[1][0]["ref"],
        )
    )
    return [items for _, items in packed]


def _emit_empty_wave_plan(
    args: argparse.Namespace,
    mode: str,
    head_sha: str,
    allowlist: list[str],
    base_sha: str = "",
    min_sha: str = "",
    max_sha: str = "",
    min_age_raw: str = "",
    max_age_raw: str = "",
    reason: str = "",
) -> int:
    report = {
        "mode": mode,
        "round": int(args.round),
        "arch": args.arch,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "allowlist": allowlist,
        "head_requests": 0,
        "probe_error_count": 0,
        "total_allowed": 0,
        "cached_count": 0,
        "failed_excluded_count": 0,
        "ready_count": 0,
        "blocked_count": 0,
        "blocked_by_failed_count": 0,
        "skipped_count": 0,
        "deferred_cap_count": 0,
        "remaining_count": 0,
        "shard_count": 0,
        "est_total_seconds": 0.0,
        "known_build_times_count": 0,
        "min_shard_minutes": float(getattr(args, "min_shard_minutes", DEFAULT_MIN_SHARD_MINUTES) or 0.0),
        "shards": [],
        "ready": [],
        "blocked": [],
        "failed_excluded": [],
        "target_hashes": [],
        "license_by_input_hash": {},
    }
    if mode == "backfill":
        report["min_sha"] = min_sha
        report["max_sha"] = max_sha
        report["min_age"] = min_age_raw
        report["max_age"] = max_age_raw
    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.out_matrix:
        Path(args.out_matrix).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_matrix).write_text("[]\n", encoding="utf-8")
    if args.shard_dir:
        Path(args.shard_dir).mkdir(parents=True, exist_ok=True)
    lines = [
        f"#### Wave Plan — Round {args.round} (`{args.arch}`)",
        "",
        f"- **Mode:** `{mode}`",
        f"- **Head:** `{head_sha[:12]}`",
    ]
    if base_sha:
        lines.append(f"- **Base:** `{base_sha[:12]}`")
    if mode == "backfill":
        lines.append(
            f"- **Age window:** min_age=`{min_age_raw or 'none'}` "
            f"(commit `{min_sha[:12] if min_sha else 'none'}`), "
            f"max_age=`{max_age_raw or 'none'}` "
            f"(commit `{max_sha[:12] if max_sha else 'none'}`)"
        )
    lines.extend(
        [
            "- **Allowlisted binaries:** 0",
            "- **Ready this round:** 0 across **0** shard(s)",
            "- **Remaining uncached allowlisted:** 0",
        ]
    )
    if reason:
        lines.append(f"- **Note:** {reason}")
    lines.append("")
    append_summary(args.summary, lines)
    print(
        f"[{args.arch}] wave round={args.round} mode={mode} head={head_sha[:12]} "
        f"allowed=0 cached=0 ready=0 shards=0 blocked=0 failed_excl=0 remaining=0 "
        f"head_requests=0 probe_errors=0"
    )
    return 0


def cmd_plan_wave(args: argparse.Namespace) -> int:
    repo = os.path.abspath(args.repo)
    bomtree_bin = os.path.abspath(args.bomtree)
    store_dir = os.path.abspath(args.store)
    allowlist = load_allowlist(Path(args.allowlist))
    allowset = set(allowlist)

    if args.max_shards < 0:
        sys.stderr.write("error: --max-shards must be >= 0\n")
        return 1
    max_packages = int(getattr(args, "max_packages", 0) or 0)
    if max_packages < 0:
        sys.stderr.write("error: --max-packages must be >= 0\n")
        return 1

    head_sha = resolve_commit(repo, args.head)
    excluded_failed = load_hash_set(args.exclude_hashes)

    mode = getattr(args, "mode", "all") or "all"
    packages_raw = (getattr(args, "packages", "") or "").strip()
    if mode == "explicit" and packages_raw.lower() == "all":
        mode = "all"

    target_hashes_path = (getattr(args, "target_hashes", "") or "").strip()
    use_pinned_targets = bool(target_hashes_path) and Path(target_hashes_path).is_file()

    base_sha = ""
    min_sha = ""
    max_sha = ""
    min_age_raw = (getattr(args, "min_age", "") or "").strip()
    max_age_raw = (getattr(args, "max_age", "") or "").strip()
    min_age_td = None
    max_age_td = None
    explicit_refs: list[str] = []

    if use_pinned_targets:
        pinned_targets = load_hash_set(target_hashes_path)
        if not pinned_targets:
            return _emit_empty_wave_plan(
                args,
                mode=mode,
                head_sha=head_sha,
                allowlist=allowlist,
                reason="Pinned target set is empty; skipping eval and HEAD probes.",
            )
    else:
        if mode == "diff":
            if not getattr(args, "base", ""):
                sys.stderr.write("error: --base is required in diff mode\n")
                return 1
            base_sha = resolve_commit(repo, args.base)
        elif mode == "backfill":
            min_age_td = parse_duration(min_age_raw)
            max_age_td = parse_duration(max_age_raw)
            now_utc = parse_now_utc(getattr(args, "now", ""))
            if min_age_td is not None:
                min_sha = find_commit_before(repo, head_sha, now_utc - min_age_td)
                if not min_sha:
                    return _emit_empty_wave_plan(
                        args,
                        mode=mode,
                        head_sha=head_sha,
                        allowlist=allowlist,
                        min_sha=min_sha,
                        max_sha=max_sha,
                        min_age_raw=min_age_raw if min_age_td is not None else "",
                        max_age_raw=max_age_raw if max_age_td is not None else "",
                        reason=f"No commit older than min_age={min_age_raw}; skipping eval and HEAD probes.",
                    )
            else:
                min_sha = head_sha
            if max_age_td is not None:
                max_sha = find_commit_before(repo, head_sha, now_utc - max_age_td)
                if max_sha and max_sha == min_sha:
                    return _emit_empty_wave_plan(
                        args,
                        mode=mode,
                        head_sha=head_sha,
                        allowlist=allowlist,
                        min_sha=min_sha,
                        max_sha=max_sha,
                        min_age_raw=min_age_raw if min_age_td is not None else "",
                        max_age_raw=max_age_raw if max_age_td is not None else "",
                        reason="Empty backfill age window; skipping eval and HEAD probes.",
                    )
        elif mode == "explicit":
            explicit_refs = parse_package_list(packages_raw)
            if not explicit_refs:
                sys.stderr.write("error: --packages must be non-empty in explicit mode\n")
                return 1

    candidate_hashes: set[str] | None = None
    with tempfile.TemporaryDirectory(prefix="bomtree-wave-eval-") as tmp:
        tmp_path = Path(tmp)
        mirror_dir = tmp_path / "mirror.git"
        commits: list[tuple[str, str]] = [(head_sha, "wave-head")]
        seen_shas = {head_sha}
        if not use_pinned_targets:
            if mode == "diff" and base_sha not in seen_shas:
                commits.append((base_sha, "wave-base"))
                seen_shas.add(base_sha)
            if mode == "backfill":
                if min_sha and min_sha not in seen_shas:
                    commits.append((min_sha, "wave-min"))
                    seen_shas.add(min_sha)
                if max_sha and max_sha not in seen_shas:
                    commits.append((max_sha, "wave-max"))
                    seen_shas.add(max_sha)

        resolved = populate_mirror(repo, mirror_dir, commits)
        mirror_url = "file://" + mirror_dir.as_posix()

        profiles_path = getattr(args, "profiles", "")
        if use_pinned_targets:
            if mode == "explicit" and packages_raw:
                eval_refs = parse_package_list(packages_raw)
                _, head_nodes = eval_graph(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path / "head.bt",
                    eval_refs,
                    f"wave-r{args.round}",
                )
            else:
                eval_refs = discover_refs(repo, head_sha)
                _, head_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    head_sha,
                    mirror_url,
                    resolved[head_sha],
                    tmp_path,
                    eval_refs,
                    f"wave-r{args.round}",
                    profiles_path=profiles_path,
                )
            candidate_hashes = set(pinned_targets)
        elif mode == "diff":
            base_refs = discover_refs(repo, base_sha)
            head_refs = discover_refs(repo, head_sha)
            _, base_nodes = eval_graph_with_profiles(
                bomtree_bin,
                store_dir,
                args.arch,
                repo,
                base_sha,
                mirror_url,
                resolved[base_sha],
                tmp_path,
                base_refs,
                f"wave-r{args.round}-base",
                profiles_path=profiles_path,
            )
            _, head_nodes = eval_graph_with_profiles(
                bomtree_bin,
                store_dir,
                args.arch,
                repo,
                head_sha,
                mirror_url,
                resolved[head_sha],
                tmp_path,
                head_refs,
                f"wave-r{args.round}-head",
                profiles_path=profiles_path,
            )
            base_hashes = {
                normalize_input_hash(n.get("input_hash", ""))
                for n in base_nodes.values()
                if n.get("kind") in BUILDABLE_KINDS and n.get("input_hash")
            }
            candidate_hashes = {
                normalize_input_hash(n.get("input_hash", ""))
                for n in head_nodes.values()
                if n.get("kind") in BUILDABLE_KINDS
                and n.get("input_hash")
                and normalize_input_hash(n["input_hash"]) not in base_hashes
            }
        elif mode == "backfill":
            head_refs = discover_refs(repo, head_sha)
            _, head_nodes = eval_graph_with_profiles(
                bomtree_bin,
                store_dir,
                args.arch,
                repo,
                head_sha,
                mirror_url,
                resolved[head_sha],
                tmp_path,
                head_refs,
                f"wave-r{args.round}-head",
                profiles_path=profiles_path,
            )
            if min_sha == head_sha:
                min_nodes = head_nodes
            else:
                min_refs = discover_refs(repo, min_sha)
                _, min_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    min_sha,
                    mirror_url,
                    resolved[min_sha],
                    tmp_path,
                    min_refs,
                    f"wave-r{args.round}-min",
                    profiles_path=profiles_path,
                )
            min_hashes = {
                normalize_input_hash(n.get("input_hash", ""))
                for n in min_nodes.values()
                if n.get("kind") in BUILDABLE_KINDS and n.get("input_hash")
            }
            max_hashes: set[str] = set()
            if max_sha:
                max_refs = discover_refs(repo, max_sha)
                _, max_nodes = eval_graph_with_profiles(
                    bomtree_bin,
                    store_dir,
                    args.arch,
                    repo,
                    max_sha,
                    mirror_url,
                    resolved[max_sha],
                    tmp_path,
                    max_refs,
                    f"wave-r{args.round}-max",
                    profiles_path=profiles_path,
                )
                max_hashes = {
                    normalize_input_hash(n.get("input_hash", ""))
                    for n in max_nodes.values()
                    if n.get("kind") in BUILDABLE_KINDS and n.get("input_hash")
                }
            candidate_hashes = {
                normalize_input_hash(n.get("input_hash", ""))
                for n in head_nodes.values()
                if n.get("kind") in BUILDABLE_KINDS
                and n.get("input_hash")
                and normalize_input_hash(n["input_hash"]) in min_hashes
                and normalize_input_hash(n["input_hash"]) not in max_hashes
            }
        elif mode == "explicit":
            roots, head_nodes = eval_graph(
                bomtree_bin,
                store_dir,
                args.arch,
                mirror_url,
                resolved[head_sha],
                tmp_path / "head.bt",
                explicit_refs,
                f"wave-r{args.round}",
            )
            candidate_hashes = set()
            for nid in roots:
                n = head_nodes.get(nid)
                if n and n.get("kind") in BUILDABLE_KINDS and n.get("input_hash"):
                    candidate_hashes.add(normalize_input_hash(n["input_hash"]))
        else:
            head_refs = discover_refs(repo, head_sha)
            _, head_nodes = eval_graph_with_profiles(
                bomtree_bin,
                store_dir,
                args.arch,
                repo,
                head_sha,
                mirror_url,
                resolved[head_sha],
                tmp_path,
                head_refs,
                f"wave-r{args.round}",
                profiles_path=profiles_path,
            )
            candidate_hashes = None

    allowed_probe_hashes: set[str] = set()
    for n in head_nodes.values():
        if n.get("kind") not in BUILDABLE_KINDS:
            continue
        in_hash = normalize_input_hash(n.get("input_hash", ""))
        if not in_hash:
            continue
        if candidate_hashes is not None and in_hash not in candidate_hashes:
            continue
        if is_license_allowed((n.get("license") or "").strip(), allowset):
            allowed_probe_hashes.add(in_hash)

    check_cache_url = (args.check_cache or "").strip()
    cached_hashes: set[str] = set()
    probe_errors: list[tuple[str, str]] = []
    if check_cache_url:
        cached_hashes, probe_errors = probe_cache_hashes(
            check_cache_url,
            allowed_probe_hashes,
            workers=int(args.cache_workers or 24),
        )
        for h, err in probe_errors[:20]:
            sys.stderr.write(
                f"warning: cache HEAD probe failed for {short_hash(h)}: {err}; treating as uncached\n"
            )
        if len(probe_errors) > 20:
            sys.stderr.write(
                f"warning: {len(probe_errors) - 20} additional cache HEAD probe failures omitted\n"
            )

    deferred_cap_count = 0
    if not use_pinned_targets and max_packages > 0:
        uncached_allowed = allowed_probe_hashes - cached_hashes
        if len(uncached_allowed) > max_packages:
            item_by_hash: dict[str, dict] = {}
            for nid, n in head_nodes.items():
                if n.get("kind") not in BUILDABLE_KINDS:
                    continue
                in_hash = normalize_input_hash(n.get("input_hash", ""))
                if in_hash not in uncached_allowed:
                    continue
                ref = format_ref(n)
                cand = {
                    "node_id": nid,
                    "ref": ref,
                    "package": n.get("package", ""),
                    "version": n.get("version", ""),
                    "license": (n.get("license") or "").strip(),
                    "features": node_enabled_features(n),
                    "old_input_hash": "",
                    "new_input_hash": in_hash,
                }
                prev = item_by_hash.get(in_hash)
                if prev is None or (cand["package"], cand["version"], cand["ref"]) < (
                    prev["package"],
                    prev["version"],
                    prev["ref"],
                ):
                    item_by_hash[in_hash] = cand
            ordered_uncached = topo_sort_allowed(head_nodes, list(item_by_hash.values()))
            selected_uncached = {
                it["new_input_hash"] for it in ordered_uncached[:max_packages]
            }
            deferred_cap_count = len(uncached_allowed) - len(selected_uncached)
            non_allowlisted_candidates = (
                candidate_hashes - allowed_probe_hashes
                if candidate_hashes is not None
                else set()
            )
            candidate_hashes = (
                (allowed_probe_hashes & cached_hashes)
                | selected_uncached
                | non_allowlisted_candidates
            )

    wave = compute_wave(
        head_nodes,
        allowset,
        cached_hashes,
        excluded_failed,
        candidate_hashes=candidate_hashes,
    )
    build_times_entries = load_build_times(getattr(args, "build_times", ""))
    min_shard_minutes = max(
        0.0, float(getattr(args, "min_shard_minutes", DEFAULT_MIN_SHARD_MINUTES) or 0.0)
    )
    default_build_seconds = max(
        1.0, float(getattr(args, "default_build_seconds", DEFAULT_BUILD_SECONDS) or DEFAULT_BUILD_SECONDS)
    )
    known_build_times_count = 0
    for item in wave["ready"]:
        est_s, est_src = lookup_build_time(
            item.get("package", ""),
            item.get("features") if isinstance(item.get("features"), list) else None,
            build_times_entries,
            default_build_seconds,
        )
        item["est_seconds"] = round(est_s, 2)
        item["est_source"] = est_src
        if est_src != "default":
            known_build_times_count += 1
    est_total_seconds = round(sum(float(it["est_seconds"]) for it in wave["ready"]), 1)

    shards = pack_shards(
        wave["ready"],
        int(args.max_shards),
        wave["ready_unallowlisted"],
        build_times=build_times_entries,
        min_shard_seconds=min_shard_minutes * 60.0,
        default_build_seconds=default_build_seconds,
        license_by_input_hash=wave["license_by_input_hash"],
    )

    persisted_target_hashes: list[str] | None = None
    if use_pinned_targets or mode != "all" or max_packages > 0:
        persisted_target_hashes = sorted(
            {
                item["new_input_hash"]
                for item in (wave["cached"] + wave["ready"] + wave["blocked"] + wave["failed"])
            }
        )

    shard_dir = Path(args.shard_dir) if args.shard_dir else None
    matrix_entries: list[dict] = []
    shard_summaries: list[tuple[str, int, float, str]] = []
    if shard_dir is not None:
        shard_dir.mkdir(parents=True, exist_ok=True)
    for idx, items in enumerate(shards):
        shard_id = f"{idx:02d}"
        shard_est = round(sum(float(it.get("est_seconds", 0.0)) for it in items), 1)
        top_pkgs = sorted(
            items,
            key=lambda it: (-float(it.get("est_seconds", 0.0)), it.get("package", "")),
        )[:3]
        top_desc = ", ".join(
            f"{it['package']} {format_duration(float(it.get('est_seconds', 0.0)))}"
            for it in top_pkgs
        )
        if len(items) > 3:
            top_desc += f", +{len(items) - 3} more"
        shard_summaries.append((shard_id, len(items), shard_est, top_desc))
        matrix_entries.append({"shard": shard_id, "count": len(items), "est_seconds": shard_est})
        if shard_dir is not None:
            shard_plan = {
                "mode": "wave",
                "round": int(args.round),
                "shard": shard_id,
                "arch": args.arch,
                "base_sha": base_sha,
                "head_sha": head_sha,
                "max_packages": 0,
                "head_requests": 0,
                "already_cached_count": 0,
                "already_cached": [],
                "deferred_count": 0,
                "est_seconds": shard_est,
                "allowlist": allowlist,
                "allowed_count": len(items),
                "skipped_count": 0,
                "allowed": items,
                "skipped": [],
                "license_by_input_hash": wave["license_by_input_hash"],
            }
            (shard_dir / f"shard-{shard_id}.json").write_text(
                json.dumps(shard_plan, indent=2) + "\n", encoding="utf-8"
            )

    report = {
        "mode": mode,
        "round": int(args.round),
        "arch": args.arch,
        "base_sha": base_sha,
        "head_sha": head_sha,
        "allowlist": allowlist,
        "head_requests": len(allowed_probe_hashes) if check_cache_url else 0,
        "probe_error_count": len(probe_errors),
        "total_allowed": wave["total_allowed"],
        "cached_count": len(wave["cached"]),
        "failed_excluded_count": len(wave["failed"]),
        "ready_count": len(wave["ready"]),
        "blocked_count": len(wave["blocked"]),
        "blocked_by_failed_count": len(wave["blocked_by_failed"]),
        "skipped_count": len(wave["skipped"]),
        "deferred_cap_count": deferred_cap_count,
        "remaining_count": wave["remaining_count"],
        "shard_count": len(shards),
        "est_total_seconds": est_total_seconds,
        "known_build_times_count": known_build_times_count,
        "min_shard_minutes": min_shard_minutes,
        "shards": matrix_entries,
        "ready": wave["ready"],
        "blocked": wave["blocked"],
        "failed_excluded": wave["failed"],
        "license_by_input_hash": wave["license_by_input_hash"],
    }
    if persisted_target_hashes is not None:
        report["target_hashes"] = persisted_target_hashes
    if mode == "backfill":
        report["min_sha"] = min_sha
        report["max_sha"] = max_sha
        report["min_age"] = min_age_raw if min_age_td is not None else ""
        report["max_age"] = max_age_raw if max_age_td is not None else ""

    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.out_matrix:
        Path(args.out_matrix).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_matrix).write_text(json.dumps(matrix_entries) + "\n", encoding="utf-8")

    lines = [
        f"#### Wave Plan — Round {args.round} (`{args.arch}`)",
        "",
    ]
    if mode != "all":
        lines.append(f"- **Mode:** `{mode}`")
    lines.append(f"- **Head:** `{head_sha[:12]}`")
    if base_sha:
        lines.append(f"- **Base:** `{base_sha[:12]}`")
    lines.extend(
        [
            f"- **Allowlisted binaries:** {wave['total_allowed']}",
            f"- **Already cached:** {len(wave['cached'])}",
            f"- **Ready this round:** {len(wave['ready'])} across **{len(shards)}** shard(s)",
            f"- **Estimated compile time:** {format_duration(est_total_seconds)} "
            f"(known timings: {known_build_times_count}/{len(wave['ready'])}, "
            f"fallback: {int(round(default_build_seconds))}s, min shard: {min_shard_minutes:g}m)",
            f"- **Blocked by uncached deps:** {len(wave['blocked'])} (of which {len(wave['blocked_by_failed'])} blocked by previously failed)",
            f"- **Previously failed (skipped):** {len(wave['failed'])}",
            f"- **Non-allowlisted skipped:** {len(wave['skipped'])}",
        ]
    )
    if deferred_cap_count > 0:
        lines.append(f"- **Deferred (cap):** {deferred_cap_count}")
    lines.extend(
        [
            f"- **Remaining uncached allowlisted:** {wave['remaining_count']}",
            f"- **Cache HEAD requests:** {report['head_requests']} (errors: {len(probe_errors)})",
            "",
        ]
    )
    if shard_summaries:
        lines.extend(
            [
                "| Shard | Packages | Est. Build Time | Slowest Packages |",
                "| --- | ---: | ---: | --- |",
            ]
        )
        for shard_id, count, shard_est, top_desc in shard_summaries:
            lines.append(
                f"| `{shard_id}` | {count} | {format_duration(shard_est)} | {top_desc} |"
            )
        lines.append("")
    append_summary(args.summary, lines)

    print(
        f"[{args.arch}] wave round={args.round} mode={mode} head={head_sha[:12]} "
        f"allowed={wave['total_allowed']} cached={len(wave['cached'])} "
        f"ready={len(wave['ready'])} shards={len(shards)} "
        f"est={format_duration(est_total_seconds)} "
        f"known_timings={known_build_times_count}/{len(wave['ready'])} "
        f"blocked={len(wave['blocked'])} failed_excl={len(wave['failed'])} "
        f"deferred_cap={deferred_cap_count} remaining={wave['remaining_count']} "
        f"head_requests={report['head_requests']} probe_errors={len(probe_errors)}"
    )
    for shard_id, count, shard_est, top_desc in shard_summaries:
        print(f"  shard {shard_id}: {count} pkg(s), est={format_duration(shard_est)} ({top_desc})")
    return 0


def cmd_merge_round_state(args: argparse.Namespace) -> int:
    """Merge round wave plans, shard results, and sign-and-push outputs into next-round state."""
    if args.prev_state and Path(args.prev_state).is_file():
        state = json.loads(Path(args.prev_state).read_text(encoding="utf-8"))
    else:
        state = {"failed_hashes": {}, "failed_details": {}, "history": []}

    failed_by_arch: dict[str, set[str]] = {
        arch: {normalize_input_hash(h) for h in hashes}
        for arch, hashes in (state.get("failed_hashes") or {}).items()
    }
    failed_details_by_arch: dict[str, dict[str, dict]] = {}
    for arch, details in (state.get("failed_details") or {}).items():
        if not isinstance(details, dict):
            continue
        arch_map: dict[str, dict] = {}
        for raw_hash, entry in details.items():
            norm_hash = normalize_input_hash(raw_hash)
            if norm_hash and isinstance(entry, dict):
                arch_map[norm_hash] = dict(entry)
        failed_details_by_arch[arch] = arch_map

    target_hashes_by_arch: dict[str, list[str]] = {}
    for arch, hashes in (state.get("target_hashes") or {}).items():
        if isinstance(hashes, list):
            target_hashes_by_arch[arch] = sorted(
                {normalize_input_hash(h) for h in hashes if h}
            )

    arches = [a.strip() for a in args.arches.split(",") if a.strip()]
    plan_dir = Path(args.plan_dir)
    results_dir = Path(args.results_dir) if args.results_dir else None
    sign_dir = Path(args.sign_dir) if args.sign_dir else None
    build_times_dir = Path(args.build_times_dir) if getattr(args, "build_times_dir", "") else None

    round_num = int(args.round)
    round_entry: dict[str, dict] = {}
    build_times_updated: dict[str, int] = {}
    all_slowest: list[dict] = []
    total_newly_pushed = 0
    total_deferred_time = 0
    total_remaining = 0

    for arch in arches:
        failed_set = failed_by_arch.setdefault(arch, set())
        failed_details = failed_details_by_arch.setdefault(arch, {})
        plan_path = plan_dir / f"plan-wave-{arch}.json"
        plan = json.loads(plan_path.read_text(encoding="utf-8")) if plan_path.is_file() else {}

        if "target_hashes" in plan and plan["target_hashes"] is not None:
            target_hashes_by_arch[arch] = sorted(
                {normalize_input_hash(h) for h in plan["target_hashes"] if h}
            )

        shard_failed = 0
        shard_deferred_time = 0
        round_samples: list[dict] = []
        seen_sample_hashes: set[str] = set()
        shard_re = re.compile(rf"^result-{re.escape(arch)}-(.+)\.json$")
        if results_dir and results_dir.is_dir():
            for res_file in sorted(results_dir.rglob(f"result-{arch}-*.json")):
                m = shard_re.match(res_file.name)
                shard_id = m.group(1) if m else ""
                res = json.loads(res_file.read_text(encoding="utf-8"))
                for item in res.get("failed") or []:
                    ih = normalize_input_hash(item.get("input_hash", ""))
                    if ih:
                        failed_set.add(ih)
                        failed_details[ih] = {
                            "package": item.get("package", ""),
                            "version": item.get("version", ""),
                            "ref": item.get("ref", ""),
                            "input_hash": ih,
                            "stage": item.get("stage", ""),
                            "error": item.get("error", ""),
                            "error_tail": item.get("error_tail", ""),
                            "round": round_num,
                            "shard": shard_id,
                        }
                    shard_failed += 1
                shard_deferred_time += len(res.get("deferred_time") or [])
                for bt in res.get("build_times") or []:
                    if not isinstance(bt, dict):
                        continue
                    ih = normalize_input_hash(bt.get("input_hash", ""))
                    if ih:
                        if ih in seen_sample_hashes:
                            continue
                        seen_sample_hashes.add(ih)
                    raw_sec = bt.get("build_seconds")
                    raw_ms = bt.get("duration_ms")
                    sec: float | None = None
                    if isinstance(raw_sec, (int, float)) and raw_sec > 0:
                        sec = float(raw_sec)
                    elif isinstance(raw_ms, (int, float)) and raw_ms > 0:
                        sec = float(raw_ms) / 1000.0
                    if sec is None or sec <= 0:
                        continue
                    sample = dict(bt)
                    sample["build_seconds"] = round(sec, 3)
                    round_samples.append(sample)

        merged_count = 0
        if build_times_dir is not None and round_samples:
            bt_path = build_times_dir / arch / f"build-times-{arch}.json"
            existing_entries = load_build_times(str(bt_path))
            merged_count = merge_build_time_samples(existing_entries, round_samples)
            if merged_count > 0:
                save_build_times(bt_path, arch, existing_entries)
        build_times_updated[arch] = merged_count

        round_build_seconds = round(sum(float(s["build_seconds"]) for s in round_samples), 2)
        sorted_samples = sorted(
            round_samples,
            key=lambda s: (-float(s["build_seconds"]), str(s.get("package", "")), str(s.get("version", ""))),
        )
        slowest_builds = [
            {
                "package": str(s.get("package", "")),
                "version": str(s.get("version", "")),
                "ref": str(s.get("ref", "")),
                "build_seconds": round(float(s["build_seconds"]), 2),
            }
            for s in sorted_samples[:5]
        ]
        for sb in slowest_builds:
            all_slowest.append({"arch": arch, **sb})

        pushed_hashes: set[str] = set()
        if sign_dir and sign_dir.is_dir():
            sign_paths: list[Path] = []
            legacy_path = sign_dir / f"sign-push-{arch}.json"
            if legacy_path.is_file():
                sign_paths.append(legacy_path)
            sign_paths.extend(sorted(sign_dir.glob(f"sign-push-{arch}-*.json")))
            for sp_path in sign_paths:
                items = json.loads(sp_path.read_text(encoding="utf-8")) or []
                for it in items:
                    ih = normalize_input_hash(it.get("input_hash", ""))
                    if ih:
                        pushed_hashes.add(ih)

        for ih in pushed_hashes:
            failed_set.discard(ih)
            failed_details.pop(ih, None)

        newly_pushed = len(pushed_hashes)
        total_allowed = int(plan.get("total_allowed", 0) or 0)
        cached_before = int(plan.get("cached_count", 0) or 0)
        if any(k in plan for k in ("ready", "blocked", "failed_excluded")):
            uncached_target_hashes: set[str] = set()
            for key in ("ready", "blocked", "failed_excluded"):
                for item in plan.get(key) or []:
                    ih = normalize_input_hash(item.get("new_input_hash", ""))
                    if ih:
                        uncached_target_hashes.add(ih)
            remaining_after = len(uncached_target_hashes - (pushed_hashes & uncached_target_hashes))
        else:
            remaining_after = max(0, total_allowed - cached_before - newly_pushed)

        total_newly_pushed += newly_pushed
        total_deferred_time += shard_deferred_time
        total_remaining += remaining_after

        round_entry[arch] = {
            "total_allowed": total_allowed,
            "cached_before": cached_before,
            "ready": int(plan.get("ready_count", 0) or 0),
            "shards": int(plan.get("shard_count", 0) or 0),
            "blocked_before": int(plan.get("blocked_count", 0) or 0),
            "newly_pushed": newly_pushed,
            "failed_this_round": shard_failed,
            "failed_total": len(failed_set),
            "deferred_time": shard_deferred_time,
            "remaining_after": remaining_after,
            "build_time_samples": len(round_samples),
            "total_build_seconds": round_build_seconds,
            "slowest_builds": slowest_builds,
        }

    made_progress = total_newly_pushed > 0 or total_deferred_time > 0
    if args.prev_state and Path(args.prev_state).is_file():
        history = list(state.get("history") or [])
    else:
        history = []
    history.append({"round": round_num, "arches": round_entry, "made_progress": made_progress})

    new_state: dict = {
        "failed_hashes": {arch: sorted(hs) for arch, hs in sorted(failed_by_arch.items())},
        "failed_details": {
            arch: {h: details[h] for h in sorted(details)}
            for arch, details in sorted(failed_details_by_arch.items())
        },
        "history": history,
    }
    if target_hashes_by_arch:
        new_state["target_hashes"] = {
            arch: sorted(hs) for arch, hs in sorted(target_hashes_by_arch.items())
        }
    Path(args.out_state).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_state).write_text(json.dumps(new_state, indent=2) + "\n", encoding="utf-8")

    if args.out_failed_dir:
        fdir = Path(args.out_failed_dir)
        fdir.mkdir(parents=True, exist_ok=True)
        for arch in arches:
            hs = sorted(failed_by_arch.get(arch, set()))
            (fdir / f"failed-{arch}.txt").write_text(
                "\n".join(hs) + ("\n" if hs else ""), encoding="utf-8"
            )

    out_targets_dir = getattr(args, "out_targets_dir", "") or ""
    if out_targets_dir and target_hashes_by_arch:
        tdir = Path(out_targets_dir)
        tdir.mkdir(parents=True, exist_ok=True)
        for arch, hs in sorted(target_hashes_by_arch.items()):
            (tdir / f"targets-{arch}.txt").write_text(
                "\n".join(hs) + ("\n" if hs else ""), encoding="utf-8"
            )

    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            fh.write(f"newly_pushed={total_newly_pushed}\n")
            fh.write(f"deferred_time={total_deferred_time}\n")
            fh.write(f"remaining_count={total_remaining}\n")
            fh.write(f"made_progress={'true' if made_progress else 'false'}\n")
            for arch in arches:
                fh.write(
                    f"build_times_updated_{arch}={'true' if build_times_updated.get(arch, 0) > 0 else 'false'}\n"
                )

    lines = [
        f"### Round {round_num} Summary",
        "",
        "| Arch | Allowlisted | Cached Before | Ready | Pushed | Failed (Round / Total) | Deferred (Time) | Compile Time | Remaining Est. |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for arch in arches:
        r = round_entry[arch]
        if r["build_time_samples"] > 0:
            ct_str = f"{format_duration(r['total_build_seconds'])} ({r['build_time_samples']})"
        else:
            ct_str = "—"
        lines.append(
            f"| `{arch}` | {r['total_allowed']} | {r['cached_before']} | {r['ready']} | "
            f"{r['newly_pushed']} | {r['failed_this_round']} / {r['failed_total']} | "
            f"{r['deferred_time']} | {ct_str} | {r['remaining_after']} |"
        )
    lines.append("")
    if all_slowest:
        all_slowest.sort(key=lambda s: (-s["build_seconds"], s["arch"], s["package"], s["version"]))
        lines.extend(
            [
                f"#### Slowest Compiles — Round {round_num}",
                "",
                "| Arch | Package | Build Time |",
                "| --- | --- | ---: |",
            ]
        )
        for s in all_slowest[:10]:
            pkg_label = f"{s['package']}:{s['version']}" if s["version"] else s["package"]
            lines.append(
                f"| `{s['arch']}` | `{pkg_label}` | {format_duration(s['build_seconds'], precise=True)} |"
            )
        lines.append("")
    if total_remaining == 0:
        lines.append("All allowlisted binaries are cached.")
    elif not made_progress:
        lines.append("No new binaries were pushed or deferred this round — stopping early.")
    lines.append("")
    append_summary(args.summary, lines)

    updated_summary = {arch: build_times_updated.get(arch, 0) for arch in arches}
    print(
        f"round={round_num} newly_pushed={total_newly_pushed} deferred_time={total_deferred_time} "
        f"remaining={total_remaining} made_progress={made_progress} "
        f"build_times_updated={updated_summary}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="Compute allowlisted and skipped packages for a commit range or selection")
    p_plan.add_argument("--repo", default=".", help="path to bomtree git repository")
    p_plan.add_argument(
        "--allowlist",
        default=".github/cache-license-allowlist.txt",
        help="path to SPDX license allowlist file",
    )
    p_plan.add_argument(
        "--profiles",
        default=".github/cache-profiles.json",
        help="optional path to cache override profiles JSON file",
    )
    p_plan.add_argument(
        "--mode",
        choices=["auto", "diff", "backfill", "all", "explicit"],
        default="auto",
        help="planning mode (default: auto)",
    )
    p_plan.add_argument("--base", default="", help="base git revision (required in diff mode)")
    p_plan.add_argument("--head", required=True, help="head git revision")
    p_plan.add_argument(
        "--packages",
        default="",
        help="optional 'all' or space/comma-separated refs instead of diffing --base..--head",
    )
    p_plan.add_argument("--min-age", default="", help="minimum commit age for backfill mode (e.g. '8h')")
    p_plan.add_argument("--max-age", default="", help="maximum commit age for backfill mode (e.g. '2d', or '0' for unlimited)")
    p_plan.add_argument("--now", default="", help="optional ISO-8601 UTC timestamp override for backfill age window")
    p_plan.add_argument(
        "--check-cache",
        default="",
        help="optional cache URL (file://, http(s)://, s3://) to probe via HEAD before selecting targets",
    )
    p_plan.add_argument(
        "--max-packages",
        type=int,
        default=0,
        help="maximum number of uncached allowlisted packages to select (0 = unlimited)",
    )
    p_plan.add_argument("--bomtree", required=True, help="path to bomtree binary")
    p_plan.add_argument("--store", required=True, help="path to bomtree store directory for eval")
    p_plan.add_argument("--arch", required=True, help="target architecture (x86_64 or aarch64)")
    p_plan.add_argument("--out-json", required=True, help="path to write plan JSON")
    p_plan.add_argument("--summary", help="optional path to append Markdown summary")

    p_wave = sub.add_parser("plan-wave", help="Compute one dependency-ready wave of uncached allowlisted packages")
    p_wave.add_argument("--repo", default=".", help="path to bomtree git repository")
    p_wave.add_argument(
        "--allowlist",
        default=".github/cache-license-allowlist.txt",
        help="path to SPDX license allowlist file",
    )
    p_wave.add_argument(
        "--profiles",
        default=".github/cache-profiles.json",
        help="optional path to cache override profiles JSON file",
    )
    p_wave.add_argument(
        "--mode",
        choices=["all", "diff", "backfill", "explicit"],
        default="all",
        help="wave scoping mode (default: all)",
    )
    p_wave.add_argument("--base", default="", help="base git revision (required in diff mode)")
    p_wave.add_argument("--head", required=True, help="head git revision")
    p_wave.add_argument(
        "--packages",
        default="",
        help="optional 'all' or space/comma-separated refs (explicit mode)",
    )
    p_wave.add_argument("--min-age", default="", help="minimum commit age for backfill mode (e.g. '8h')")
    p_wave.add_argument("--max-age", default="", help="maximum commit age for backfill mode (e.g. '2d', or '0' for unlimited)")
    p_wave.add_argument("--now", default="", help="optional ISO-8601 UTC timestamp override for backfill age window")
    p_wave.add_argument(
        "--max-packages",
        type=int,
        default=0,
        help="maximum number of uncached allowlisted packages to select in Round 1 (0 = unlimited)",
    )
    p_wave.add_argument(
        "--target-hashes",
        default="",
        help="optional file of pinned target input hashes carried from Round 1",
    )
    p_wave.add_argument("--check-cache", default="", help="cache URL to probe concurrently via HEAD")
    p_wave.add_argument("--cache-workers", type=int, default=24, help="concurrent cache HEAD probe workers")
    p_wave.add_argument("--exclude-hashes", default="", help="file of previously failed input hashes to skip")
    p_wave.add_argument("--max-shards", type=int, default=10, help="maximum shards to emit (0 = 1 package per shard)")
    p_wave.add_argument(
        "--build-times",
        default="",
        help="optional path to per-arch build-times JSON file for time-aware shard packing",
    )
    p_wave.add_argument(
        "--min-shard-minutes",
        type=float,
        default=DEFAULT_MIN_SHARD_MINUTES,
        help="minimum target duration in minutes per shard (0 disables packing floor)",
    )
    p_wave.add_argument(
        "--default-build-seconds",
        type=float,
        default=DEFAULT_BUILD_SECONDS,
        help="fallback estimate in seconds for packages with no recorded build time",
    )
    p_wave.add_argument("--round", type=int, default=1, help="round number for reporting")
    p_wave.add_argument("--bomtree", required=True, help="path to bomtree binary")
    p_wave.add_argument("--store", required=True, help="path to bomtree store directory for eval")
    p_wave.add_argument("--arch", required=True, help="target architecture (x86_64 or aarch64)")
    p_wave.add_argument("--out-json", required=True, help="path to write full wave plan JSON")
    p_wave.add_argument("--out-matrix", default="", help="optional path to write compact GitHub Actions matrix JSON")
    p_wave.add_argument("--shard-dir", default="", help="optional directory to write shard-XX.json plan files")
    p_wave.add_argument("--summary", help="optional path to append Markdown summary")

    p_merge = sub.add_parser("merge-round-state", help="Merge round outputs into cumulative state for next round")
    p_merge.add_argument("--round", type=int, required=True, help="round number")
    p_merge.add_argument("--arches", default="x86_64,aarch64", help="comma-separated target architectures")
    p_merge.add_argument("--prev-state", default="", help="optional previous state JSON path")
    p_merge.add_argument("--plan-dir", required=True, help="directory containing plan-wave-<arch>.json files")
    p_merge.add_argument("--results-dir", default="", help="directory containing result-<arch>-*.json shard reports")
    p_merge.add_argument("--sign-dir", default="", help="directory containing sign-push-<arch>.json files")
    p_merge.add_argument(
        "--build-times-dir",
        default="",
        help="optional dir containing <arch>/build-times-<arch>.json files to update from round results",
    )
    p_merge.add_argument("--out-state", required=True, help="output state JSON path")
    p_merge.add_argument("--out-failed-dir", default="", help="optional dir to write failed-<arch>.txt files")
    p_merge.add_argument("--out-targets-dir", default="", help="optional dir to write targets-<arch>.txt files")
    p_merge.add_argument("--github-output", default="", help="optional GITHUB_OUTPUT file to append outputs")
    p_merge.add_argument("--summary", help="optional path to append Markdown summary")

    p_push = sub.add_parser("build-and-push", help="Build planned packages and push allowlisted realisations")
    p_push.add_argument("--plan-json", required=True, help="path to plan JSON emitted by 'plan'")
    p_push.add_argument("--repo", default=".", help="path to bomtree git repository")
    p_push.add_argument("--bomtree", required=True, help="path to bomtree binary")
    p_push.add_argument("--store", required=True, help="path to bomtree store directory")
    p_push.add_argument("--arch", required=True, help="target architecture (x86_64 or aarch64)")
    p_push.add_argument("--cache", required=True, help="cache URL to pull from during build (e.g. https://cache.bomtree.org)")
    p_push.add_argument(
        "--push-cache",
        default="",
        help="cache URL to push built realisations to (defaults to --cache; e.g. file:///path/to/export)",
    )
    p_push.add_argument(
        "--unsigned",
        action="store_true",
        help="export unsigned realisations without --sign-key (for separate sign-and-push job)",
    )
    p_push.add_argument("--keys", required=True, help="path to keys.bt trust policy")
    p_push.add_argument("--sign-key", default="", help="path to private signing key file (required unless --unsigned)")
    p_push.add_argument("--builder-id", default="", help="builder ID recorded in signatures")
    p_push.add_argument("--key-id", default="", help="key ID matching keys.bt")
    p_push.add_argument(
        "--max-minutes",
        type=int,
        default=0,
        help="optional soft wall-clock limit in minutes before deferring remaining targets (0 = unlimited)",
    )
    p_push.add_argument(
        "--continue-on-error",
        action="store_true",
        help="emit warnings and exit 0 when individual package builds or pushes fail",
    )
    p_push.add_argument("--out-json", default="", help="optional path to write structured build result JSON")
    p_push.add_argument("--summary", help="optional path to append Markdown summary")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "plan":
        return cmd_plan(args)
    if args.command == "plan-wave":
        return cmd_plan_wave(args)
    if args.command == "merge-round-state":
        return cmd_merge_round_state(args)
    if args.command == "build-and-push":
        return cmd_build_and_push(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
