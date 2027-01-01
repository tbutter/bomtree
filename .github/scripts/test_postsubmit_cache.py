#!/usr/bin/env python3
"""Unit tests for SPDX license expression evaluation in postsubmit_cache.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
ALLOWLIST_PATH = REPO_ROOT / ".github" / "cache-license-allowlist.txt"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from postsubmit_cache import (  # noqa: E402
    build_parser,
    compute_wave,
    is_license_allowed,
    load_allowlist,
    load_cache_profiles,
    merge_profile_nodes,
    pack_shards,
    probe_cache_hashes,
    render_workspace_bt,
)


class TestSpdxLicenseEvaluator(unittest.TestCase):
    def setUp(self) -> None:
        self.base_allow = frozenset(
            {
                "Apache-2.0",
                "Apache-2.0 WITH LLVM-exception",
                "BSD-2-Clause",
                "BSD-3-Clause",
                "GPL-2.0-only",
                "GPL-2.0-or-later",
                "GPL-3.0-or-later",
                "GPL-3.0-or-later WITH Autoconf-exception-3.0",
                "LGPL-2.1-or-later",
                "MIT",
            }
        )

    def test_single_license(self) -> None:
        self.assertTrue(is_license_allowed("MIT", self.base_allow))
        self.assertTrue(is_license_allowed("  Apache-2.0  ", self.base_allow))
        self.assertFalse(is_license_allowed("LicenseRef-FDK-AAC", self.base_allow))
        self.assertFalse(is_license_allowed("Proprietary", self.base_allow))

    def test_and_expressions(self) -> None:
        self.assertTrue(is_license_allowed("MIT AND Apache-2.0", self.base_allow))
        self.assertTrue(
            is_license_allowed("BSD-2-Clause AND BSD-3-Clause AND GPL-2.0-or-later", self.base_allow)
        )
        self.assertFalse(is_license_allowed("MIT AND LicenseRef-UnRAR", self.base_allow))
        self.assertFalse(is_license_allowed("LicenseRef-UnRAR AND MIT", self.base_allow))
        self.assertFalse(
            is_license_allowed(
                "LGPL-2.1-or-later AND BSD-3-Clause AND BSD-2-Clause AND LicenseRef-UnRAR",
                self.base_allow,
            )
        )

    def test_or_expressions(self) -> None:
        self.assertTrue(is_license_allowed("MIT OR LicenseRef-Bad", self.base_allow))
        self.assertTrue(is_license_allowed("LicenseRef-Bad OR Apache-2.0", self.base_allow))
        self.assertTrue(
            is_license_allowed("LicenseRef-A OR LicenseRef-B OR BSD-3-Clause", self.base_allow)
        )
        self.assertFalse(is_license_allowed("LicenseRef-A OR LicenseRef-B", self.base_allow))

    def test_operator_precedence(self) -> None:
        # AND binds tighter than OR: A OR (B AND C)
        self.assertTrue(
            is_license_allowed("LicenseRef-Bad AND MIT OR Apache-2.0", self.base_allow)
        )
        self.assertTrue(
            is_license_allowed("MIT OR LicenseRef-Bad AND LicenseRef-Bad2", self.base_allow)
        )
        self.assertFalse(
            is_license_allowed("(MIT OR LicenseRef-Bad) AND LicenseRef-Bad2", self.base_allow)
        )

    def test_parentheses(self) -> None:
        self.assertTrue(
            is_license_allowed("((MIT AND BSD-3-Clause) OR LicenseRef-Bad)", self.base_allow)
        )
        self.assertTrue(is_license_allowed("(MIT)OR(Apache-2.0)", self.base_allow))
        self.assertTrue(is_license_allowed("(LicenseRef-Bad)OR(MIT)", self.base_allow))
        self.assertFalse(is_license_allowed("(MIT)AND(LicenseRef-Bad)", self.base_allow))

    def test_with_exception(self) -> None:
        self.assertTrue(is_license_allowed("Apache-2.0 WITH LLVM-exception", self.base_allow))
        self.assertTrue(
            is_license_allowed("GPL-3.0-or-later WITH Autoconf-exception-3.0", self.base_allow)
        )
        self.assertTrue(
            is_license_allowed("Apache-2.0   WITH   LLVM-exception", self.base_allow)
        )
        self.assertFalse(
            is_license_allowed("GPL-2.0-or-later WITH LicenseRef-OpenSSL-exception", self.base_allow)
        )
        self.assertFalse(
            is_license_allowed("GPL-2.0-only WITH GCC-exception-3.1", self.base_allow)
        )
        # Chained WITH is invalid SPDX syntax and must fail closed.
        self.assertFalse(
            is_license_allowed("Apache-2.0 WITH LLVM-exception WITH Extra", self.base_allow)
        )

    def test_malformed_fail_closed(self) -> None:
        malformed = [
            "",
            "   ",
            "MIT OR (",
            "(MIT",
            "MIT)",
            "()",
            "MIT AND",
            "OR MIT",
            "AND MIT",
            "MIT Apache-2.0",
            "MIT or Apache-2.0",
            "MIT and Apache-2.0",
            "Apache-2.0 with LLVM-exception",
            "MIT; Apache-2.0",
            "MIT WITH",
            "MIT WITH (",
            "MIT WITH AND",
            "MIT OR AND Apache-2.0",
            "MIT OR LicenseRef-Bad (",
        ]
        for expr in malformed:
            with self.subTest(expr=expr):
                self.assertFalse(is_license_allowed(expr, self.base_allow))


class TestRepoAllowlistIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.allowlist = load_allowlist(ALLOWLIST_PATH)
        cls.allowset = set(cls.allowlist)

    def test_allowlist_entry_count(self) -> None:
        self.assertEqual(len(self.allowlist), 52)

    def test_run_52099118284_allowed_expressions(self) -> None:
        allowed_cases = {
            "zstd": "BSD-3-Clause OR GPL-2.0-only",
            "llvm": "Apache-2.0 WITH LLVM-exception",
            "autoconf-archive": "GPL-3.0-or-later WITH Autoconf-exception-3.0",
            "openjdk": "GPL-2.0-only WITH Classpath-exception-2.0",
            "util-linux": "GPL-2.0-or-later AND LGPL-2.1-or-later AND BSD-3-Clause",
            "perl": "Artistic-1.0-Perl OR GPL-1.0-or-later",
            "xz": "0BSD AND GPL-2.0-or-later",
            "libbsd": "BSD-3-Clause AND BSD-2-Clause AND ISC AND Beerware",
            "manpages": "Linux-man-pages-copyleft AND GPL-2.0-or-later AND BSD-3-Clause AND MIT",
            "ffmpeg": "LGPL-3.0-or-later",
            "ghostscript": "AGPL-3.0-or-later",
            "nss": "MPL-2.0",
            "zlib": "Zlib",
            "boost": "BSL-1.0",
            "python": "PSF-2.0",
            "openssh": "SSH-OpenSSH",
            "curl": "curl",
            "lmdb": "OLDAP-2.8",
            "qhull": "Qhull",
            "zip": "Info-ZIP",
            "mosquitto": "EPL-2.0 OR BSD-3-Clause",
            "libraw": "LGPL-2.1-only OR CDDL-1.0",
            "dbus": "AFL-2.1 OR GPL-2.0-or-later",
            "e2fsprogs": "GPL-2.0-only AND LGPL-2.0-only",
            "tzdata/byacc/libmodplug/re2c": "LicenseRef-Public-Domain",
            "libpng": "libpng-2.0",
            "libxfixes": "HPND-sell-variant AND MIT",
            "libxdamage": "HPND-sell-variant",
            "libxi": "MIT-open-group AND HPND-sell-variant AND MIT",
            "mesa": "MIT AND BSD-3-Clause AND SGI-B-2.0",
            "glu": "SGI-B-2.0",
        }
        for pkg, expr in allowed_cases.items():
            with self.subTest(pkg=pkg, expr=expr):
                self.assertTrue(is_license_allowed(expr, self.allowset))

    def test_run_52099118284_and_licenseref_still_denied(self) -> None:
        denied_cases = {
            "fdk-aac": "LicenseRef-FDK-AAC",
            "unrar": "LicenseRef-UnRAR",
            "7zip": "LGPL-2.1-or-later AND BSD-3-Clause AND BSD-2-Clause AND LicenseRef-UnRAR",
            "lsof": "LicenseRef-lsof",
            "stunnel": "GPL-2.0-or-later WITH LicenseRef-OpenSSL-exception",
            "npsl": "LicenseRef-NPSL-0.95",
            "gcc-exception": "GPL-2.0-only WITH GCC-exception-3.1",
        }
        for pkg, expr in denied_cases.items():
            with self.subTest(pkg=pkg, expr=expr):
                self.assertFalse(is_license_allowed(expr, self.allowset))


def _node(
    nid: str,
    pkg: str,
    h: str,
    lic: str = "MIT",
    kind: str = "binary",
    build_deps: list[str] | None = None,
    runtime_deps: list[str] | None = None,
) -> dict:
    return {
        "kind": kind,
        "package": pkg,
        "version": "1.0",
        "input_hash": h,
        "license": lic,
        "build_deps": build_deps or [],
        "runtime_deps": runtime_deps or [],
        "features": {},
    }


class TestWavePlanning(unittest.TestCase):
    def setUp(self) -> None:
        self.allow = frozenset({"MIT", "Apache-2.0"})

    def test_direct_and_source_deps(self) -> None:
        nodes = {
            "src1": _node("src1", "src-a", "sha256:s1", lic="MIT", kind="source"),
            "lib": _node("lib", "liba", "sha256:h1", lic="MIT", build_deps=["src1"]),
            "app": _node("app", "appa", "sha256:h2", lic="MIT", runtime_deps=["lib"]),
        }
        w1 = compute_wave(nodes, self.allow, cached_hashes=set(), excluded_failed_hashes=set())
        self.assertEqual([i["package"] for i in w1["ready"]], ["liba"])
        self.assertEqual([i["package"] for i in w1["blocked"]], ["appa"])
        self.assertEqual(w1["remaining_count"], 2)

        w2 = compute_wave(nodes, self.allow, cached_hashes={"sha256:h1"}, excluded_failed_hashes=set())
        self.assertEqual([i["package"] for i in w2["ready"]], ["appa"])
        self.assertEqual(w2["blocked"], [])
        self.assertEqual(w2["remaining_count"], 1)

    def test_transitive_allowlisted_dep_behind_non_allowlisted(self) -> None:
        # app (MIT) -> unrar (LicenseRef-UnRAR) -> libc (MIT)
        nodes = {
            "libc": _node("libc", "libc", "sha256:hc", lic="MIT"),
            "unrar": _node("unrar", "unrar", "sha256:hu", lic="LicenseRef-UnRAR", runtime_deps=["libc"]),
            "app": _node("app", "app", "sha256:ha", lic="MIT", runtime_deps=["unrar"]),
        }
        w1 = compute_wave(nodes, self.allow, cached_hashes=set(), excluded_failed_hashes=set())
        self.assertEqual([i["package"] for i in w1["ready"]], ["libc"])
        self.assertEqual([i["package"] for i in w1["blocked"]], ["app"])
        self.assertEqual(w1["blocked"][0]["blocked_by"], ["sha256:hc"])

        # Once libc is cached, app is ready even though unrar is NOT cached.
        w2 = compute_wave(nodes, self.allow, cached_hashes={"sha256:hc"}, excluded_failed_hashes=set())
        self.assertEqual([i["package"] for i in w2["ready"]], ["app"])
        self.assertEqual(w2["ready_unallowlisted"]["sha256:ha"], ["sha256:hu"])
        self.assertEqual([i["package"] for i in w2["skipped"]], ["unrar"])

    def test_cycle_and_failed_exclusion(self) -> None:
        nodes = {
            "a": _node("a", "pkga", "sha256:a", lic="MIT", build_deps=["b"]),
            "b": _node("b", "pkgb", "sha256:b", lic="LicenseRef-Bad", build_deps=["a"]),
            "ok": _node("ok", "pkgok", "sha256:ok", lic="MIT"),
            "dep_on_ok": _node("dep_on_ok", "pkgdep", "sha256:dep", lic="MIT", runtime_deps=["ok"]),
        }
        w = compute_wave(nodes, self.allow, cached_hashes=set(), excluded_failed_hashes={"sha256:ok"})
        # a traverses through b back to itself (cycle guard ignores start node -> ready).
        self.assertEqual([i["package"] for i in w["ready"]], ["pkga"])
        self.assertEqual([i["package"] for i in w["failed"]], ["pkgok"])
        self.assertEqual([i["package"] for i in w["blocked_by_failed"]], ["pkgdep"])

    def test_deduplicates_identical_input_hashes(self) -> None:
        nodes = {
            "n1": _node("n1", "foo", "sha256:same", lic="MIT"),
            "n2": _node("n2", "foo", "sha256:same", lic="MIT"),
        }
        w = compute_wave(nodes, self.allow, cached_hashes=set(), excluded_failed_hashes=set())
        self.assertEqual(w["total_allowed"], 1)
        self.assertEqual(len(w["ready"]), 1)

    def test_candidate_hashes_scoping(self) -> None:
        # app (MIT, target) -> mid (MIT, NOT target) -> base (MIT, target)
        # app2 (MIT, target) -> bad (LicenseRef-Bad, NOT target) -> base (MIT, target)
        # other (MIT, NOT target, uncached)
        # bad_target (LicenseRef-Bad, target)
        nodes = {
            "other": _node("other", "other", "sha256:other", lic="MIT"),
            "base": _node("base", "base", "sha256:base", lic="MIT"),
            "mid": _node("mid", "mid", "sha256:mid", lic="MIT", runtime_deps=["base", "other"]),
            "bad": _node("bad", "bad", "sha256:bad", lic="LicenseRef-Bad", runtime_deps=["base"]),
            "app": _node("app", "app", "sha256:app", lic="MIT", runtime_deps=["mid"]),
            "app2": _node("app2", "app2", "sha256:app2", lic="MIT", runtime_deps=["bad"]),
            "bad_target": _node("bad_target", "badtarget", "sha256:badt", lic="LicenseRef-Bad"),
        }
        candidates = {"sha256:base", "sha256:app", "sha256:app2", "sha256:badt"}
        w1 = compute_wave(
            nodes,
            self.allow,
            cached_hashes=set(),
            excluded_failed_hashes=set(),
            candidate_hashes=candidates,
        )
        # base is ready; app and app2 wait on base through mid/bad; other does not block.
        self.assertEqual(w1["total_allowed"], 3)
        self.assertEqual([i["package"] for i in w1["ready"]], ["base"])
        self.assertEqual([i["package"] for i in w1["blocked"]], ["app", "app2"])
        self.assertEqual(w1["blocked"][0]["blocked_by"], ["sha256:base"])
        self.assertEqual(w1["blocked"][1]["blocked_by"], ["sha256:base"])
        # skipped only contains non-allowlisted items within candidate_hashes.
        self.assertEqual([i["package"] for i in w1["skipped"]], ["badtarget"])
        # license_by_input_hash still covers the full graph for transitive dep pushes.
        self.assertEqual(set(w1["license_by_input_hash"].keys()), {
            "sha256:other",
            "sha256:base",
            "sha256:mid",
            "sha256:bad",
            "sha256:app",
            "sha256:app2",
            "sha256:badt",
        })

        # Once base is cached, app and app2 are both ready even though mid, other, and bad are uncached.
        w2 = compute_wave(
            nodes,
            self.allow,
            cached_hashes={"sha256:base"},
            excluded_failed_hashes=set(),
            candidate_hashes=candidates,
        )
        self.assertEqual([i["package"] for i in w2["ready"]], ["app", "app2"])
        self.assertEqual(w2["blocked"], [])
        self.assertEqual(w2["remaining_count"], 2)


class TestPackShards(unittest.TestCase):
    def _items(self, count: int) -> list[dict]:
        return [
            {
                "package": f"pkg-{i:02d}",
                "version": "1.0",
                "ref": f"bomtree#pkg-{i:02d}:1.0",
                "new_input_hash": f"sha256:{i:02d}",
            }
            for i in range(count)
        ]

    def test_empty_and_under_cap(self) -> None:
        self.assertEqual(pack_shards([], 10), [])
        shards = pack_shards(self._items(3), 10)
        self.assertEqual(len(shards), 3)
        self.assertTrue(all(len(s) == 1 for s in shards))

    def test_balanced_and_groups_unallowlisted_deps(self) -> None:
        items = self._items(7)
        dep_map = {
            "sha256:00": ["sha256:u1"],
            "sha256:05": ["sha256:u1"],
            "sha256:01": ["sha256:u2"],
            "sha256:06": ["sha256:u2"],
        }
        shards = pack_shards(items, 3, dep_map)
        self.assertEqual([len(s) for s in shards], [3, 2, 2])
        shard_sets = [{it["package"] for it in s} for s in shards]
        self.assertIn({"pkg-00", "pkg-05"}, shard_sets)
        self.assertIn({"pkg-01", "pkg-06"}, shard_sets)


class TestProbeCacheHashes(unittest.TestCase):
    def test_file_cache_concurrent_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_dir = Path(tmp) / "realisations"
            real_dir.mkdir()
            (real_dir / "aaa.json").write_text("{}", encoding="utf-8")
            (real_dir / "ccc.json").write_text("{}", encoding="utf-8")
            cached, errs = probe_cache_hashes(
                f"file://{tmp}",
                ["sha256:aaa", "sha256:bbb", "sha256:ccc", "sha256:ddd"],
                workers=4,
            )
            self.assertEqual(errs, [])
            self.assertEqual(cached, {"sha256:aaa", "sha256:ccc"})


class TestMergeRoundState(unittest.TestCase):
    def test_merge_round_state_progress_and_stop(self) -> None:
        from postsubmit_cache import cmd_merge_round_state

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plan_dir = t / "plans"
            res_dir = t / "results"
            sign_dir = t / "sign"
            plan_dir.mkdir()
            res_dir.mkdir()
            sign_dir.mkdir()
            (plan_dir / "plan-wave-x86_64.json").write_text(
                json.dumps({"total_allowed": 5, "cached_count": 2, "ready_count": 2, "shard_count": 2, "blocked_count": 1}),
                encoding="utf-8",
            )
            (plan_dir / "plan-wave-aarch64.json").write_text(
                json.dumps({"total_allowed": 5, "cached_count": 5, "ready_count": 0, "shard_count": 0, "blocked_count": 0}),
                encoding="utf-8",
            )
            (res_dir / "result-x86_64-00.json").write_text(
                json.dumps({"failed": [{"input_hash": "sha256:bad1"}], "deferred_time": []}),
                encoding="utf-8",
            )
            # Duplicate input_hash across shards must only count once.
            (sign_dir / "sign-push-x86_64.json").write_text(
                json.dumps([{"input_hash": "sha256:ok1"}, {"input_hash": "sha256:ok1"}]),
                encoding="utf-8",
            )
            gh_out = t / "gh_out.txt"
            state_out = t / "state.json"
            failed_dir = t / "failed"
            args = parser.parse_args([
                "merge-round-state",
                "--round", "1",
                "--arches", "x86_64,aarch64",
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state_out),
                "--out-failed-dir", str(failed_dir),
                "--github-output", str(gh_out),
            ])
            self.assertEqual(cmd_merge_round_state(args), 0)
            out_kv = dict(line.split("=", 1) for line in gh_out.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv["newly_pushed"], "1")
            self.assertEqual(out_kv["remaining_count"], "2")
            self.assertEqual(out_kv["made_progress"], "true")
            self.assertEqual((failed_dir / "failed-x86_64.txt").read_text().strip(), "sha256:bad1")
            state1 = json.loads(state_out.read_text(encoding="utf-8"))
            self.assertIn("sha256:bad1", state1["failed_details"]["x86_64"])
            self.assertEqual(state1["failed_details"]["x86_64"]["sha256:bad1"]["round"], 1)
            self.assertEqual(state1["failed_details"]["x86_64"]["sha256:bad1"]["shard"], "00")

            # Round 2 with zero pushed and zero deferred stops early.
            (sign_dir / "sign-push-x86_64.json").write_text("[]", encoding="utf-8")
            gh_out2 = t / "gh_out2.txt"
            args2 = parser.parse_args([
                "merge-round-state",
                "--round", "2",
                "--arches", "x86_64,aarch64",
                "--prev-state", str(state_out),
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--out-state", str(t / "state2.json"),
                "--github-output", str(gh_out2),
            ])
            self.assertEqual(cmd_merge_round_state(args2), 0)
            out_kv2 = dict(line.split("=", 1) for line in gh_out2.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv2["made_progress"], "false")

    def test_failed_details_persist_and_clear_on_push(self) -> None:
        from postsubmit_cache import cmd_merge_round_state

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plan_dir = t / "plans"
            res_dir = t / "results"
            sign_dir = t / "sign"
            plan_dir.mkdir()
            res_dir.mkdir()
            sign_dir.mkdir()
            (plan_dir / "plan-wave-x86_64.json").write_text(
                json.dumps({"total_allowed": 3, "cached_count": 0, "ready_count": 2, "shard_count": 1, "blocked_count": 0}),
                encoding="utf-8",
            )
            (res_dir / "result-x86_64-03.json").write_text(
                json.dumps({
                    "failed": [
                        {
                            "package": "ffmpeg",
                            "version": "7.1.1",
                            "ref": "bomtree#ffmpeg:7.1.1",
                            "input_hash": "sha256:ff1",
                            "stage": "build",
                            "error": "exit 1",
                            "error_tail": "line1\nline2",
                        }
                    ],
                    "deferred_time": [],
                }),
                encoding="utf-8",
            )
            (sign_dir / "sign-push-x86_64.json").write_text("[]", encoding="utf-8")
            state1_path = t / "state1.json"
            args1 = parser.parse_args([
                "merge-round-state",
                "--round", "1",
                "--arches", "x86_64",
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state1_path),
            ])
            self.assertEqual(cmd_merge_round_state(args1), 0)
            s1 = json.loads(state1_path.read_text(encoding="utf-8"))
            detail = s1["failed_details"]["x86_64"]["sha256:ff1"]
            self.assertEqual(detail["package"], "ffmpeg")
            self.assertEqual(detail["version"], "7.1.1")
            self.assertEqual(detail["ref"], "bomtree#ffmpeg:7.1.1")
            self.assertEqual(detail["stage"], "build")
            self.assertEqual(detail["error_tail"], "line1\nline2")
            self.assertEqual(detail["round"], 1)
            self.assertEqual(detail["shard"], "03")

            # Round 2 has no new failure results; detail persists.
            res_dir2 = t / "results2"
            res_dir2.mkdir()
            state2_path = t / "state2.json"
            args2 = parser.parse_args([
                "merge-round-state",
                "--round", "2",
                "--arches", "x86_64",
                "--prev-state", str(state1_path),
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir2),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state2_path),
            ])
            self.assertEqual(cmd_merge_round_state(args2), 0)
            s2 = json.loads(state2_path.read_text(encoding="utf-8"))
            self.assertIn("sha256:ff1", s2["failed_details"]["x86_64"])

            # Round 3 pushes sha256:ff1; both failed_hashes and failed_details are cleared.
            (sign_dir / "sign-push-x86_64.json").write_text(
                json.dumps([{"input_hash": "sha256:ff1"}]),
                encoding="utf-8",
            )
            state3_path = t / "state3.json"
            args3 = parser.parse_args([
                "merge-round-state",
                "--round", "3",
                "--arches", "x86_64",
                "--prev-state", str(state2_path),
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir2),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state3_path),
            ])
            self.assertEqual(cmd_merge_round_state(args3), 0)
            s3 = json.loads(state3_path.read_text(encoding="utf-8"))
            self.assertEqual(s3["failed_hashes"]["x86_64"], [])
            self.assertEqual(s3["failed_details"]["x86_64"], {})

    def test_remaining_after_ignores_out_of_scope_transitive_pushes_and_writes_targets(self) -> None:
        from postsubmit_cache import cmd_merge_round_state

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plan_dir = t / "plans"
            res_dir = t / "results"
            sign_dir = t / "sign"
            targets_dir = t / "targets"
            plan_dir.mkdir()
            res_dir.mkdir()
            sign_dir.mkdir()

            # x86_64 has 2 uncached targets (t1 ready, t2 blocked).
            (plan_dir / "plan-wave-x86_64.json").write_text(
                json.dumps({
                    "total_allowed": 2,
                    "cached_count": 0,
                    "ready_count": 1,
                    "shard_count": 1,
                    "blocked_count": 1,
                    "ready": [{"new_input_hash": "sha256:t1"}],
                    "blocked": [{"new_input_hash": "sha256:t2"}],
                    "failed_excluded": [],
                    "target_hashes": ["sha256:t1", "sha256:t2"],
                }),
                encoding="utf-8",
            )
            # aarch64 has 0 targets (empty list must still write empty targets-aarch64.txt).
            (plan_dir / "plan-wave-aarch64.json").write_text(
                json.dumps({
                    "total_allowed": 0,
                    "cached_count": 0,
                    "ready_count": 0,
                    "shard_count": 0,
                    "blocked_count": 0,
                    "ready": [],
                    "blocked": [],
                    "failed_excluded": [],
                    "target_hashes": [],
                }),
                encoding="utf-8",
            )
            # Sign-push includes t1 AND an extra out-of-scope transitive dep (extra1).
            # remaining_after MUST still be 1 (t2), NOT 0.
            (sign_dir / "sign-push-x86_64.json").write_text(
                json.dumps([
                    {"input_hash": "sha256:t1"},
                    {"input_hash": "sha256:extra1"},
                ]),
                encoding="utf-8",
            )
            gh_out = t / "gh_out.txt"
            state_out = t / "state.json"
            args = parser.parse_args([
                "merge-round-state",
                "--round", "1",
                "--arches", "x86_64,aarch64",
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state_out),
                "--out-targets-dir", str(targets_dir),
                "--github-output", str(gh_out),
            ])
            self.assertEqual(cmd_merge_round_state(args), 0)
            out_kv = dict(line.split("=", 1) for line in gh_out.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv["newly_pushed"], "2")
            self.assertEqual(out_kv["remaining_count"], "1")
            self.assertEqual(out_kv["made_progress"], "true")

            state = json.loads(state_out.read_text(encoding="utf-8"))
            self.assertEqual(state["target_hashes"]["x86_64"], ["sha256:t1", "sha256:t2"])
            self.assertEqual(state["target_hashes"]["aarch64"], [])
            self.assertEqual(
                (targets_dir / "targets-x86_64.txt").read_text(encoding="utf-8"),
                "sha256:t1\nsha256:t2\n",
            )
            self.assertTrue((targets_dir / "targets-aarch64.txt").is_file())
            self.assertEqual(
                (targets_dir / "targets-aarch64.txt").read_text(encoding="utf-8"),
                "",
            )

            # Round 2 without target_hashes in plan preserves Round 1 target_hashes from prev_state.
            plan_dir2 = t / "plans2"
            plan_dir2.mkdir()
            targets_dir2 = t / "targets2"
            (plan_dir2 / "plan-wave-x86_64.json").write_text(
                json.dumps({
                    "total_allowed": 2,
                    "cached_count": 1,
                    "ready_count": 1,
                    "shard_count": 1,
                    "blocked_count": 0,
                    "ready": [{"new_input_hash": "sha256:t2"}],
                    "blocked": [],
                    "failed_excluded": [],
                }),
                encoding="utf-8",
            )
            (sign_dir / "sign-push-x86_64.json").write_text(
                json.dumps([{"input_hash": "sha256:t2"}]),
                encoding="utf-8",
            )
            gh_out2 = t / "gh_out2.txt"
            state_out2 = t / "state2.json"
            args2 = parser.parse_args([
                "merge-round-state",
                "--round", "2",
                "--arches", "x86_64,aarch64",
                "--prev-state", str(state_out),
                "--plan-dir", str(plan_dir2),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--out-state", str(state_out2),
                "--out-targets-dir", str(targets_dir2),
                "--github-output", str(gh_out2),
            ])
            self.assertEqual(cmd_merge_round_state(args2), 0)
            out_kv2 = dict(line.split("=", 1) for line in gh_out2.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv2["remaining_count"], "0")
            self.assertEqual(
                (targets_dir2 / "targets-x86_64.txt").read_text(encoding="utf-8"),
                "sha256:t1\nsha256:t2\n",
            )

    def test_merge_round_state_reads_per_shard_sign_push_files(self) -> None:
        from postsubmit_cache import cmd_merge_round_state

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plan_dir = t / "plans"
            res_dir = t / "results"
            sign_dir = t / "sign"
            for d in (plan_dir, res_dir, sign_dir):
                d.mkdir()

            (plan_dir / "plan-wave-x86_64.json").write_text(
                json.dumps({
                    "total_allowed": 3,
                    "cached_count": 0,
                    "ready_count": 3,
                    "shard_count": 2,
                    "blocked_count": 0,
                    "ready": [
                        {"new_input_hash": "sha256:x0"},
                        {"new_input_hash": "sha256:x1"},
                        {"new_input_hash": "sha256:xdup"},
                    ],
                    "blocked": [],
                    "failed_excluded": [],
                }),
                encoding="utf-8",
            )
            (plan_dir / "plan-wave-aarch64.json").write_text(
                json.dumps({
                    "total_allowed": 1,
                    "cached_count": 0,
                    "ready_count": 1,
                    "shard_count": 1,
                    "blocked_count": 0,
                    "ready": [
                        {"new_input_hash": "sha256:a0"},
                    ],
                    "blocked": [],
                    "failed_excluded": [],
                }),
                encoding="utf-8",
            )

            prev_state = t / "prev_state.json"
            prev_state.write_text(
                json.dumps({
                    "failed_hashes": {
                        "x86_64": ["sha256:x1", "sha256:stillbad"],
                        "aarch64": ["sha256:a0"],
                    },
                    "failed_details": {
                        "x86_64": {
                            "sha256:x1": {"package": "foo", "version": "1.0", "stage": "build"},
                            "sha256:stillbad": {"package": "bar", "version": "2.0", "stage": "build"},
                        },
                        "aarch64": {
                            "sha256:a0": {"package": "baz", "version": "3.0", "stage": "build"},
                        },
                    },
                    "history": [],
                }),
                encoding="utf-8",
            )

            (sign_dir / "sign-push-x86_64-00.json").write_text(
                json.dumps([
                    {"input_hash": "sha256:x0"},
                    {"input_hash": "sha256:xdup"},
                ]),
                encoding="utf-8",
            )
            (sign_dir / "sign-push-x86_64-01.json").write_text(
                json.dumps([
                    {"input_hash": "sha256:x1"},
                    {"input_hash": "sha256:xdup"},
                ]),
                encoding="utf-8",
            )
            (sign_dir / "sign-push-aarch64-00.json").write_text(
                json.dumps([{"input_hash": "sha256:a0"}]),
                encoding="utf-8",
            )

            state_out = t / "state.json"
            gh_out = t / "gh_out.txt"
            args = parser.parse_args([
                "merge-round-state",
                "--round", "2",
                "--arches", "x86_64,aarch64",
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--prev-state", str(prev_state),
                "--out-state", str(state_out),
                "--github-output", str(gh_out),
            ])
            self.assertEqual(cmd_merge_round_state(args), 0)

            state = json.loads(state_out.read_text(encoding="utf-8"))
            arches = state["history"][0]["arches"]
            self.assertEqual(arches["x86_64"]["newly_pushed"], 3)
            self.assertEqual(arches["x86_64"]["remaining_after"], 0)
            self.assertEqual(arches["aarch64"]["newly_pushed"], 1)
            self.assertEqual(arches["aarch64"]["remaining_after"], 0)
            self.assertEqual(state["failed_hashes"]["x86_64"], ["sha256:stillbad"])
            self.assertEqual(list(state["failed_details"]["x86_64"].keys()), ["sha256:stillbad"])
            self.assertEqual(state["failed_hashes"]["aarch64"], [])
            self.assertEqual(state["failed_details"]["aarch64"], {})
            out_kv = dict(line.split("=", 1) for line in gh_out.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv["newly_pushed"], "4")
            self.assertEqual(out_kv["remaining_count"], "0")
            self.assertEqual(out_kv["made_progress"], "true")


class TestPlanWaveModes(unittest.TestCase):
    def _init_repo_with_commits(self, root: Path, timestamps: list[str]) -> list[str]:
        import os
        import subprocess

        repo = root / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
        shas: list[str] = []
        for idx, ts in enumerate(timestamps):
            pkg_dir = repo / "pkgs" / "p" / f"pkg{idx}"
            pkg_dir.mkdir(parents=True, exist_ok=True)
            (pkg_dir / "BUILD.bt").write_text(f'package(name="pkg{idx}", version="1.0")\n', encoding="utf-8")
            env = dict(
                os.environ,
                GIT_AUTHOR_NAME="Test",
                GIT_AUTHOR_EMAIL="test@example.com",
                GIT_COMMITTER_NAME="Test",
                GIT_COMMITTER_EMAIL="test@example.com",
                GIT_AUTHOR_DATE=ts,
                GIT_COMMITTER_DATE=ts,
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True, env=env)
            subprocess.run(
                ["git", "-C", str(repo), "commit", "-m", f"commit {idx}"],
                check=True,
                capture_output=True,
                env=env,
            )
            sha = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "HEAD"],
                check=True,
                text=True,
                capture_output=True,
            ).stdout.strip()
            shas.append(sha)
        return shas

    def _write_mock_bomtree(self, root: Path, graphs_by_sha: dict[str, dict], log_path: Path) -> Path:
        graphs_file = root / "graphs.json"
        graphs_file.write_text(json.dumps(graphs_by_sha), encoding="utf-8")
        mock_bin = root / "mock-bomtree"
        mock_bin.write_text(
            f"""#!{sys.executable}
import json, re, sys
args = sys.argv[1:]
ws_path = args[args.index("-f") + 1]
refs = args[args.index("-f") + 2:]
text = open(ws_path, encoding="utf-8").read()
m = re.search(r'rev\\s*=\\s*"([^"]+)"', text)
sha = m.group(1) if m else ""
with open({json.dumps(str(log_path))}, "a", encoding="utf-8") as logf:
    logf.write(json.dumps({{"sha": sha, "refs": refs}}) + "\\n")
graphs = json.loads(open({json.dumps(str(graphs_file))}, encoding="utf-8").read())
print(json.dumps(graphs[sha]))
""",
            encoding="utf-8",
        )
        mock_bin.chmod(0o755)
        return mock_bin

    def _write_allowlist(self, root: Path) -> Path:
        p = root / "allow.txt"
        p.write_text("MIT\nApache-2.0\n", encoding="utf-8")
        return p

    def test_diff_mode_round1_to_round2_with_pinned_targets(self) -> None:
        from postsubmit_cache import cmd_plan_wave

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            shas = self._init_repo_with_commits(
                t, ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"]
            )
            base_sha, head_sha = shas
            graphs = {
                base_sha: {
                    "roots": ["unchanged"],
                    "nodes": {
                        "unchanged": _node("unchanged", "unchanged", "sha256:u1", lic="MIT"),
                    },
                },
                head_sha: {
                    "roots": ["unchanged", "lib", "app"],
                    "nodes": {
                        "unchanged": _node("unchanged", "unchanged", "sha256:u1", lic="MIT"),
                        "lib": _node("lib", "liba", "sha256:lib1", lic="MIT", runtime_deps=["unchanged"]),
                        "app": _node("app", "appa", "sha256:app1", lic="MIT", runtime_deps=["lib"]),
                    },
                },
            }
            log_path = t / "eval.log"
            mock_bin = self._write_mock_bomtree(t, graphs, log_path)
            allow = self._write_allowlist(t)
            cache_dir = t / "cache"
            (cache_dir / "realisations").mkdir(parents=True)

            out1 = t / "plan1.json"
            shard1_dir = t / "shards1"
            args1 = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "diff",
                "--base", base_sha,
                "--head", head_sha,
                "--check-cache", f"file://{cache_dir}",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--round", "1",
                "--out-json", str(out1),
                "--shard-dir", str(shard1_dir),
            ])
            self.assertEqual(cmd_plan_wave(args1), 0)
            p1 = json.loads(out1.read_text(encoding="utf-8"))
            self.assertEqual(p1["mode"], "diff")
            self.assertEqual(p1["base_sha"], base_sha)
            self.assertEqual(p1["total_allowed"], 2)
            self.assertEqual([i["package"] for i in p1["ready"]], ["liba"])
            self.assertEqual([i["package"] for i in p1["blocked"]], ["appa"])
            self.assertEqual(p1["target_hashes"], ["sha256:app1", "sha256:lib1"])
            self.assertEqual(p1["head_requests"], 2)

            shard_json = json.loads((shard1_dir / "shard-00.json").read_text(encoding="utf-8"))
            self.assertEqual(shard_json["base_sha"], base_sha)

            # Simulate Wave 1 publishing liba to cache.
            (cache_dir / "realisations" / "lib1.json").write_text("{}", encoding="utf-8")
            targets_file = t / "targets.txt"
            targets_file.write_text("\n".join(p1["target_hashes"]) + "\n", encoding="utf-8")

            log_path.write_text("", encoding="utf-8")
            out2 = t / "plan2.json"
            # Round 2 omits --base and uses --target-hashes.
            args2 = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "diff",
                "--head", head_sha,
                "--target-hashes", str(targets_file),
                "--check-cache", f"file://{cache_dir}",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--round", "2",
                "--out-json", str(out2),
            ])
            self.assertEqual(cmd_plan_wave(args2), 0)
            p2 = json.loads(out2.read_text(encoding="utf-8"))
            self.assertEqual(p2["cached_count"], 1)
            self.assertEqual([i["package"] for i in p2["ready"]], ["appa"])
            self.assertEqual(p2["blocked"], [])
            self.assertEqual(p2["remaining_count"], 1)
            # Only head_sha should be evaluated in Round 2.
            eval_calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertEqual([c["sha"] for c in eval_calls], [head_sha])

    def test_max_packages_cap_topo_order(self) -> None:
        from postsubmit_cache import cmd_plan_wave

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (head_sha,) = self._init_repo_with_commits(t, ["2026-01-01T00:00:00Z"])
            graphs = {
                head_sha: {
                    "roots": ["app", "base", "zzz"],
                    "nodes": {
                        "base": _node("base", "zbase", "sha256:base1", lic="MIT"),
                        "app": _node("app", "aapp", "sha256:app1", lic="MIT", runtime_deps=["base"]),
                        "zzz": _node("zzz", "mleaf", "sha256:leaf1", lic="MIT"),
                    },
                }
            }
            mock_bin = self._write_mock_bomtree(t, graphs, t / "eval.log")
            allow = self._write_allowlist(t)
            out = t / "plan.json"
            args = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "all",
                "--head", head_sha,
                "--max-packages", "2",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out),
            ])
            self.assertEqual(cmd_plan_wave(args), 0)
            p = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(p["total_allowed"], 2)
            self.assertEqual(p["deferred_cap_count"], 1)
            # Topo sort picks mleaf and zbase before aapp (which depends on zbase).
            self.assertEqual(p["target_hashes"], ["sha256:base1", "sha256:leaf1"])
            self.assertEqual([i["package"] for i in p["ready"]], ["mleaf", "zbase"])

    def test_explicit_and_all_and_empty_targets_fast_path(self) -> None:
        from postsubmit_cache import cmd_plan_wave

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (head_sha,) = self._init_repo_with_commits(t, ["2026-01-01T00:00:00Z"])
            graphs = {
                head_sha: {
                    "roots": ["app"],
                    "nodes": {
                        "dep": _node("dep", "depa", "sha256:dep1", lic="MIT"),
                        "app": _node("app", "appa", "sha256:app1", lic="MIT", runtime_deps=["dep"]),
                    },
                }
            }
            log_path = t / "eval.log"
            mock_bin = self._write_mock_bomtree(t, graphs, log_path)
            allow = self._write_allowlist(t)

            # Explicit mode selects only roots (appa); depa is out of scope.
            out_exp = t / "exp.json"
            args_exp = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "explicit",
                "--packages", "bomtree#appa:1.0",
                "--head", head_sha,
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out_exp),
            ])
            self.assertEqual(cmd_plan_wave(args_exp), 0)
            pe = json.loads(out_exp.read_text(encoding="utf-8"))
            self.assertEqual(pe["mode"], "explicit")
            self.assertEqual(pe["total_allowed"], 1)
            self.assertEqual([i["package"] for i in pe["ready"]], ["appa"])
            self.assertEqual(pe["target_hashes"], ["sha256:app1"])

            # Round 2 in explicit mode with pinned target_hashes still passes explicit refs.
            targets_exp = t / "targets-exp.txt"
            targets_exp.write_text("sha256:app1\n", encoding="utf-8")
            log_path.write_text("", encoding="utf-8")
            args_exp2 = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "explicit",
                "--packages", "bomtree#appa:1.0",
                "--head", head_sha,
                "--target-hashes", str(targets_exp),
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--round", "2",
                "--out-json", str(t / "exp2.json"),
            ])
            self.assertEqual(cmd_plan_wave(args_exp2), 0)
            eval_calls = [json.loads(line) for line in log_path.read_text().splitlines() if line]
            self.assertEqual(eval_calls[0]["refs"], ["bomtree#appa:1.0"])

            # mode=explicit with packages="all" normalizes to mode=all.
            out_all = t / "all.json"
            args_all = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "explicit",
                "--packages", "all",
                "--head", head_sha,
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out_all),
            ])
            self.assertEqual(cmd_plan_wave(args_all), 0)
            pa = json.loads(out_all.read_text(encoding="utf-8"))
            self.assertEqual(pa["mode"], "all")
            self.assertEqual(pa["total_allowed"], 2)
            self.assertNotIn("target_hashes", pa)

            # Empty pinned targets file skips bomtree eval entirely.
            empty_targets = t / "empty-targets.txt"
            empty_targets.write_text("", encoding="utf-8")
            log_path.write_text("", encoding="utf-8")
            out_empty = t / "empty.json"
            args_empty = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "diff",
                "--head", head_sha,
                "--target-hashes", str(empty_targets),
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--round", "2",
                "--out-json", str(out_empty),
            ])
            self.assertEqual(cmd_plan_wave(args_empty), 0)
            self.assertEqual(log_path.read_text(encoding="utf-8"), "")
            pempty = json.loads(out_empty.read_text(encoding="utf-8"))
            self.assertEqual(pempty["total_allowed"], 0)
            self.assertEqual(pempty["target_hashes"], [])

    def test_backfill_window_and_empty_window_early_exit(self) -> None:
        from postsubmit_cache import cmd_plan_wave

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            old_sha, mid_sha, new_sha = self._init_repo_with_commits(
                t,
                [
                    "2026-01-01T00:00:00Z",  # 3d old
                    "2026-01-03T00:00:00Z",  # 1d old (in [8h, 2d] window)
                    "2026-01-03T22:00:00Z",  # 2h old (too new)
                ],
            )
            graphs = {
                old_sha: {"roots": ["p0"], "nodes": {"p0": _node("p0", "pkg0", "sha256:p0", lic="MIT")}},
                mid_sha: {
                    "roots": ["p0", "p1"],
                    "nodes": {
                        "p0": _node("p0", "pkg0", "sha256:p0", lic="MIT"),
                        "p1": _node("p1", "pkg1", "sha256:p1", lic="MIT"),
                    },
                },
                new_sha: {
                    "roots": ["p0", "p1", "p2"],
                    "nodes": {
                        "p0": _node("p0", "pkg0", "sha256:p0", lic="MIT"),
                        "p1": _node("p1", "pkg1", "sha256:p1", lic="MIT"),
                        "p2": _node("p2", "pkg2", "sha256:p2", lic="MIT"),
                    },
                },
            }
            log_path = t / "eval.log"
            mock_bin = self._write_mock_bomtree(t, graphs, log_path)
            allow = self._write_allowlist(t)

            out_bf = t / "bf.json"
            args_bf = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "backfill",
                "--head", new_sha,
                "--min-age", "8h",
                "--max-age", "2d",
                "--now", "2026-01-04T00:00:00Z",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out_bf),
            ])
            self.assertEqual(cmd_plan_wave(args_bf), 0)
            pbf = json.loads(out_bf.read_text(encoding="utf-8"))
            self.assertEqual(pbf["mode"], "backfill")
            self.assertEqual(pbf["min_sha"], mid_sha)
            self.assertEqual(pbf["max_sha"], old_sha)
            self.assertEqual(pbf["total_allowed"], 1)
            self.assertEqual([i["package"] for i in pbf["ready"]], ["pkg1"])
            self.assertEqual(pbf["target_hashes"], ["sha256:p1"])

            # Empty window (min_age too large -> no commit older than cutoff) skips eval.
            log_path.write_text("", encoding="utf-8")
            out_empty = t / "bf-empty.json"
            args_empty = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "backfill",
                "--head", new_sha,
                "--min-age", "30d",
                "--max-age", "60d",
                "--now", "2026-01-04T00:00:00Z",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out_empty),
            ])
            self.assertEqual(cmd_plan_wave(args_empty), 0)
            self.assertEqual(log_path.read_text(encoding="utf-8"), "")
            pbe = json.loads(out_empty.read_text(encoding="utf-8"))
            self.assertEqual(pbe["total_allowed"], 0)
            self.assertEqual(pbe["target_hashes"], [])

    def test_diff_mode_includes_meta_package(self) -> None:
        from postsubmit_cache import cmd_plan_wave

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            shas = self._init_repo_with_commits(
                t, ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"]
            )
            base_sha, head_sha = shas
            graphs = {
                base_sha: {
                    "roots": ["labwc"],
                    "nodes": {
                        "labwc": _node("labwc", "labwc", "sha256:l1", lic="MIT"),
                    },
                },
                head_sha: {
                    "roots": ["labwc", "desktop"],
                    "nodes": {
                        "labwc": _node("labwc", "labwc", "sha256:l1", lic="MIT"),
                        "desktop": _node(
                            "desktop",
                            "desktop-labwc",
                            "sha256:d1",
                            lic="MIT",
                            kind="meta",
                            runtime_deps=["labwc"],
                        ),
                    },
                },
            }
            mock_bin = self._write_mock_bomtree(t, graphs, t / "eval.log")
            allow = self._write_allowlist(t)
            cache_dir = t / "cache"
            (cache_dir / "realisations").mkdir(parents=True)
            (cache_dir / "realisations" / "l1.json").write_text("{}", encoding="utf-8")

            out = t / "plan-meta.json"
            args = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "diff",
                "--base", base_sha,
                "--head", head_sha,
                "--check-cache", f"file://{cache_dir}",
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--round", "1",
                "--out-json", str(out),
            ])
            self.assertEqual(cmd_plan_wave(args), 0)
            plan = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(plan["total_allowed"], 1)
            self.assertEqual([i["package"] for i in plan["ready"]], ["desktop-labwc"])
            self.assertEqual(plan["target_hashes"], ["sha256:d1"])


class TestRunBuildStreaming(unittest.TestCase):
    def test_captures_bounded_stderr_tail_and_truncates(self) -> None:
        from postsubmit_cache import MAX_ERROR_TAIL_CHARS, MAX_ERROR_TAIL_LINES, run_build_streaming

        script = (
            "import sys; "
            "print('{\"ok\":true}'); "
            "[sys.stderr.write(f'err-line-{i:03d}\\n') for i in range(60)]; "
            "sys.exit(7)"
        )
        rc, stdout, last_err, tail = run_build_streaming([sys.executable, "-c", script])
        self.assertEqual(rc, 7)
        self.assertEqual(stdout.strip(), '{"ok":true}')
        self.assertEqual(last_err, "err-line-059")
        lines = tail.splitlines()
        self.assertEqual(len(lines), MAX_ERROR_TAIL_LINES)
        self.assertEqual(lines[0], "err-line-020")
        self.assertEqual(lines[-1], "err-line-059")

        long_script = f"import sys; sys.stderr.write('x' * {MAX_ERROR_TAIL_CHARS + 500} + '\\n')"
        rc2, _, _, long_tail = run_build_streaming([sys.executable, "-c", long_script])
        self.assertEqual(rc2, 0)
        self.assertTrue(long_tail.startswith("... (truncated)\n"))
        self.assertEqual(len(long_tail), len("... (truncated)\n") + MAX_ERROR_TAIL_CHARS)


class TestBuildTimeHelpers(unittest.TestCase):
    def test_format_duration(self) -> None:
        from postsubmit_cache import format_duration

        self.assertEqual(format_duration(None), "—")
        self.assertEqual(format_duration(-1), "—")
        self.assertEqual(format_duration(0), "0.0s")
        self.assertEqual(format_duration(4.25), "4.2s")
        self.assertEqual(format_duration(42.4), "42s")
        self.assertEqual(format_duration(42.4, precise=True), "42.4s")
        self.assertEqual(format_duration(60), "1m00s")
        self.assertEqual(format_duration(125.6), "2m06s")
        self.assertEqual(format_duration(3600), "1h00m")
        self.assertEqual(format_duration(3600, precise=True), "1h00m00s")
        self.assertEqual(format_duration(3665), "1h01m05s")

    def test_build_time_key_and_lookup_fallback(self) -> None:
        from postsubmit_cache import build_time_key, lookup_build_time

        self.assertEqual(build_time_key("jq"), "jq")
        self.assertEqual(build_time_key("ffmpeg", ["z", "a", "a", " "]), "ffmpeg[a,z]")
        entries = {
            "ffmpeg": {"seconds": 120.0},
            "ffmpeg[a,z]": {"seconds": 240.0},
        }
        self.assertEqual(lookup_build_time("ffmpeg", ["z", "a"], entries), (240.0, "history"))
        self.assertEqual(lookup_build_time("ffmpeg", ["other"], entries), (120.0, "package"))
        self.assertEqual(lookup_build_time("unknown", [], entries, default_seconds=75.0), (75.0, "default"))

    def test_load_save_and_corrupt_resilience(self) -> None:
        from postsubmit_cache import load_build_times, save_build_times

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x86_64" / "build-times-x86_64.json"
            self.assertEqual(load_build_times(str(p)), {})
            self.assertEqual(load_build_times(None), {})

            entries = {"zlib": {"seconds": 12.5, "samples": 2}}
            save_build_times(p, "x86_64", entries, updated_at="2026-01-01T00:00:00Z")
            self.assertEqual(load_build_times(str(p)), entries)

            p.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(load_build_times(str(p)), {})

            p.write_text("[]", encoding="utf-8")
            self.assertEqual(load_build_times(str(p)), {})

            p.write_text("", encoding="utf-8")
            self.assertEqual(load_build_times(str(p)), {})

    def test_merge_build_time_samples_ewma(self) -> None:
        from postsubmit_cache import merge_build_time_samples

        entries: dict[str, dict] = {}
        merged = merge_build_time_samples(
            entries,
            [
                {"package": "jq", "version": "1.7", "features": [], "build_seconds": 10.0},
                {"package": "bad0", "version": "1.0", "build_seconds": 0},
                {"package": "badneg", "version": "1.0", "build_seconds": -5},
                {"package": "curl", "version": "8.0", "features": ["http3", "tls"], "duration_ms": 20000},
                {"package": "", "version": "1.0", "build_seconds": 5.0},
            ],
            now_iso="2026-01-01T00:00:00Z",
        )
        self.assertEqual(merged, 2)
        self.assertEqual(entries["jq"]["seconds"], 10.0)
        self.assertEqual(entries["jq"]["samples"], 1)
        self.assertEqual(entries["curl[http3,tls]"]["seconds"], 20.0)

        merged2 = merge_build_time_samples(
            entries,
            [{"package": "jq", "version": "1.8", "build_seconds": 20.0}],
            now_iso="2026-01-02T00:00:00Z",
        )
        self.assertEqual(merged2, 1)
        # EWMA: 0.6 * 20.0 + 0.4 * 10.0 = 16.0
        self.assertEqual(entries["jq"]["seconds"], 16.0)
        self.assertEqual(entries["jq"]["last_seconds"], 20.0)
        self.assertEqual(entries["jq"]["samples"], 2)
        self.assertEqual(entries["jq"]["last_version"], "1.8")


class TestTimeAwarePackShards(unittest.TestCase):
    def _mk_items(self, specs: list[tuple[str, float]]) -> tuple[list[dict], dict[str, dict]]:
        items = []
        bt: dict[str, dict] = {}
        for name, sec in specs:
            items.append(
                {
                    "package": name,
                    "version": "1.0",
                    "ref": f"bomtree#{name}:1.0",
                    "new_input_hash": f"sha256:{name}",
                    "features": [],
                }
            )
            bt[name] = {"seconds": sec}
        return items, bt

    def test_fast_packages_pack_into_single_shard(self) -> None:
        items, bt = self._mk_items([(f"fast-{i:02d}", 20.0) for i in range(10)])
        shards = pack_shards(items, max_shards=10, build_times=bt, min_shard_seconds=300.0)
        self.assertEqual(len(shards), 1)
        self.assertEqual(len(shards[0]), 10)

    def test_twenty_30s_packages_pack_into_two_balanced_shards(self) -> None:
        items, bt = self._mk_items([(f"pkg-{i:02d}", 30.0) for i in range(20)])
        shards = pack_shards(items, max_shards=10, build_times=bt, min_shard_seconds=300.0)
        self.assertEqual(len(shards), 2)
        self.assertEqual([len(s) for s in shards], [10, 10])

    def test_one_huge_plus_fast_packages_does_not_explode(self) -> None:
        specs = [("huge", 3600.0)] + [(f"fast-{i:02d}", 20.0) for i in range(10)]
        items, bt = self._mk_items(specs)
        # Effective total = 300 + 10*20 = 500 -> floor(500/300) = 1 shard.
        shards = pack_shards(items, max_shards=50, build_times=bt, min_shard_seconds=300.0)
        self.assertEqual(len(shards), 1)
        # Shortest-first within shard puts fast packages before huge.
        self.assertEqual(shards[0][-1]["package"], "huge")
        self.assertTrue(all(it["package"].startswith("fast-") for it in shards[0][:-1]))

    def test_two_huge_plus_medium_balances_and_orders_heaviest_shard_first(self) -> None:
        specs = [("huge-a", 3600.0), ("huge-b", 3000.0)] + [(f"med-{i}", 120.0) for i in range(4)]
        items, bt = self._mk_items(specs)
        # Effective total = 300+300+4*120 = 1080 -> floor(1080/300) = 3 shards.
        shards = pack_shards(items, max_shards=10, build_times=bt, min_shard_seconds=300.0)
        self.assertEqual(len(shards), 3)
        loads = [sum(bt[it["package"]]["seconds"] for it in s) for s in shards]
        # Heaviest shard is shard 00.
        self.assertEqual(loads, sorted(loads, reverse=True))
        # Huge packages placed on separate shards.
        huge_shards = [idx for idx, s in enumerate(shards) if any(it["package"].startswith("huge") for it in s)]
        self.assertEqual(len(huge_shards), 2)
        # Within every shard, shortest-first ordering holds.
        for s in shards:
            secs = [bt[it["package"]]["seconds"] for it in s]
            self.assertEqual(secs, sorted(secs))

    def test_shared_unallowlisted_dep_colocates(self) -> None:
        items, bt = self._mk_items([("big-1", 300.0), ("big-2", 500.0), ("a", 100.0), ("b", 100.0)])
        dep_map = {
            "sha256:a": ["sha256:u1"],
            "sha256:b": ["sha256:u1"],
        }
        lic_map = {"sha256:u1": {"package": "unallow", "features": []}}
        bt["unallow"] = {"seconds": 600.0}
        # Effective total = 300 + 300 + 100 + 100 = 800 -> 2 shards.
        # LPT: big-2 (500) -> s0, big-1 (300) -> s1, a (100+600) -> s1 (1000).
        # For b: s1 costs 1000+100+0 = 1100 vs s0 500+100+600 = 1200 -> b co-locates with a on s1.
        shards = pack_shards(
            items,
            max_shards=2,
            unallowlisted_by_hash=dep_map,
            build_times=bt,
            min_shard_seconds=300.0,
            license_by_input_hash=lic_map,
        )
        self.assertEqual(len(shards), 2)
        shard_sets = [{it["package"] for it in s} for s in shards]
        self.assertIn({"big-1", "a", "b"}, shard_sets)
        self.assertIn({"big-2"}, shard_sets)


class TestPlanWaveBuildTimes(unittest.TestCase):
    def test_plan_wave_uses_build_times_and_min_shard_minutes(self) -> None:
        from postsubmit_cache import cmd_plan_wave, save_build_times

        helper = TestPlanWaveModes()
        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            (head_sha,) = helper._init_repo_with_commits(t, ["2026-01-01T00:00:00Z"])
            nodes = {
                f"n{i}": _node(f"n{i}", f"pkg{i}", f"sha256:h{i}", lic="MIT")
                for i in range(6)
            }
            graphs = {head_sha: {"roots": list(nodes.keys()), "nodes": nodes}}
            mock_bin = helper._write_mock_bomtree(t, graphs, t / "eval.log")
            allow = helper._write_allowlist(t)
            bt_path = t / "build-times-x86_64.json"
            # 5 known at 20s + 1 unknown at default 60s = 160s total (< 300s -> 1 shard).
            save_build_times(bt_path, "x86_64", {f"pkg{i}": {"seconds": 20.0} for i in range(5)})

            out_json = t / "plan.json"
            out_matrix = t / "matrix.json"
            shard_dir = t / "shards"
            summary = t / "summary.md"
            args = parser.parse_args([
                "plan-wave",
                "--repo", str(t / "repo"),
                "--allowlist", str(allow),
                "--mode", "all",
                "--head", head_sha,
                "--max-shards", "10",
                "--min-shard-minutes", "5",
                "--default-build-seconds", "60",
                "--build-times", str(bt_path),
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--out-json", str(out_json),
                "--out-matrix", str(out_matrix),
                "--shard-dir", str(shard_dir),
                "--summary", str(summary),
            ])
            self.assertEqual(cmd_plan_wave(args), 0)
            plan = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(plan["shard_count"], 1)
            self.assertEqual(plan["est_total_seconds"], 160.0)
            self.assertEqual(plan["known_build_times_count"], 5)
            self.assertEqual(plan["min_shard_minutes"], 5.0)
            matrix = json.loads(out_matrix.read_text(encoding="utf-8"))
            self.assertEqual(matrix, [{"shard": "00", "count": 6, "est_seconds": 160.0}])
            shard0 = json.loads((shard_dir / "shard-00.json").read_text(encoding="utf-8"))
            by_pkg = {it["package"]: it for it in shard0["allowed"]}
            self.assertEqual(by_pkg["pkg0"]["est_seconds"], 20.0)
            self.assertEqual(by_pkg["pkg0"]["est_source"], "history")
            self.assertEqual(by_pkg["pkg5"]["est_seconds"], 60.0)
            self.assertEqual(by_pkg["pkg5"]["est_source"], "default")
            summary_txt = summary.read_text(encoding="utf-8")
            self.assertIn("Estimated compile time:", summary_txt)
            self.assertIn("| Shard | Packages | Est. Build Time | Slowest Packages |", summary_txt)


class TestBuildAndPushDurations(unittest.TestCase):
    def _write_mock_build_bomtree(self, root: Path, responses_by_ref: dict[str, dict]) -> Path:
        resp_file = root / "responses.json"
        resp_file.write_text(json.dumps(responses_by_ref), encoding="utf-8")
        mock_bin = root / "mock-bomtree"
        mock_bin.write_text(
            f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
if args[0] == "build":
    ref = args[-1]
    data = json.loads(open({json.dumps(str(resp_file))}, encoding="utf-8").read())
    entry = data[ref]
    rc = entry.get("rc", 0)
    if entry.get("stderr"):
        sys.stderr.write(entry["stderr"] + "\\n")
    if "stdout" in entry:
        print(json.dumps(entry["stdout"]))
    sys.exit(rc)
if args[0] == "cache" and args[1] == "push":
    print("pushed")
    sys.exit(0)
sys.exit(1)
""",
            encoding="utf-8",
        )
        mock_bin.chmod(0o755)
        return mock_bin

    def test_records_duration_ms_only_for_built_nodes(self) -> None:
        from postsubmit_cache import cmd_build_and_push

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            responses = {
                "bomtree#app:1.0": {
                    "rc": 0,
                    "stdout": {
                        "order": ["dep", "cached", "app"],
                        "nodes": {
                            "dep": {
                                "kind": "binary",
                                "package": "dep",
                                "version": "1.0",
                                "input_hash": "sha256:dep1",
                                "status": "built",
                                "duration_ms": 4200,
                                "outputs": {"out": "sha256:od"},
                            },
                            "cached": {
                                "kind": "binary",
                                "package": "cached",
                                "version": "1.0",
                                "input_hash": "sha256:cac1",
                                "status": "substituted",
                                "duration_ms": 150,
                                "outputs": {"out": "sha256:oc"},
                            },
                            "app": {
                                "kind": "binary",
                                "package": "app",
                                "version": "1.0",
                                "input_hash": "sha256:app1",
                                "status": "built",
                                "duration_ms": 12500,
                                "outputs": {"out": "sha256:oa"},
                            },
                        },
                    },
                },
                "bomtree#ec:1.0": {
                    "rc": 0,
                    "stdout": {
                        "order": ["ec"],
                        "nodes": {
                            "ec": {
                                "kind": "binary",
                                "package": "ec",
                                "version": "1.0",
                                "input_hash": "sha256:ec1",
                                "status": "early_cutoff",
                                "duration_ms": 999,
                                "outputs": {"out": "sha256:oe"},
                            },
                        },
                    },
                },
                "bomtree#fail:1.0": {
                    "rc": 1,
                    "stderr": "compile error",
                },
            }
            mock_bin = self._write_mock_build_bomtree(t, responses)
            plan_path = t / "shard.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "mode": "wave",
                        "head_sha": "deadbeef",
                        "allowlist": ["MIT"],
                        "allowed": [
                            {
                                "package": "app",
                                "version": "1.0",
                                "ref": "bomtree#app:1.0",
                                "license": "MIT",
                                "features": ["ssl"],
                                "new_input_hash": "sha256:app1",
                                "est_seconds": 10.0,
                                "est_source": "history",
                            },
                            {
                                "package": "ec",
                                "version": "1.0",
                                "ref": "bomtree#ec:1.0",
                                "license": "MIT",
                                "features": [],
                                "new_input_hash": "sha256:ec1",
                            },
                            {
                                "package": "fail",
                                "version": "1.0",
                                "ref": "bomtree#fail:1.0",
                                "license": "MIT",
                                "features": [],
                                "new_input_hash": "sha256:fail1",
                            },
                        ],
                        "skipped": [],
                        "license_by_input_hash": {
                            "sha256:dep1": {"package": "dep", "version": "1.0", "ref": "bomtree#dep:1.0", "license": "MIT", "features": ["asm"]},
                            "sha256:app1": {"package": "app", "version": "1.0", "ref": "bomtree#app:1.0", "license": "MIT", "features": ["ssl"]},
                            "sha256:ec1": {"package": "ec", "version": "1.0", "ref": "bomtree#ec:1.0", "license": "MIT", "features": []},
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_json = t / "result.json"
            summary = t / "summary.md"
            args = parser.parse_args([
                "build-and-push",
                "--plan-json", str(plan_path),
                "--repo", str(t),
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--cache", "file:///unused",
                "--unsigned",
                "--keys", str(t / "keys.bt"),
                "--continue-on-error",
                "--out-json", str(out_json),
                "--summary", str(summary),
            ])
            self.assertEqual(cmd_build_and_push(args), 0)
            res = json.loads(out_json.read_text(encoding="utf-8"))
            bt_by_pkg = {b["package"]: b for b in res["build_times"]}
            self.assertEqual(set(bt_by_pkg.keys()), {"dep", "app"})
            self.assertEqual(bt_by_pkg["dep"]["duration_ms"], 4200)
            self.assertEqual(bt_by_pkg["dep"]["features"], ["asm"])
            self.assertEqual(bt_by_pkg["dep"]["role"], "dependency")
            self.assertEqual(bt_by_pkg["app"]["duration_ms"], 12500)
            self.assertEqual(bt_by_pkg["app"]["features"], ["ssl"])
            self.assertEqual(bt_by_pkg["app"]["role"], "target")
            self.assertEqual(res["total_build_seconds"], 16.7)
            pushed_by_pkg = {p["package"]: p for p in res["pushed"]}
            self.assertEqual(pushed_by_pkg["app"]["build_seconds"], 12.5)
            summary_txt = summary.read_text(encoding="utf-8")
            self.assertIn("| Package | Ref | Role | Status | Build Time | License | Input Hash |", summary_txt)
            self.assertIn("12.5s", summary_txt)

    def test_wall_clock_fallback_only_when_target_is_sole_built_node(self) -> None:
        from postsubmit_cache import cmd_build_and_push

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            responses = {
                "bomtree#solo:1.0": {
                    "rc": 0,
                    "stdout": {
                        "order": ["cached_dep", "solo"],
                        "nodes": {
                            "cached_dep": {
                                "kind": "binary",
                                "package": "cached_dep",
                                "version": "1.0",
                                "input_hash": "sha256:cd1",
                                "status": "substituted",
                                "outputs": {"out": "sha256:ocd"},
                            },
                            "solo": {
                                "kind": "binary",
                                "package": "solo",
                                "version": "1.0",
                                "input_hash": "sha256:solo1",
                                "status": "built",
                                "outputs": {"out": "sha256:osolo"},
                            },
                        },
                    },
                },
                "bomtree#multi:1.0": {
                    "rc": 0,
                    "stdout": {
                        "order": ["new_dep", "multi"],
                        "nodes": {
                            "new_dep": {
                                "kind": "binary",
                                "package": "new_dep",
                                "version": "1.0",
                                "input_hash": "sha256:nd1",
                                "status": "built",
                                "outputs": {"out": "sha256:ond"},
                            },
                            "multi": {
                                "kind": "binary",
                                "package": "multi",
                                "version": "1.0",
                                "input_hash": "sha256:multi1",
                                "status": "built",
                                "outputs": {"out": "sha256:omulti"},
                            },
                        },
                    },
                },
            }
            mock_bin = self._write_mock_build_bomtree(t, responses)
            plan_path = t / "shard.json"
            plan_path.write_text(
                json.dumps(
                    {
                        "mode": "wave",
                        "head_sha": "deadbeef",
                        "allowlist": ["MIT"],
                        "allowed": [
                            {"package": "solo", "version": "1.0", "ref": "bomtree#solo:1.0", "license": "MIT", "new_input_hash": "sha256:solo1"},
                            {"package": "multi", "version": "1.0", "ref": "bomtree#multi:1.0", "license": "MIT", "new_input_hash": "sha256:multi1"},
                        ],
                        "skipped": [],
                        "license_by_input_hash": {
                            "sha256:solo1": {"package": "solo", "version": "1.0", "ref": "bomtree#solo:1.0", "license": "MIT"},
                            "sha256:nd1": {"package": "new_dep", "version": "1.0", "ref": "bomtree#new_dep:1.0", "license": "MIT"},
                            "sha256:multi1": {"package": "multi", "version": "1.0", "ref": "bomtree#multi:1.0", "license": "MIT"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_json = t / "result.json"
            args = parser.parse_args([
                "build-and-push",
                "--plan-json", str(plan_path),
                "--repo", str(t),
                "--bomtree", str(mock_bin),
                "--store", str(t / "store"),
                "--arch", "x86_64",
                "--cache", "file:///unused",
                "--unsigned",
                "--keys", str(t / "keys.bt"),
                "--out-json", str(out_json),
            ])
            self.assertEqual(cmd_build_and_push(args), 0)
            res = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual([b["package"] for b in res["build_times"]], ["solo"])
            self.assertGreater(res["build_times"][0]["duration_ms"], 0)


class TestMergeRoundStateBuildTimes(unittest.TestCase):
    def test_merges_per_arch_build_times_and_emits_outputs(self) -> None:
        from postsubmit_cache import cmd_merge_round_state, load_build_times, save_build_times

        parser = build_parser()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            plan_dir = t / "plans"
            res_dir = t / "results"
            sign_dir = t / "sign"
            bt_dir = t / "bt"
            plan_dir.mkdir()
            res_dir.mkdir()
            sign_dir.mkdir()
            (plan_dir / "plan-wave-x86_64.json").write_text(
                json.dumps({"total_allowed": 2, "cached_count": 0, "ready_count": 2, "shard_count": 1, "blocked_count": 0}),
                encoding="utf-8",
            )
            (plan_dir / "plan-wave-aarch64.json").write_text(
                json.dumps({"total_allowed": 1, "cached_count": 1, "ready_count": 0, "shard_count": 0, "blocked_count": 0}),
                encoding="utf-8",
            )
            save_build_times(
                bt_dir / "x86_64" / "build-times-x86_64.json",
                "x86_64",
                {"jq": {"seconds": 10.0, "samples": 1}},
            )
            (res_dir / "result-x86_64-00.json").write_text(
                json.dumps(
                    {
                        "failed": [],
                        "deferred_time": [],
                        "build_times": [
                            {"package": "jq", "version": "1.8", "features": [], "input_hash": "sha256:jq1", "build_seconds": 20.0},
                            {"package": "llvm", "version": "19", "features": [], "input_hash": "sha256:ll1", "build_seconds": 600.0},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Duplicate input_hash in second shard should be deduplicated.
            (res_dir / "result-x86_64-01.json").write_text(
                json.dumps(
                    {
                        "failed": [],
                        "deferred_time": [],
                        "build_times": [
                            {"package": "jq", "version": "1.8", "features": [], "input_hash": "sha256:jq1", "build_seconds": 20.0},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (sign_dir / "sign-push-x86_64.json").write_text(
                json.dumps([{"input_hash": "sha256:jq1"}]),
                encoding="utf-8",
            )
            gh_out = t / "gh_out.txt"
            state_out = t / "state.json"
            summary = t / "summary.md"
            args = parser.parse_args([
                "merge-round-state",
                "--round", "1",
                "--arches", "x86_64,aarch64",
                "--plan-dir", str(plan_dir),
                "--results-dir", str(res_dir),
                "--sign-dir", str(sign_dir),
                "--build-times-dir", str(bt_dir),
                "--out-state", str(state_out),
                "--github-output", str(gh_out),
                "--summary", str(summary),
            ])
            self.assertEqual(cmd_merge_round_state(args), 0)
            out_kv = dict(line.split("=", 1) for line in gh_out.read_text().splitlines() if "=" in line)
            self.assertEqual(out_kv["build_times_updated_x86_64"], "true")
            self.assertEqual(out_kv["build_times_updated_aarch64"], "false")

            x86_bt = load_build_times(str(bt_dir / "x86_64" / "build-times-x86_64.json"))
            # EWMA: 0.6*20 + 0.4*10 = 16.0 (only applied once despite duplicate hash across shards).
            self.assertEqual(x86_bt["jq"]["seconds"], 16.0)
            self.assertEqual(x86_bt["jq"]["samples"], 2)
            self.assertEqual(x86_bt["llvm"]["seconds"], 600.0)
            self.assertFalse((bt_dir / "aarch64" / "build-times-aarch64.json").exists())

            state = json.loads(state_out.read_text(encoding="utf-8"))
            x86_hist = state["history"][0]["arches"]["x86_64"]
            self.assertEqual(x86_hist["build_time_samples"], 2)
            self.assertEqual(x86_hist["total_build_seconds"], 620.0)
            self.assertEqual([s["package"] for s in x86_hist["slowest_builds"]], ["llvm", "jq"])
            summary_txt = summary.read_text(encoding="utf-8")
            self.assertIn("Compile Time", summary_txt)
            self.assertIn("Slowest Compiles — Round 1", summary_txt)
            self.assertIn("llvm:19", summary_txt)


class TestPresubmitChangedEstimates(unittest.TestCase):
    def test_cli_with_and_without_build_times(self) -> None:
        import subprocess
        from postsubmit_cache import save_build_times

        helper = TestPlanWaveModes()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            base_sha, head_sha = helper._init_repo_with_commits(
                t, ["2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"]
            )
            graphs = {
                base_sha: {
                    "roots": [],
                    "nodes": {},
                },
                head_sha: {
                    "roots": ["feat", "fb", "unk"],
                    "nodes": {
                        "feat": {
                            "kind": "binary",
                            "package": "ffmpeg",
                            "version": "7.1",
                            "input_hash": "sha256:ff1",
                            "features": {"a": True, "b": True},
                            "build_deps": [],
                            "runtime_deps": [],
                        },
                        "fb": {
                            "kind": "binary",
                            "package": "curl",
                            "version": "8.0",
                            "input_hash": "sha256:cu1",
                            "features": {"http3": True},
                            "build_deps": [],
                            "runtime_deps": [],
                        },
                        "unk": {
                            "kind": "binary",
                            "package": "brandnew",
                            "version": "1.0",
                            "input_hash": "sha256:bn1",
                            "features": {},
                            "build_deps": [],
                            "runtime_deps": [],
                        },
                    },
                },
            }
            mock_bin = helper._write_mock_bomtree(t, graphs, t / "eval.log")
            bt_path = t / "build-times-x86_64.json"
            save_build_times(
                bt_path,
                "x86_64",
                {
                    "ffmpeg[a,b]": {"seconds": 180.0, "samples": 2},
                    "curl": {"seconds": 45.0, "samples": 1},
                },
            )

            out_json = t / "changed.json"
            summary_est = t / "summary-est.md"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "presubmit_changed.py"),
                    "--repo", str(t / "repo"),
                    "--base", base_sha,
                    "--head", head_sha,
                    "--bomtree", str(mock_bin),
                    "--store", str(t / "store"),
                    "--arch", "x86_64",
                    "--build-times", str(bt_path),
                    "--out-json", str(out_json),
                    "--summary", str(summary_est),
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["est_known_seconds"], 225.0)
            self.assertEqual(report["known_build_times_count"], 2)
            self.assertEqual(report["unknown_build_times_count"], 1)
            by_pkg = {it["package"]: it for it in report["changed"]}
            self.assertEqual(by_pkg["ffmpeg"]["est_seconds"], 180.0)
            self.assertEqual(by_pkg["ffmpeg"]["est_source"], "history")
            self.assertEqual(by_pkg["curl"]["est_seconds"], 45.0)
            self.assertEqual(by_pkg["curl"]["est_source"], "package")
            self.assertIsNone(by_pkg["brandnew"]["est_seconds"])
            self.assertEqual(by_pkg["brandnew"]["est_source"], "unknown")

            summary_txt = summary_est.read_text(encoding="utf-8")
            self.assertIn("- **Estimated build time:** >= 3m45s (2/3 known; 1 unknown)", summary_txt)
            self.assertIn("| Package | Ref | Direct | Est. Build Time | Old Input Hash | New Input Hash |", summary_txt)
            self.assertIn("3m00s", summary_txt)
            self.assertIn("45s", summary_txt)
            self.assertIn("| — |", summary_txt)
            self.assertIn("est=3m45s known_timings=2/3", proc.stdout)
            self.assertIn("[est 3m00s]", proc.stdout)
            self.assertIn("[est unknown]", proc.stdout)

            # Without --build-times, preserves the legacy 5-column table (used by presubmit-hash-limit.yml).
            out_legacy = t / "changed-legacy.json"
            summary_legacy = t / "summary-legacy.md"
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "presubmit_changed.py"),
                    "--repo", str(t / "repo"),
                    "--base", base_sha,
                    "--head", head_sha,
                    "--bomtree", str(mock_bin),
                    "--store", str(t / "store"),
                    "--arch", "x86_64",
                    "--out-json", str(out_legacy),
                    "--summary", str(summary_legacy),
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            legacy_report = json.loads(out_legacy.read_text(encoding="utf-8"))
            self.assertNotIn("est_known_seconds", legacy_report)
            legacy_txt = summary_legacy.read_text(encoding="utf-8")
            self.assertNotIn("Estimated build time", legacy_txt)
            self.assertIn("| Package | Ref | Direct | Old Input Hash | New Input Hash |", legacy_txt)


class TestCacheOverrideProfiles(unittest.TestCase):
    def test_render_workspace_bt_without_and_with_overrides(self) -> None:
        plain = render_workspace_bt("file:///tmp/repo", "abc123")
        self.assertIn('url = "file:///tmp/repo"', plain)
        self.assertIn('rev = "abc123"', plain)
        self.assertNotIn("overrides", plain)

        ov = render_workspace_bt(
            "file:///tmp/repo",
            "abc123",
            [{"target": "bomtree#mesa", "replacement": "bomtree#mesa[-llvm]"}],
        )
        self.assertIn("overrides = [", ov)
        self.assertIn(
            'override(target = "bomtree#mesa", replacement = "bomtree#mesa[-llvm]"),',
            ov,
        )

    def test_load_real_cache_profiles(self) -> None:
        profiles_path = REPO_ROOT / ".github" / "cache-profiles.json"
        profiles = load_cache_profiles(str(REPO_ROOT), "HEAD", str(profiles_path))
        self.assertEqual(len(profiles), 1)
        prof = profiles[0]
        self.assertEqual(prof["name"], "mesa-no-llvm")
        self.assertEqual(
            prof["overrides"],
            [{"target": "bomtree#mesa", "replacement": "bomtree#mesa[-llvm]"}],
        )
        self.assertEqual(
            prof["roots"],
            ["bomtree#desktop-labwc", "bomtree#desktop-sway", "bomtree#epiphany"],
        )

    def test_merge_profile_nodes_and_wave_scheduling(self) -> None:
        ov = [{"target": "bomtree#mesa", "replacement": "bomtree#mesa[-llvm]"}]
        base_nodes = {
            "glibc": {
                "kind": "binary",
                "package": "glibc",
                "version": "2.44",
                "license": "LGPL-2.1-or-later",
                "input_hash": "sha256:aaa1",
                "features": {},
                "build_deps": [],
                "runtime_deps": [],
            },
            "mesa": {
                "kind": "binary",
                "package": "mesa",
                "version": "26.3.3",
                "license": "MIT",
                "input_hash": "sha256:bbb1",
                "features": {"llvm": True},
                "build_deps": [],
                "runtime_deps": ["glibc"],
            },
            "webkitgtk": {
                "kind": "binary",
                "package": "webkitgtk",
                "version": "2.54.6",
                "license": "LGPL-2.1-or-later",
                "input_hash": "sha256:ccc1",
                "features": {},
                "build_deps": [],
                "runtime_deps": ["glibc", "mesa"],
            },
        }
        profile_nodes = {
            "glibc": dict(base_nodes["glibc"]),
            "mesa": {
                "kind": "binary",
                "package": "mesa",
                "version": "26.3.3",
                "license": "MIT",
                "input_hash": "sha256:bbb2",
                "features": {"llvm": False},
                "build_deps": [],
                "runtime_deps": ["glibc"],
            },
            "webkitgtk": {
                "kind": "binary",
                "package": "webkitgtk",
                "version": "2.54.6",
                "license": "LGPL-2.1-or-later",
                "input_hash": "sha256:ccc2",
                "features": {},
                "build_deps": [],
                "runtime_deps": ["glibc", "mesa"],
            },
        }

        merged = merge_profile_nodes(base_nodes, "mesa-no-llvm", ov, profile_nodes)
        # Default nodes preserved without overwriting.
        self.assertEqual(merged["mesa"]["input_hash"], "sha256:bbb1")
        self.assertEqual(merged["webkitgtk"]["input_hash"], "sha256:ccc1")
        self.assertNotIn("overrides", merged["webkitgtk"])
        # Shared unchanged glibc reused rather than duplicated.
        self.assertNotIn("profile:mesa-no-llvm::glibc", merged)
        # Overridden nodes added under profile prefix with rewritten deps.
        self.assertIn("profile:mesa-no-llvm::mesa", merged)
        self.assertIn("profile:mesa-no-llvm::webkitgtk", merged)
        ov_webkit = merged["profile:mesa-no-llvm::webkitgtk"]
        self.assertEqual(ov_webkit["input_hash"], "sha256:ccc2")
        self.assertEqual(ov_webkit["runtime_deps"], ["glibc", "profile:mesa-no-llvm::mesa"])
        self.assertEqual(ov_webkit["overrides"], ov)
        self.assertEqual(ov_webkit["profile"], "mesa-no-llvm")

        allowset = frozenset({"MIT", "LGPL-2.1-or-later"})
        # Wave 1: default graph already cached; mesa[-llvm] ready, overridden webkitgtk blocked on mesa[-llvm].
        w1 = compute_wave(merged, allowset, {"sha256:aaa1", "sha256:bbb1", "sha256:ccc1"}, set())
        self.assertEqual([it["ref"] for it in w1["ready"]], ["bomtree#mesa:26.3.3[-llvm]"])
        self.assertEqual(w1["ready"][0]["overrides"], ov)
        self.assertEqual(w1["ready"][0]["profile"], "mesa-no-llvm")
        self.assertEqual([it["new_input_hash"] for it in w1["blocked"]], ["sha256:ccc2"])

        # Wave 2: once mesa[-llvm] is cached, overridden webkitgtk becomes ready carrying overrides.
        w2 = compute_wave(
            merged,
            allowset,
            {"sha256:aaa1", "sha256:bbb1", "sha256:ccc1", "sha256:bbb2"},
            set(),
        )
        self.assertEqual([it["new_input_hash"] for it in w2["ready"]], ["sha256:ccc2"])
        self.assertEqual(w2["ready"][0]["overrides"], ov)
        self.assertEqual(w2["ready"][0]["profile"], "mesa-no-llvm")


if __name__ == "__main__":
    unittest.main()
