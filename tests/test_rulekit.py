"""规则编译、三值评估、补件、冲突、授权与签发凭据的行为测试。"""

from __future__ import annotations

import json
import tempfile
import textwrap
import unittest
from datetime import date
from pathlib import Path

from rulekit.engine import (
    Engine,
    load_applications,
    load_routes,
    load_signoffs,
)
from rulekit.policy import compile_directory, compile_paths

ROOT = Path(__file__).resolve().parent.parent


def build_engine(applications=None, routes=None, signoffs=None, policy_dir=None):
    bundle = compile_directory(policy_dir or ROOT / "policies")
    return Engine(
        bundle,
        load_routes(routes or ROOT / "dispatch.json"),
        applications if isinstance(applications, list) else load_applications(applications or ROOT / "applications.json"),
        signoffs if isinstance(signoffs, list) else load_signoffs(signoffs or ROOT / "signoffs.json"),
    )


class PolicyFilesMixin:
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.files = []

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, body):
        path = self.dir / name
        path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
        self.files.append(str(path))
        return str(path)

    def compile(self):
        return compile_paths(self.files)


class CompilationTest(PolicyFilesMixin, unittest.TestCase):
    def test_unknown_name_reported(self):
        self.write(
            "a.rule",
            """
            package p@1
            fact shared: bool
            rule r pipe when ghost -> approve reason "x"
            """,
        )
        bundle = self.compile()
        codes = {d.code for d in bundle.diagnostics}
        self.assertIn("unknown-name", codes)
        self.assertFalse(bundle.packages["p@1"].valid)

    def test_type_mismatch_reported(self):
        self.write(
            "a.rule",
            """
            package p@1
            fact shared: bool
            fact survey: enum(standard, repeat)
            rule r pipe when survey -> review reason "x"
            """,
        )
        bundle = self.compile()
        self.assertIn("type-mismatch", {d.code for d in bundle.diagnostics})

    def test_enum_literal_outside_domain(self):
        self.write(
            "a.rule",
            """
            package p@1
            fact survey: enum(standard, repeat)
            rule r pipe when survey == "waived" -> review reason "x"
            """,
        )
        bundle = self.compile()
        self.assertIn("type-mismatch", {d.code for d in bundle.diagnostics})

    def test_undelegated_region_override_fails(self):
        self.write(
            "common.rule",
            """
            package common@1
            fact shared: bool
            """,
        )
        self.write(
            "city.rule",
            """
            package city@1
            use common@1 as c
            rule c pipe when shared -> review reason "c"
            delegate north@1 pipe when shared
            """,
        )
        self.write(
            "east.rule",
            """
            package east@1
            use common@1 as c
            rule e pipe when shared -> approve reason "e"
            overrides e city@1.c
            """,
        )
        bundle = self.compile()
        self.assertIn("override-undelegated", {d.code for d in bundle.diagnostics})
        self.assertFalse(bundle.packages["east@1"].valid)

    def test_unreachable_override_fails(self):
        self.write(
            "common.rule",
            """
            package common@1
            fact shared: bool
            fact flood: bool
            """,
        )
        self.write(
            "city.rule",
            """
            package city@1
            use common@1 as c
            rule c pipe when shared -> review reason "c"
            delegate north@1 pipe when shared and not flood
            """,
        )
        self.write(
            "north.rule",
            """
            package north@1
            use common@1 as c
            rule n pipe when flood -> approve reason "n"
            overrides n city@1.c
            """,
        )
        bundle = self.compile()
        self.assertIn("override-unreachable", {d.code for d in bundle.diagnostics})

    def test_definition_cycle_reported(self):
        self.write(
            "a.rule",
            """
            package p@1
            define a := b
            define b := a
            rule r pipe when a -> approve reason "x"
            """,
        )
        bundle = self.compile()
        self.assertIn("definition-cycle", {d.code for d in bundle.diagnostics})

    def test_fact_type_conflict_across_packages(self):
        self.write(
            "a.rule",
            """
            package a@1
            fact x: bool
            """,
        )
        self.write(
            "b.rule",
            """
            package b@1
            fact x: enum(one, two)
            """,
        )
        bundle = self.compile()
        self.assertIn("fact-type-conflict", {d.code for d in bundle.diagnostics})

    def test_declared_identical_conditions_conflict_is_an_error(self):
        self.write(
            "a.rule",
            """
            package p@1
            fact shared: bool
            fact flood: bool
            rule r1 pipe when shared and flood -> approve reason "a"
            rule r2 pipe when flood and shared -> deny reason "b"
            """,
        )
        bundle = self.compile()
        codes = {d.code for d in bundle.diagnostics}
        self.assertIn("declared-conflict", codes)

    def test_latent_conflict_is_warning_not_failure(self):
        self.write(
            "a.rule",
            """
            package p@1
            fact shared: bool
            fact flood: bool
            rule r1 pipe when shared -> approve reason "a"
            rule r2 pipe when shared and flood -> deny reason "b"
            """,
        )
        bundle = self.compile()
        diagnostics = [d for d in bundle.diagnostics if d.code == "latent-conflict"]
        self.assertTrue(diagnostics)
        self.assertEqual(diagnostics[0].severity, "warning")
        self.assertTrue(bundle.packages["p@1"].valid)


class RepositoryDataTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = build_engine()
        cls.bundle = cls.engine.bundle

    def test_sample_policy_packages_compile_except_draft(self):
        self.assertTrue(self.bundle.packages["city@1"].valid)
        self.assertTrue(self.bundle.packages["north@1"].valid)
        self.assertTrue(self.bundle.packages["south@1"].valid)
        self.assertFalse(self.bundle.packages["north@3"].valid)

    def test_home_item_ignores_pipe_facts(self):
        item = self._item("Y-104", 1, "A")
        self.assertEqual(item.status, "signable")
        self.assertEqual(item.conclusion, "approve")
        self.assertEqual(item.unknown_facts, [])
        self.assertEqual(item.supplements, [])

    def test_unknown_pipe_facts_block_without_negation(self):
        item = self._item("Y-104", 1, "B")
        self.assertEqual(item.status, "pending")
        self.assertEqual(sorted(item.unknown_facts), ["flood", "survey"])
        # 未知事实不能当作否定：标准测绘下仍有审批建议，但存在冲突分支。
        self.assertTrue(item.possible_conflicts)
        self.assertIn("approve", item.possible_results)

    def test_same_fact_value_shared_between_clauses(self):
        """survey 同时出现在 north/south 条款和市定义中，补件时只有一个取值域。"""
        item = self._item("Y-104", 1, "B")
        survey = next(s for s in item.supplements if s.fact == "survey")
        self.assertEqual(survey.allowed_values, ['"standard"', '"repeat"'])
        flood = next(s for s in item.supplements if s.fact == "flood")
        self.assertEqual(flood.allowed_values, ["false", "true"])

    def test_unknown_but_irrelevant_value_can_still_sign(self):
        item = self._item("Y-106", 1, "D")
        self.assertEqual(item.status, "signable")
        self.assertEqual(item.conclusion, "approve")
        self.assertEqual(item.unknown_facts, ["survey"])
        self.assertTrue(item.supplements)
        # 凭据按条件列出各条款何时成为依据
        self.assertEqual(
            {entry.conditions.get("survey") for entry in item.basis},
            {"standard", "repeat"},
        )

    def test_cross_district_conflict_blocks(self):
        item = self._item("Y-104", 2, "B")
        self.assertEqual(item.status, "blocked")
        names = {c.left.fullname for c in item.conflicts} | {c.right.fullname for c in item.conflicts}
        self.assertIn("north@1.n-visit", names)
        self.assertIn("south@1.s-visit", names)

    def test_new_heritage_fact_removes_established_conclusion(self):
        item = self._item("Y-104", 3, "A")
        self.assertEqual(item.status, "manual")
        self.assertIsNone(item.conclusion)
        self.assertNotIn("signable", {item.status})

    def test_failed_package_uses_explicit_fallback(self):
        item = self._item("Y-105", 1, "C")
        self.assertEqual(item.route.status, "fallback")
        self.assertEqual(item.versions, ("city@2", "north@2", "south@2"))
        self.assertEqual(item.status, "blocked")

    def test_historical_signoff_replays(self):
        results = self.engine.verify_signoffs()
        self.assertTrue(all(r["ok"] for r in results))

    def test_receipts_only_for_signable_items(self):
        revision = self.engine.find_revision("Y-104", 1)
        assessment = self.engine.assess_revision(revision)
        credentials = self.engine.credentials_for(assessment)
        self.assertEqual([c["item"] for c in credentials], ["A"])
        self.assertEqual(credentials[0]["clauses"], ["city@1.c-home"])

    def test_changes_distinguish_signed_and_unsigned(self):
        revisions = self.engine.revisions_of("Y-104")
        assessments = [self.engine.assess_revision(rev) for rev in revisions]
        changes = self.engine.compare_revisions(assessments[0], assessments[1])
        b = next(c for c in changes if c["item"] == "B")
        self.assertEqual(b["causes"][0]["kind"], "materials")
        self.assertEqual(b["signed_revisions"], [])
        a = next(c for c in changes if c["item"] == "A")
        self.assertEqual(a["signed_revisions"], [1])
        self.assertTrue(a["basis_current"]["still_current_basis"])

        changes23 = self.engine.compare_revisions(assessments[1], assessments[2])
        a23 = next(c for c in changes23 if c["item"] == "A")
        self.assertFalse(a23["basis_current"]["still_current_basis"])

    def test_route_impact_reports_fallback_and_affected(self):
        rows = self.engine.route_impact()
        self.assertEqual(len(rows), 4)
        last = rows[-1]
        self.assertEqual(last["status"], "fallback")
        self.assertEqual(last["fallback"]["versions"], ["city@2", "north@2", "south@2"])
        self.assertTrue(last["fallback"]["usable"])

    def _item(self, application, revision, item_id):
        revision_row = self.engine.find_revision(application, revision)
        assessment = self.engine.assess_revision(revision_row)
        return next(item for item in assessment.items if item.item == item_id)


class RoutingTest(unittest.TestCase):
    def test_ambiguous_route_is_unavailable(self):
        rows = [
            {"from_day": "2026-01-01", "through": None, "district": "north", "versions": ["city@1", "north@1"]},
            {"from_day": "2026-02-01", "through": None, "district": "north", "versions": ["city@1", "north@1"]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dispatch.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            engine = build_engine(routes=str(path), applications=[])
            selection = engine.select_route("north", date(2026, 3, 1))
            self.assertEqual(selection.status, "unavailable")
            self.assertIn("恰好一条", selection.message)

    def test_no_route_is_unavailable(self):
        engine = build_engine(applications=[])
        selection = engine.select_route("south", date(2026, 6, 1))
        self.assertEqual(selection.status, "unavailable")

    def test_failed_versions_without_fallback_unavailable(self):
        rows = [
            {"from_day": "2026-01-01", "through": None, "district": "joint", "versions": ["city@2", "north@3", "south@2"]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dispatch.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            engine = build_engine(routes=str(path), applications=[])
            selection = engine.select_route("joint", date(2026, 6, 1))
            self.assertEqual(selection.status, "unavailable")
            self.assertIn("north@3", selection.failed_versions)


class InputValidationTest(unittest.TestCase):
    def test_wrong_input_value_type_is_invalid(self):
        engine = build_engine(
            applications=[
                {
                    "id": "X-1",
                    "rev": 1,
                    "received": "2026-04-01",
                    "items": [{"id": "A", "kind": "pipe", "district": "north", "facts": {"shared": "yes"}}],
                }
            ],
            signoffs=[],
        )
        assessment = engine.assess_revision(engine.revisions_of("X-1")[0])
        self.assertEqual(assessment.items[0].status, "invalid")
        self.assertTrue(assessment.items[0].input_errors)


if __name__ == "__main__":
    unittest.main()
