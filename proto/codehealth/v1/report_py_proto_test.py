import unittest

from proto.codehealth.v1 import report_pb2


class ReportPyProtoTest(unittest.TestCase):
    def test_constructs_and_roundtrips_metrics(self) -> None:
        contributor = report_pb2.OrgContributor(
            user_id="alice",
            active_weeks=["2026-12-07", "2026-12-14"],
        )
        msg = report_pb2.CodeHealthMetrics(
            schema_version="1.0",
            captured_at="2026-12-13T12:00:00Z",
            project_id="demo_project",
            repo_slot="main",
            scope_mode="full_repo_agg",
            analyzer_version="0.1.0",
            total_sloc=12500,
            echs_score=8.2,
            ai_friendliness_score=7.9,
            sqale_tdr_pct=3.5,
            remediation_minutes=120,
            contributors=[contributor],
            short_summary="Healthy baseline with minor hotspot churn.",
            agent_claims_proven_count=4,
            agent_claims_violated_count=0,
            agent_tcb_violation_count=0,
            agent_guard_mutation_score_pct=100.0,
        )
        raw = msg.SerializeToString()
        parsed = report_pb2.CodeHealthMetrics()
        parsed.ParseFromString(raw)
        self.assertEqual(parsed.schema_version, "1.0")
        self.assertEqual(parsed.project_id, "demo_project")
        self.assertEqual(parsed.total_sloc, 12500)
        self.assertAlmostEqual(parsed.echs_score, 8.2)
        self.assertEqual(len(parsed.contributors), 1)
        self.assertEqual(parsed.contributors[0].user_id, "alice")
        self.assertFalse(parsed.HasField("mutation_score_pct"))
        self.assertTrue(parsed.HasField("short_summary"))
        self.assertEqual(parsed.agent_claims_proven_count, 4)
        self.assertEqual(parsed.agent_claims_violated_count, 0)
        self.assertEqual(parsed.agent_tcb_violation_count, 0)
        self.assertAlmostEqual(parsed.agent_guard_mutation_score_pct, 100.0)


if __name__ == "__main__":
    unittest.main()
