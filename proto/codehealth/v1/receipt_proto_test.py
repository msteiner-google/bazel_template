import unittest

from proto.codehealth.v1 import receipt_pb2


class ReceiptProtoTest(unittest.TestCase):
    def test_constructs_and_roundtrips_receipt(self) -> None:
        receipt = receipt_pb2.VerificationReceipt(
            schema_version="1.0",
            policy_name="refund-agent-safety",
            commit_sha="deadbeef",
            framework="adk_python",
            framework_version="2.0.0",
            verifier_version="0.1.0",
            status=receipt_pb2.PROVEN_WITH_ASSUMPTIONS,
            tainted=False,
            proven=[
                receipt_pb2.ProvenClaim(
                    claim="bounded_clarification_loop",
                    solver="z3-5.3.1-static",
                    method="bmc(k=16)",
                    scope="max_iterations=3",
                )
            ],
            assumed=["External IAM caps refund at <= $500"],
            guard_mutation_score_pct=100.0,
            trace_conformance_passed=True,
        )
        raw = receipt.SerializeToString()
        parsed = receipt_pb2.VerificationReceipt()
        parsed.ParseFromString(raw)
        self.assertEqual(parsed.policy_name, "refund-agent-safety")
        self.assertEqual(parsed.status, receipt_pb2.PROVEN_WITH_ASSUMPTIONS)
        self.assertEqual(len(parsed.proven), 1)
        self.assertTrue(parsed.HasField("trace_conformance_passed"))
        self.assertTrue(parsed.trace_conformance_passed)


if __name__ == "__main__":
    unittest.main()
