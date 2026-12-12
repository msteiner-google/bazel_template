import unittest

from proto.greeter.v1 import greeter_pb2


class GreeterProtoTest(unittest.TestCase):
    def test_constructs_and_serializes_generated_proto(self) -> None:
        msg = greeter_pb2.Greeting(
            message="Hello, Protobuf!",
            backend="fastapi",
            source="proto/greeter/v1",
            name_length=8,
        )
        raw = msg.SerializeToString()
        parsed = greeter_pb2.Greeting()
        parsed.ParseFromString(raw)
        self.assertEqual(parsed.message, "Hello, Protobuf!")
        self.assertEqual(parsed.backend, "fastapi")
        self.assertEqual(parsed.name_length, 8)


if __name__ == "__main__":
    unittest.main()
