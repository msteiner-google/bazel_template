import unittest

from libs.python.greeter import build_greeting


class GreeterTest(unittest.TestCase):
    def test_formats_greeting_for_trimmed_name(self) -> None:
        greeting = build_greeting("  Bazel  ", "fastapi")
        self.assertEqual(
            greeting.message,
            "Hello, Bazel! Served by fastapi via custom Python greeter module.",
        )
        self.assertEqual(greeting.backend, "fastapi")
        self.assertEqual(greeting.source, "libs/python/greeter")
        self.assertEqual(greeting.name_length, 5)

    def test_defaults_blank_name_to_world(self) -> None:
        greeting = build_greeting("   ", "fastapi")
        self.assertTrue(greeting.message.startswith("Hello, World!"))
        self.assertEqual(greeting.name_length, 5)


if __name__ == "__main__":
    unittest.main()
