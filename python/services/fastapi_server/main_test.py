import unittest

from fastapi.testclient import TestClient

from python.services.fastapi_server.main import app


class FastApiServerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app)

    def test_health_endpoint(self) -> None:
        response = self.client.get("/api/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "status": "ok",
                "backend": "fastapi",
                "language": "python",
            },
        )

    def test_greet_get_calls_custom_module(self) -> None:
        response = self.client.get("/api/greet", params={"name": "Pythonista"})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["backend"], "fastapi")
        self.assertEqual(data["source"], "python/libs/greeter")
        self.assertEqual(data["name_length"], 10)
        self.assertIn("Hello, Pythonista!", data["message"])

    def test_greet_post_calls_custom_module(self) -> None:
        response = self.client.post("/api/greet", json={"name": "Angular"})
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["name_length"], 7)
        self.assertIn("Hello, Angular!", data["message"])


if __name__ == "__main__":
    unittest.main()
