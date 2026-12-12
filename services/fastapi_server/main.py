import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn

from libs.python.greeter import build_greeting

app = FastAPI(title="Bazel Polyglot FastAPI Server")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class GreetRequest(BaseModel):
    name: str


@app.get("/api/health")
def health() -> dict[str, str]:
    return {
        "status": "ok",
        "backend": "fastapi",
        "language": "python",
    }


@app.get("/api/greet")
def greet_get(name: str = "") -> dict[str, str | int]:
    return build_greeting(name, backend="fastapi").to_dict()


@app.post("/api/greet")
def greet_post(payload: GreetRequest) -> dict[str, str | int]:
    return build_greeting(payload.name, backend="fastapi").to_dict()


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8001"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
