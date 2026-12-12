from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Greeting:
    message: str
    backend: str
    source: str
    name_length: int

    def to_dict(self) -> dict[str, str | int]:
        return asdict(self)


def build_greeting(raw_name: str, backend: str = "fastapi") -> Greeting:
    """Builds a normalized greeting payload from a caller-provided name."""
    trimmed = raw_name.strip()
    name = trimmed if trimmed else "World"
    return Greeting(
        message=f"Hello, {name}! Served by {backend} via custom Python greeter module.",
        backend=backend,
        source="python/libs/greeter",
        name_length=len(name),
    )
