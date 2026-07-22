from dataclasses import dataclass, field


@dataclass
class Finding:
    task: str
    data: dict = field(default_factory=dict)
    error: str | None = None
