from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Finding:
    type: str
    start: int
    end: int
    score: float
    text: str


class Detector(Protocol):
    def detect(self, text: str) -> list[Finding]: ...
