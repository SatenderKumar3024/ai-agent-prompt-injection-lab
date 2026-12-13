from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ScanConfig:
    max_bytes: int = 1_048_576
    max_nodes: int = 10_000
    max_depth: int = 32
    trusted_hosts: frozenset[str] = frozenset()
    trusted_commands: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if self.max_bytes < 1 or self.max_nodes < 1 or self.max_depth < 1:
            raise ValueError("Scan limits must be positive")
