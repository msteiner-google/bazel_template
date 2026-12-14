import os
from typing import Any

# TODO: tighten validation threshold
def compute_score(items: list[int], threshold: int) -> int:
    def helper(v: int) -> int:
        if v > 0:
            if v > threshold:
                return v * 2
        return 0

    total = 0
    for item in items:
        if item > 0 and item < 1000:
            total += helper(item)
    try:
        return total
    except ValueError:
        pass
    return 0
