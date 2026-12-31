"""Lossless branch sequences for long concrete executions."""

import operator
import re
import sys
from collections.abc import Sequence
from itertools import repeat


COMPACT_BRANCH_THRESHOLD = 4096
_RUN = re.compile(r"([012]):([1-9][0-9]{0,18})")


class BranchRuns(Sequence[int]):
    """Canonical maximal runs. Compare two compressed vectors without visiting hits."""

    __slots__ = ("_hits", "_runs", "_storage_bytes")

    def __init__(self, runs):
        self._runs = tuple(runs)
        hits = 0
        storage_bytes = sys.getsizeof(self) + sys.getsizeof(self._runs)
        previous = None
        for run in self._runs:
            branch, count = run
            storage_bytes += sys.getsizeof(run) + sys.getsizeof(branch) + sys.getsizeof(count)
            if (type(branch) is not int or branch not in (0, 1, 2) or branch == previous
                    or type(count) is not int or count <= 0):
                raise ValueError("invalid branch run")
            previous = branch
            hits += count
        if not 0 < hits <= sys.maxsize:
            raise ValueError("invalid branch run length")
        self._hits = hits
        self._storage_bytes = storage_bytes

    @property
    def storage_bytes(self):
        """Shallow retained storage, conservatively charging shared run values."""
        return self._storage_bytes

    def __len__(self):
        return self._hits

    def __iter__(self):
        for branch, count in self._runs:
            yield from repeat(branch, count)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(self._hits))]
        index = operator.index(index)
        if index < 0:
            index += self._hits
        if 0 <= index < self._hits:
            for branch, count in self._runs:
                if index < count:
                    return branch
                index -= count
        raise IndexError("branch index out of range")

    def __contains__(self, value):
        return any(branch == value for branch, _ in self._runs)

    def count(self, value):
        return sum(n for branch, n in self._runs if branch == value)

    def __eq__(self, other):
        if isinstance(other, BranchRuns):
            return self._runs == other._runs
        if not isinstance(other, Sequence):
            return NotImplemented
        return len(self) == len(other) and all(a == b for a, b in zip(self, other))

    def encode(self) -> str:
        return ','.join(f'{branch}:{count}' for branch, count in self._runs)

    @classmethod
    def decode(cls, text: str):
        def runs():
            for item in text.split(','):
                match = _RUN.fullmatch(item)
                if match is None:
                    raise ValueError("malformed branch run")
                yield int(match[1]), int(match[2])
        return cls(runs())
