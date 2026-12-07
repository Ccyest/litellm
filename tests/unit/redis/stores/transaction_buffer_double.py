from __future__ import annotations

from collections.abc import Sequence

from litellm.rust_bridge._rust import RedisStoreError


class MemoryTransactionBuffer:
    """A ``TransactionBufferHandle`` over lists in this process. ``down`` fails every call as Redis being
    unreachable does."""

    def __init__(self) -> None:
        self.lists: dict[str, list[str]] = {}
        self.down = False

    def _check_up(self) -> None:
        if self.down:
            raise RedisStoreError("transport", "redis unreachable")

    async def push(self, queue: str, values: Sequence[str]) -> int:
        self._check_up()
        stored = self.lists.setdefault(queue, [])
        stored.extend(values)
        return len(stored)

    async def push_trimmed(self, queue: str, values: Sequence[str], max_len: int) -> int:
        pushed_len = await self.push(queue, values)
        del self.lists[queue][:-max_len]
        return pushed_len

    async def push_all(self, entries: Sequence[tuple[str, Sequence[str]]]) -> Sequence[int]:
        return [await self.push(queue, values) for queue, values in entries]

    async def pop(self, queue: str, count: int) -> Sequence[str]:
        self._check_up()
        stored = self.lists.get(queue, [])
        popped = stored[:count]
        del stored[:count]
        return popped

    async def pop_all(self, takes: Sequence[tuple[str, int]]) -> Sequence[Sequence[str]]:
        return [await self.pop(queue, count) for queue, count in takes]
