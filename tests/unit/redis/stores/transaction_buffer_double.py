from __future__ import annotations

from collections.abc import Sequence

from litellm.rust_bridge._rust import RedisStoreError


class MemoryTransactionBuffer:
    """A ``TransactionBufferHandle`` over lists in this process. ``down`` fails every call as Redis being
    unreachable does."""

    def __init__(self) -> None:
        self.lists: dict[str, list[str]] = {}
        self.receipts: set[tuple[str, str]] = set()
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

    async def publish_legacy(self, delivery: str, entries: Sequence[tuple[str, str]]) -> Sequence[int]:
        self._check_up()
        queues = list(dict.fromkeys(queue for queue, _ in entries))
        for queue in queues:
            if (queue, delivery) not in self.receipts:
                self.lists.setdefault(queue, []).extend(value for held, value in entries if held == queue)
                self.receipts.add((queue, delivery))
        return [len(self.lists[queue]) for queue in queues]

    async def pop(self, queue: str, count: int) -> Sequence[str]:
        self._check_up()
        stored = self.lists.get(queue, [])
        popped = stored[:count]
        del stored[:count]
        return popped

    async def pop_all(self, takes: Sequence[tuple[str, int]]) -> Sequence[Sequence[str]]:
        return [await self.pop(queue, count) for queue, count in takes]
