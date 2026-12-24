"""Юнит-тесты жизненного цикла пула соединений Repository."""

from __future__ import annotations

import asyncio
import threading
from contextlib import asynccontextmanager
from typing import Any

import pytest

from trafik_flow import repository as repository_module
from trafik_flow.config import DatabaseSettings
from trafik_flow.repository import Repository

SETTINGS = DatabaseSettings(host="127.0.0.1", port=1, name="test", user="u", password="p")


class _FakeConn:
    async def execute(self, sql: str, params: Any = None) -> "_FakeConn":
        return self


class _FakePool:
    created: list["_FakePool"] = []

    def __init__(
        self,
        conninfo: str = "",
        *,
        kwargs: dict[str, Any] | None = None,
        min_size: int = 1,
        max_size: int | None = None,
        open: bool = False,
    ) -> None:
        self.conninfo = conninfo
        self.kwargs = kwargs
        self.min_size = min_size
        self.max_size = max_size
        self.opened = False
        self.closed = False
        self.open_calls = 0
        _FakePool.created.append(self)

    async def open(self, wait: bool = False, timeout: float | None = None) -> None:
        self.open_calls += 1
        await asyncio.sleep(0.01)
        self.opened = True

    async def close(self, timeout: float = 5.0) -> None:
        self.closed = True

    @asynccontextmanager
    async def connection(self):
        yield _FakeConn()


@pytest.fixture(autouse=True)
def _fake_pool(monkeypatch: pytest.MonkeyPatch) -> None:
    _FakePool.created = []
    monkeypatch.setattr(repository_module, "AsyncConnectionPool", _FakePool)


async def test_pool_creation_is_serialized_for_concurrent_first_requests() -> None:
    repo = Repository(SETTINGS, pool_max_size=4)
    pools = await asyncio.gather(*(repo._get_pool() for _ in range(12)))
    assert len(_FakePool.created) == 1
    assert _FakePool.created[0].open_calls == 1
    assert len({id(pool) for pool in pools}) == 1
    await repo.close()
    assert _FakePool.created[0].closed is True
    assert repo._pool is None


async def test_pool_open_cancellation_closes_pool() -> None:
    class SlowPool(_FakePool):
        async def open(self, wait: bool = False, timeout: float | None = None) -> None:
            self.open_calls += 1
            await asyncio.sleep(10)
            self.opened = True

    repository_module.AsyncConnectionPool = SlowPool  # type: ignore[assignment]
    repo = Repository(SETTINGS, pool_max_size=2)
    task = asyncio.create_task(repo._get_pool())
    await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(SlowPool.created) == 1
    assert SlowPool.created[0].closed is True
    assert repo._pool is None


def test_pool_closed_in_original_loop_on_loop_change() -> None:
    repo = Repository(SETTINGS, pool_max_size=2)
    old_loop = asyncio.new_event_loop()
    thread = threading.Thread(target=old_loop.run_forever, daemon=True)
    thread.start()
    try:
        pool1 = asyncio.run_coroutine_threadsafe(repo._get_pool(), old_loop).result(
            timeout=5
        )
        assert pool1.opened is True

        async def use_new_loop() -> None:
            pool2 = await repo._get_pool()
            assert pool2 is not pool1
            assert pool1.closed is True
            assert pool2.closed is False
            await repo.close()
            assert pool2.closed is True

        asyncio.run(use_new_loop())
        assert repo._pool is None
    finally:
        old_loop.call_soon_threadsafe(old_loop.stop)
        thread.join(timeout=5)
        old_loop.close()
