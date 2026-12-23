"""Test thread limits without a Temporal server, containers or scan inputs."""

import asyncio
import inspect
import threading
from contextlib import asynccontextmanager

import pytest

from services.orchestrator import __main__ as service


@pytest.mark.parametrize("cancel", [False, True])
def test_worker_has_independent_bounded_pools_and_cleans_up(monkeypatch, cancel):
    sdk = inspect.signature(service.Worker)
    client = object()
    pools = []
    threads = set()

    @asynccontextmanager
    async def worker(actual, **config):
        sdk.bind(actual, **config)
        assert actual is client
        assert config["max_concurrent_workflow_tasks"] == 4
        assert config["max_concurrent_activities"] == 4
        pools.extend([config["workflow_task_executor"], config["activity_executor"]])
        assert pools[0] is not pools[1]
        try:
            yield
        finally:
            # Worker shutdown may still need both executors.
            for pool in pools:
                assert pool.submit(bool, True).result(timeout=5)

    async def dispatch(actual):
        assert actual is client
        release = threading.Event()
        ready = threading.Barrier(9, timeout=5)

        def wait():
            ready.wait()
            assert release.wait(timeout=5)
            return threading.current_thread()

        try:
            futures = [[pool.submit(wait) for _ in range(4)] for pool in pools]
            ready.wait()
            # An additional burst must queue instead of starting a ninth thread.
            for pool, jobs in zip(pools, futures, strict=True):
                jobs.extend(pool.submit(threading.current_thread) for _ in range(128))
        finally:
            release.set()
        for jobs in futures:
            used = {item.result(timeout=5) for item in jobs}
            assert len(used) == 4
            assert used.isdisjoint(threads)
            threads.update(used)
        if cancel:
            raise asyncio.CancelledError

    monkeypatch.setattr(service, "Worker", worker)
    monkeypatch.setattr(service, "dispatch", dispatch)
    if cancel:
        with pytest.raises(asyncio.CancelledError):
            asyncio.run(service.serve_worker(client))
    else:
        asyncio.run(service.serve_worker(client))
    assert len(threads) == 8
    assert all(not thread.is_alive() for thread in threads)
