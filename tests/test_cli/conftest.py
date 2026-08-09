from __future__ import annotations

import asyncio
import inspect
from collections.abc import Iterator

import pytest


def _close_current_idle_loop() -> None:
    policy = asyncio.get_event_loop_policy()
    policy_state = vars(policy) if hasattr(policy, "__dict__") else {}
    local = policy_state.get("_local")
    local_state = vars(local) if hasattr(local, "__dict__") else {}
    loop = local_state.get("_loop")
    if not isinstance(loop, asyncio.AbstractEventLoop):
        return
    if loop.is_running() or loop.is_closed():
        return
    loop.close()
    policy.set_event_loop(None)


@pytest.fixture(autouse=True)
def close_idle_loop_around_synchronous_cli_tests(
    request: pytest.FixtureRequest,
) -> Iterator[None]:
    """Keep pytest-asyncio's clean loop from being orphaned by asyncio.run()."""
    test_function = getattr(request.node, "obj", None)
    is_async_test = (
        request.node.get_closest_marker("asyncio") is not None
        or inspect.iscoroutinefunction(test_function)
    )
    if is_async_test:
        yield
        return

    _close_current_idle_loop()
    try:
        yield
    finally:
        _close_current_idle_loop()
