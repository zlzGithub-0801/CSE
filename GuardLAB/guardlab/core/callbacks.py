"""Explicit synchronous callback contract; never run an implicit event loop."""
from __future__ import annotations

from concurrent.futures import Future
import inspect

from guardlab.core.types import GuardError


def require_sync_callback(callback) -> None:
    if not callable(callback):
        raise GuardError("invalid_callback: callable required")
    targets = (callback, getattr(callback, "__call__", None))
    if any(inspect.iscoroutinefunction(target) or inspect.isasyncgenfunction(target) for target in targets):
        raise GuardError("unsupported_async_callback: synchronous callback required")
    if any(inspect.isgeneratorfunction(target) for target in targets):
        raise GuardError("unsupported_generator_callback: materialized return required")


def require_sync_result(value) -> None:
    if inspect.isgenerator(value):
        if inspect.getgeneratorstate(value) == inspect.GEN_CREATED:
            value.close()
        raise GuardError("unsupported_generator_result: callback returned a deferred generator")
    if inspect.isawaitable(value) or inspect.isasyncgen(value) or isinstance(value, Future):
        # Closing a fresh native coroutine cannot run its body. Do not close
        # suspended coroutines or cancel futures owned by the application.
        if inspect.iscoroutine(value) and inspect.getcoroutinestate(value) == inspect.CORO_CREATED:
            value.close()
        raise GuardError("unsupported_async_result: callback returned a deferred result")
