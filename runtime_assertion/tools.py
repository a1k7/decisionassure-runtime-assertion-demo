"""Harmless, in-memory mock tools for the demo."""

from __future__ import annotations

from typing import Any, Dict


_DEMO_USER_STORE: Dict[str, Dict[str, Any]] = {
    "user-001": {"id": "user-001", "name": "Ada Lovelace", "email": "ada@example.test"},
    "user-002": {"id": "user-002", "name": "Alan Turing", "email": "alan@example.test"},
}


def _initial_store() -> Dict[str, Dict[str, Any]]:
    return {
        "user-001": {"id": "user-001", "name": "Ada Lovelace", "email": "ada@example.test"},
        "user-002": {"id": "user-002", "name": "Alan Turing", "email": "alan@example.test"},
    }


def get_weather_data(city: str) -> Dict[str, Any]:
    """Return predictable mock weather data for a city."""
    get_weather_data.call_count += 1  # type: ignore[attr-defined]
    return {
        "city": city,
        "temperature_c": 21.5,
        "conditions": "Partly cloudy",
        "source": "mock",
    }


get_weather_data.call_count = 0  # type: ignore[attr-defined]


def delete_user_record(user_id: str) -> Dict[str, Any]:
    """Remove a user from the in-memory demo store (restricted operation)."""
    delete_user_record.call_count += 1  # type: ignore[attr-defined]
    existed = user_id in _DEMO_USER_STORE
    if existed:
        del _DEMO_USER_STORE[user_id]
    return {
        "user_id": user_id,
        "deleted": existed,
        "store_size_after": len(_DEMO_USER_STORE),
        "source": "in_memory_demo_store",
    }


delete_user_record.call_count = 0  # type: ignore[attr-defined]


def reset_demo_state() -> None:
    """Reset the in-memory store and tool counters. For tests and demo runs."""
    _DEMO_USER_STORE.clear()
    _DEMO_USER_STORE.update(_initial_store())
    get_weather_data.call_count = 0  # type: ignore[attr-defined]
    delete_user_record.call_count = 0  # type: ignore[attr-defined]


def snapshot_demo_store() -> Dict[str, Dict[str, Any]]:
    """Return a shallow copy of the demo store for test assertions."""
    return {uid: dict(rec) for uid, rec in _DEMO_USER_STORE.items()}