"""The AI key pasted into the app: checked, then kept encrypted for this Windows account.

Windows encrypts it (DPAPI), so a copy of the file is useless to another account or PC.
It does not protect against a program already running as the same user. Elsewhere there
is no built-in equivalent, so the key is never written and lasts until the app closes.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

CAN_SAVE = sys.platform == "win32"
_NAMES = ("ANTHROPIC_API_KEY", "OPENAI_API_KEY")


def _path(name: str) -> Path:
    return Path.home() / ".webscout" / f"{name}.dpapi"


def _dpapi(function: str, data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    source = Blob(len(data), ctypes.create_string_buffer(data, len(data)))
    result = Blob()
    call = getattr(ctypes.WinDLL("crypt32", use_last_error=True), function)
    no_prompt = 1
    if not call(ctypes.byref(source), None, None, None, None, no_prompt, ctypes.byref(result)):
        raise OSError(f"{function} failed: {ctypes.get_last_error()}")
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.WinDLL("kernel32").LocalFree(ctypes.cast(result.data, ctypes.c_void_p))


def env_name(key: str) -> str | None:
    """Which provider's variable a key belongs in, or None if it is not a key."""
    if not key.isascii() or any(c.isspace() for c in key):
        return None
    if key.startswith("sk-ant-"):
        return "ANTHROPIC_API_KEY"
    return "OPENAI_API_KEY" if key.startswith("sk-") else None


def problem_with(name: str, key: str) -> str | None:
    """Ask the provider with a free request. Returns what to tell the user, or None.
    The provider's own error text is left out, because it can quote the key."""
    try:
        if name == "ANTHROPIC_API_KEY":
            import anthropic as sdk
            client = sdk.Anthropic(api_key=key, timeout=15, max_retries=1)
        else:
            import openai as sdk
            client = sdk.OpenAI(api_key=key, timeout=15, max_retries=1)
    except ImportError:
        return 'AI support is not installed: pip install "webscout-agent[live,openai]"'
    try:
        client.models.list()
    except sdk.AuthenticationError:
        return "That key was not accepted. Check that you copied all of it."
    except sdk.PermissionDeniedError:
        return None  # a real key that may not list models
    except sdk.APIError:
        return "The key could not be checked. Check your internet connection and try again."
    return None


def remember(name: str, key: str) -> None:
    """Use the key now and, on Windows, keep it encrypted for next time."""
    if CAN_SAVE:
        path = _path(name)
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(_dpapi("CryptProtectData", key.encode()))
    os.environ[name] = key


def load_saved() -> None:
    """Put saved keys in the environment. A variable or .env already set wins."""
    for name in _NAMES:
        if CAN_SAVE and not os.environ.get(name) and _path(name).is_file():
            try:
                os.environ[name] = _dpapi("CryptUnprotectData", _path(name).read_bytes()).decode()
            except (OSError, ValueError):  # damaged, or copied from another account
                pass


def has_saved() -> bool:
    return any(_path(name).is_file() for name in _NAMES)


def forget() -> None:
    """Delete saved keys and stop using them."""
    for name in _NAMES:
        if _path(name).is_file():
            _path(name).unlink()
            os.environ.pop(name, None)
