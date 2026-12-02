"""Windows API contracts used after the native platform checks.

These only describe platform-specific Python APIs; they do not provide a
fallback implementation or change native capability checks.
"""

from ctypes import CDLL
from typing import Protocol


class WindowsCTypes(Protocol):
    def WinDLL(self, name: str, *, use_last_error: bool = False) -> CDLL: ...
    def get_last_error(self) -> int: ...
    def set_last_error(self, value: int) -> int: ...
    def WinError(self, code: int) -> OSError: ...
    def FormatError(self, code: int) -> str: ...


class WindowsCRT(Protocol):
    LK_NBLCK: int
    LK_UNLCK: int

    def get_osfhandle(self, fd: int) -> int: ...
    def open_osfhandle(self, handle: int, flags: int) -> int: ...
    def locking(self, fd: int, mode: int, nbytes: int) -> None: ...


class WindowsOS(Protocol):
    O_BINARY: int

    def set_handle_inheritable(self, handle: int, inheritable: bool) -> None: ...
