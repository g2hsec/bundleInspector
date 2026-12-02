"""Linux API contracts for backends that are also type-checked on Windows.

These describe the APIs required by the existing Linux capability checks. They
do not supply missing flags, emulate syscalls, or weaken platform admission.
"""

from collections.abc import Iterable
from typing import Protocol


class LinuxOS(Protocol):
    O_DIRECTORY: int
    O_NOFOLLOW: int
    O_CLOEXEC: int
    O_NONBLOCK: int
    WNOHANG: int

    def fork(self) -> int: ...
    def getuid(self) -> int: ...
    def pidfd_open(self, pid: int, flags: int = 0) -> int: ...
    def set_blocking(self, fd: int, blocking: bool) -> None: ...
    def setsid(self) -> None: ...


class LinuxSignals(Protocol):
    SIGKILL: int
    SIGSTOP: int
    SIG_BLOCK: int
    SIG_SETMASK: int

    def pthread_sigmask(self, how: int, mask: Iterable[int]) -> set[int]: ...
    def pidfd_send_signal(self, pidfd: int, signalnum: int, siginfo: None = None, flags: int = 0) -> None: ...


class LinuxSockets(Protocol):
    AF_UNIX: int
