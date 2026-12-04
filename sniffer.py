import os
import ctypes as ct
from types import TracebackType
from typing import cast

_lib = ct.CDLL(os.getenv("IDS_SNIFFER_LIB_PATH") or "./lib/sniffer.so")

_lib.sniffer_init.argtypes = []
_lib.sniffer_init.restype = ct.c_int

_lib.sniffer_start.argtypes = [ct.c_char_p]
_lib.sniffer_start.restype = ct.c_void_p

_lib.sniffer_read.argtypes = [
    ct.c_void_p,
    ct.POINTER(ct.POINTER(ct.c_ubyte)),
    ct.POINTER(ct.c_size_t)
]
_lib.read.restype = ct.c_int

_lib.sniffer_close.argtypes = [ct.c_void_p]
_lib.sniffer_close.restype = None

class SnifferError(BaseException):
    pass

if not _lib.sniffer_init():
    raise SnifferError("Failed to initialize libpcap")

class Sniffer:
    _handle: ct.c_void_p

    def __init__(self, interface_name: str):
        self._handle = cast(ct.c_void_p, _lib.sniffer_start(interface_name.encode("utf-8")))
        if not self._handle:
            raise SnifferError("Failed to initialize sniffer")

    def __enter__(self) -> Sniffer:
        return self

    def __exit__(self, e_type: type[BaseException] | None, e_value: BaseException | None, traceback: TracebackType | None) -> bool:
        if self._handle:
            _lib.sniffer_close(self._handle)
        return False

    def read_packet(self) -> bytes:
        if not self._handle:
            raise SnifferError("Cannot read packets from an uninitialized sniffer")

        data = ct.POINTER(ct.c_ubyte)()
        length = ct.c_size_t()

        if not _lib.sniffer_read(self._handle, ct.byref(data), ct.byref(length)):
            raise SnifferError("Failed to read packet")

        return ct.string_at(data, length.value)

