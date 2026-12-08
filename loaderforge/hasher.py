"""API-hashing för loaderforge.

Beräknar hash-värden för exakt de WinAPI-namn de genererade C-templaterna
anropar (API_NAMES) samt för modulnamnen (MODULE_NAMES), och formaterar dem
som ett C-#define-block som landar i genererad api.h.

Två algoritmer stöds:

- crc32 (default): CRC-32B — exakt spegelning av WhisperLoader-referensens
  ApiStringHashing.c (HashStringCrc32bA / HashIStringCrc32bW): init 0xFFFFFFFF,
  polynomial 0xEDB88320, final XOR (~). Motsvarar standard CRC-32 (zlib.crc32).
- ror13: klassisk ROR13-hash, ``hash = ror32(hash, 13) + ord(c)`` per tecken.

Konventioner (verifierade mot referensens Common.h-konstanter):

- API-namn hashas case-sensitivt (exporttabellen är case-exakt).
- Modulnamn hashas case-insensitivt ("kernel32.dll" -> 0x6AE69F02,
  "ntdll.dll" -> 0x84C05E40 — identiska med referensens CRC32B_*-defines).

C-motsvarigheten ligger i loaderforge/templates/api.c.tmpl; Python- och
C-sidans hash måste matcha bit för bit, annars löser loadern inga API:er.
"""

import re

MASK32 = 0xFFFFFFFF

# Modulnamn som genererad api.c resolv via PEB-walk (case-insensitiv hash)
MODULE_NAMES = ("KERNEL32.DLL", "NTDLL.DLL")

# Exakt de WinAPI-funktioner de genererade C-templaterna anropar.
# ntdll (29): resolver, heap (Rtl*), TNC-leverans, pool-walk, TP_DIRECT-triggern, VFuncs-probing
# kernel32 (10): process/tråd-enumeration, fjärrminne (RW -> RX)
# kernelbase (1): GetThreadDescription (kernells forwarder ar en api-set, sa vi
#                 resolva den direkt fran kernelbase dar implementationen bor)
API_NAMES = (
    # --- ntdll ---
    "NtOpenProcess",
    "NtOpenThread",
    "NtClose",
    "NtQuerySystemInformation",
    "NtQueryObject",
    "NtQueryInformationThread",
    "NtQueryInformationWorkerFactory",
    "NtDuplicateObject",
    "NtReadVirtualMemory",
    "NtQueueApcThread",
    "NtAlertThread",
    "NtSetInformationThread",
    "NtCreateEvent",
    "NtWaitForSingleObject",
    "NtSetIoCompletion",
    "NtCreateNamedPipeFile",
    "NtAlpcCreatePort",
    "NtCreateJobObject",
    "RtlFillMemory",
    "RtlMoveMemory",
    "RtlInitUnicodeString",
    "RtlAllocateHeap",
    "RtlFreeHeap",
    "TpAllocIoCompletion",
    "TpReleaseIoCompletion",
    "TpAllocAlpcCompletion",
    "TpReleaseAlpcCompletion",
    "TpAllocJobNotification",
    "TpReleaseJobNotification",
    # --- kernel32 ---
    "CreateToolhelp32Snapshot",
    "Process32FirstW",
    "Process32NextW",
    "GetProcessHeap",
    "VirtualAllocEx",
    "VirtualProtectEx",
    "VirtualFreeEx",
    # --- kernelbase ---
    "GetThreadDescription",
)

# Modulnamn som genererad api.c resolv via PEB-walk (case-insensitiv hash)
MODULE_NAMES = ("KERNEL32.DLL", "NTDLL.DLL", "KERNELBASE.DLL")


def _fold(b: int) -> int:
    """Vik ASCII 'A'..'Z' till 'a'..'z' (bit 5), som HashIStringCrc32b*. """
    return b + 0x20 if 0x41 <= b <= 0x5A else b


def _crc32b_bytes(data: bytes, fold_case: bool) -> int:
    """CRC-32B-kärnan — rad för rad spegling av referensens C-loop."""
    h = 0xFFFFFFFF
    for b in data:
        if fold_case:
            b = _fold(b)
        h ^= b
        for _ in range(8):
            h = ((h >> 1) ^ (0xEDB88320 & (0 - (h & 1)))) & MASK32
    return (~h) & MASK32


def _ror13_bytes(data: bytes, fold_case: bool) -> int:
    """Klassisk ROR13: hash = ror32(hash, 13) + c per tecken."""
    h = 0
    for b in data:
        if fold_case:
            b = _fold(b)
        h = (((h >> 13) | (h << 19)) + b) & MASK32
    return h


def crc32(name: str) -> int:
    """CRC-32B, case-sensitivt (API-namn)."""
    return _crc32b_bytes(name.encode("latin-1"), False)


def crc32_i(name: str) -> int:
    """CRC-32B, case-insensitivt (modulnamn)."""
    return _crc32b_bytes(name.encode("latin-1"), True)


def ror13(name: str) -> int:
    """Klassisk ROR13, case-sensitivt (API-namn)."""
    return _ror13_bytes(name.encode("latin-1"), False)


def ror13_i(name: str) -> int:
    """Klassisk ROR13, case-insensitivt (modulnamn)."""
    return _ror13_bytes(name.encode("latin-1"), True)


_HASHERS = {
    "crc32": (crc32, crc32_i),
    "ror13": (ror13, ror13_i),
}


def _token(name: str) -> str:
    """'NtOpenProcess' -> 'NTOPENPROCESS'; samma regeln som referensens Crc32bHasher."""
    return re.sub(r"[^A-Za-z0-9]", "", name).upper()


def hash_defines(alg: str) -> str:
    """Formatert #define-block för genererad api.h.

    Modulnamn -> case-insensitiva hashar, API-namn -> case-sensitiva.
    """
    if alg not in _HASHERS:
        raise ValueError(f"okänd hash-algoritm: {alg!r}")
    hash_fn, hash_i_fn = _HASHERS[alg]

    rows = [(n, hash_i_fn(n)) for n in MODULE_NAMES]
    rows += [(n, hash_fn(n)) for n in API_NAMES]
    tokens = [(_token(n), value) for n, value in rows]
    width = max(len(token) for token, _ in tokens)

    return "\n".join(
        f"#define API_HASH_{token:<{width}}  0x{value:08X}"
        for token, value in tokens
    )
