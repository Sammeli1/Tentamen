# loaderforge

Python-CLI som läser rå shellcode och **genererar ett komplett, modulariserat
C-loader-projekt** i WhisperLoader-stil. Utdatan är en Windows-injektor som
levererar payloaden till en target-process med **Thread Name-Calling** och
utlöser den via **TP_DIRECT.Callback-hijack** — med tre detektions-
förbättringar mot referensen inbyggda:

1. **API-hashing** — inga WinAPI-namn i klartext; allt resolv via hash
2. **Krypterad payload i `.text`-sektionen**
3. **RW → RX istället för RWX**

Generatoren producerar koden; själva loadern kompileras med MSVC och körs
i utbildningssammanhang (penetrationstestarkursen *Programmering för
penetrationstestare*).

---

## Förutsättningar

| Verktyg | Används till |
|---|---|
| Windows (x64) | målplattform för genererad kod |
| `py` launcher, Python 3.9+ | kör generatorn (`py -m loaderforge`) |
| VS Build Tools / VS Community (VC++ x64) | kompilera genererad loader (`cl.exe`) |

Python-beroenden (endast generatorn): `colorama` (färgad banner) och
`pyfiglet` (ASCII-banner) — finns i `requirements.txt`, installeras med:

```text
py -m pip install -r requirements.txt
```

Referensprojektet WhisperLoader klonas till `reference/` (gitignored, läses
bara).

## Körning

```text
py -m pip install -r requirements.txt    # en gång: colorama + pyfiglet
py -m loaderforge --in payload.bin --key 0x1F2F3F --cipher xor --out-dir gen-loader
```

### Flaggor

| Flagga | Beskrivning |
|---|---|
| `--in FIL` | (obligatorisk) inputfil med rå shellcode |
| `--out-dir DIR` | katalog för genererat projekt (default `generated-loader`) |
| `--key VÄRDE` | nyckel: hex bytes vid `0x`-prefix (t.ex. `0x1F2F3F` → 3 bytes), annars ASCII-sträng. Utelämnad → slumpad 16-byte nyckel som skrivs ut |
| `--cipher` | `xor` (default) eller `rc4` |
| `--hash-alg` | `crc32` (default — referensens CRC-32B) eller `ror13` |
| `--target PROCESS` | target-process för loadern (default `notepad.exe`) |

Fel (saknad inputfil, okänd flagga, tom payload) → meddelande på stderr,
exit 1.

### Exempelkommandon

```bash
# Rolling-XOR med flerbyte-hexnyckel (default-chiffer)
py -m loaderforge --in payload.bin --key 0x1F2F3F --out-dir gen-loader

# RC4 med ASCII-nyckel
py -m loaderforge --in payload.bin --key SECRET --cipher rc4 --out-dir gen-rc4

# Slumpad nyckel (skrivs ut — spara den!)
py -m loaderforge --in payload.bin --cipher rc4 --out-dir gen-random

# Klassisk ROR13-hashing istället för CRC-32B, annan target
py -m loaderforge --in payload.bin --hash-alg ror13 --target explorer.exe --out-dir gen-ror13
```

## Output-format

**Terminalen** — banner, nyckel och fillista:

```text
   [i] nyckel (hex): 0x1F2F3F
   [+] payload: 512 bytes -> xor (512 krypterade bytes)
   [+] hash-algoritm: crc32 | target-process: notepad.exe
   [+] skrev 12 filer till 'gen-loader':
         gen-loader\src\main.c
         ...
```

**Genererad payload** — C-array i `.text`, nyckeln som `const` (→ `.rdata`):

```c
#pragma section(".text", read, execute)

__declspec(allocate(".text")) const unsigned char g_EncryptedPayload[512] =
{
    0xdc, 0x27, 0x91, 0x0a, ...
};

const unsigned char g_PayloadKey[3] =
{
    0x1f, 0x2f, 0x3f
};
```

**Genererade hashkonstanter** (`api.h` — beräknade av `loaderforge.hasher`):

```c
#define API_HASH_KERNEL32DLL            0x6AE69F02   // case-insensitiv modulhash
#define API_HASH_NTDLLDLL               0x84C05E40
#define API_HASH_NTOPENPROCESS          0xDBF381B5   // case-sensitiva API-hashar
#define API_HASH_NTCLOSE                0x0D09C750
// ... 41 konstanter totalt (2 moduler + 39 API:er loadern anropar)
```

## Genererat projekts struktur

```text
gen-loader/
├── src/
│   ├── main.c        # orkestrering: resolve → probe → hitta target → dekryptera → leverera → RX → utlös
│   ├── api.c/.h      # hash-resolver (PEB-walk + export-walk), API-tabell, VFuncs-probing
│   ├── payload.c/.h  # krypterad payload i .text via #pragma section + __declspec(allocate)
│   ├── crypto.c/.h   # runtime-dekryptering (valt chiffer — endast den rutinen hamnar i koden)
│   ├── inject.c/.h   # Thread Name-Calling + TP_DIRECT.Callback-hijack (pool-walk, restore-stubb)
│   └── mem.c/.h      # VirtualAllocEx(PAGE_READWRITE) → VirtualProtectEx(PAGE_EXECUTE_READ)
└── build.bat         # cl /W4 /O2 /MD /utf-8 src\*.c /Fe:loader.exe
```

### Så funkar loadern

1. Resolv alla WinAPI via hash (PEB-walk → modulhash, export-tabell → funktionshash)
2. Proba de per-kind `Tpp*pCleanupGroupMemberVFuncs`-tabellerna (engångs-TP_IO/TP_ALPC/TP_JOB)
3. Hitta target-process på namn, stjäla `TpWorkerFactory`/`IoCompletion`-handles, bevisa en parkad TPP-worker, walka `TP_POOL.PoolObjectList` → `&TP_DIRECT.Callback` + ursprungligt värde
4. Dekryptera payloaden ur `.text` till lokal RW-buffer (`crypto.c` — spårbar till `b ^ key`-grunden)
5. Komponera `[restore-stubb][payload][entry-pekare]`, allokera **PAGE_READWRITE** i target, leverera via Thread Name-Calling (trådnamns-chunker + APC-kedjor mot `TEB.TlsSlots[63]`)
6. Flip till **PAGE_EXECUTE_READ**
7. Patch-APC → `TP_DIRECT.Callback` = restore-stubbens entrypoint; `NtSetIoCompletion` utlöser paketet — stubben återställer originalet och faller vidare in i payloaden

### Bygga loadern

Kör `build.bat` i en **x64 Developer Command Prompt** (eller kör `cl`-raden
manuellt). Kräver VC++ x64-verktyg. `/MD` används så att CRT-importerna
(v. t. `HeapAlloc`) inte drar in i executables importtabell — loaderns egna
API:er finns endast som hashvärden (verifierat: strings-kontroll, 0 träffar).
Kör-maskinen behöver då `VCRUNTIME140.dll` (VC-redist).

---

## Förbättringar mot WhisperLoader (root analysis)

Referens: [Maldev-Academy/WhisperLoader](https://github.com/Maldev-Academy/WhisperLoader)
(3-process loader: Thread Name-Calling + TP_DIRECT.Callback-hijack, RWX-återanvändning,
indirekta syscalls). Generatorn skriver **egen kod** som speglar teknikerna —
referensens källkod är bara kartlagd, inte kopierad.

| # | Förbättring | Referensen | loaderforge-utdatan |
|---|---|---|---|
| 1 | **Modularisering** | 2 236 rader i en `Main.c` | 6 moduler (`api`/`payload`/`crypto`/`inject`/`mem`/`main`), 11 filer |
| 2 | **Ingen RWX** | allokerar/sök RWX-regioner, flippar till `PAGE_EXECUTE_READWRITE` | `VirtualAllocEx(PAGE_READWRITE)` → skriv → `VirtualProtectEx(PAGE_EXECUTE_READ)`; strängen `PAGE_EXECUTE_READWRITE` förekommer inte i projektet |
| 3 | **API-hashing** | CRC-32B-resolver via ApiHashing-biblioteket | egen PEB-walk + export-walk; hashkonstanter genererade av `hasher.py`; C- och Python-sidorna verifierade bit för bit, modulhashar identiska med referensens (`kernel32.dll`→`0x6AE69F02`, `ntdll.dll`→`0x84C05E40`) |
| 4 | **Krypterad payload i `.text`** | obfuskerad shellcode i `.rdata`-liknande array | krypterade bytes i `.text` via `#pragma section(".text", read, execute)` + `__declspec(allocate(".text"))`; rolling-XOR eller RC4 (valfritt, builder injectar exakt en rutin) |

**Medvetna förenklingar** (documenterade avgränsningar, ej buggar):

- Enkelprocess-orkestrering istället för referensens tre processer (Grandparent/Writer/Flipper)
- Hash-resolverade NT-anrop istället för indirekta syscalls (syscalls är en annan detektionsdimension än den som testas här)
- Target hittas på namn via Toolhelp32Snapshot istället för hel-systemskanning; inget processnamn i referensen — default `notepad.exe`, som loadern startar själv (CreateProcessW + retries mot parkad TPP-worker) om den inte redan kör
- TEB-scratchslot (`TlsSlots[63]`) istället för PEB-varianten för TNC:s heappekar-utlämning

## Attribution

Teknikerna bygger på publicerad forskning:

- **Thread Name-Calling** — hasherezade, [Check Point Research (2024)](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- **TP_DIRECT.Callback-hijack** — Alon Leviev, [SafeBreach Labs, Pool Party (2023)](https://www.safebreach.com/blog/process-injection-using-windows-thread-pools/)

Referensimplementation: [WhisperLoader](https://github.com/Maldev-Academy/WhisperLoader)
av MalDev Academy (Apache-2.0) — använd som läsmaterial; denna kodbas är
eigen skriven och redistribuerar inte referensens kod. `reference/` klonas
lokalt och pushas inte.

## Licens

Apache License 2.0 — se [LICENSE](LICENSE) och [NOTICE](NOTICE). Delar härledda
från WhisperLoader (MalDev Academy) kvarstår under Apache-2.0 med deras
copyright och attribution; ta inte bort NOTICE vid spridning.
