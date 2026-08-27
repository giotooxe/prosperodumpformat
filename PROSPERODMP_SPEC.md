# The PS5 `.prosperodmp` crash-dump format

A specification derived by measurement, not from documentation.

## 0. Provenance and method

Everything below was measured against **9 `.prosperodmp` files from 3 unrelated titles**,
captured on more than one console and more than one firmware:

| dump | title | pid | container formatVersion | threads | modules | PT_LOADs |
|------|-------|-----|------------------------|---------|---------|----------|
| `dump_1_1` | Title 1 | 412 | 0x11 | 25 | 48 | 102 |
| `dump_1_2` | Title 1 | 251 | 0x11 | 25 | 48 | 102 |
| `dump_1_3` | Title 1 | 213 | 0x11 | 25 | 48 | 104 |
| `dump_1_4` | Title 1 | 242 | 0x11 | 25 | 48 | 99 |
| `dump_2_1` | Title 2 | 138 | 0x11 | 2 | 37 | 18 |
| `dump_2_2` | Title 2 | 212 | 0x11 | 2 | 37 | 18 |
| `dump_2_3` | Title 2 | 231 | 0x11 | 31 | 55 | 112 |
| `dump_2_4` | Title 2 | 97 | **0x17** | 54 | 65 | 192 |
| `dump_3_1` | Title 3 | 334 | **0x12** | 41 | 52 | 145 |

Every module carries **exactly 4 segments** in all 9 dumps (37→148, 48→192, 52→208, 55→220,
65→260), so `MODULE_INFO` segment counts are a fixed 4-per-module, not variable.

**Evidence standard.** A field is named here only when it is either constant across all 9
dumps, or varies in a way corroborated by external ground truth (the pid in the filename,
the sidecar manifest, the klog text, the on-disk module files). Everything else is written
down as `UNKNOWN` with its observed values. An honest hole is preferred to a plausible guess.

**Secondary corroboration: the PS5 SDK.** Where noted, findings are cross-checked against the
PS5 SDK 4.00 and 10.00 — `coredump.h` and `coredump_structureddata.h` (§4.14), the
`SCE_KERNEL_PROT_*` constants (§4.6, §4.10), and the vendor's own `gpuinfo_parser` (§4.13). The SDK
**confirms** measurements; it was not the source of any block layout, because it does not
contain one (§4.13). Every offset in §4 was derived from the dumps themselves.

---

## 1. The crash-report directory

A crash produces a **directory of files**, not a single dump. The `.prosperodmp` is one member.
Observed members, with the `attribute` value the manifest gives them:

| file | attribute | what it is |
|------|-----------|-----------|
| `<name>.prosperodmp` | `0x00` | the core dump — LZ4-wrapped `ET_CORE` ELF (§2) |
| `<name>.prosperodmpmanifest` | — | plain-text index of the directory (§1.1) |
| `screenshot.jpg` / `<name>-crash-screenshot.jpg` | `0x91` | framebuffer grab at crash time |
| `<name>-crash-video.webm` | `0x90` | short video leading up to the crash (1 dump) |
| `<name>-crash-video.json` | — | video timing metadata (§1.2) |
| `<name>-ampr.sm.prosperomemdmp` | `0x01` | separate LZ4 memory dump of AMPR shared memory (1 dump) |
| `report_log` / `report.log` | — | JSON: uploader progress and app info (§1.2) |
| `coredump_info.json` | — | JSON: **the crash cause code** (§1.2) |
| `crashreport_info.json` | — | JSON: `{"notifiedPRE":true}` |
| `prosperocore-report.prosperostate` | — | 272 bytes, magic `TPER`, high entropy — **opaque/encrypted**, not decoded |
| `<name>.prosperodmp.tmp` | — | **not part of the format**: a truncated prefix of the dump left by the transfer. Verified byte-identical to the first N bytes of the finished file, N ∈ {128K, 192K, 256K}. Ignore it. |

### 1.1 The manifest

Plain ASCII, `key: value` per line:

```
segmentVersion: 0x01
formatVersion: 0x11
numberOfFiles: 2
file1.name: screenshot.jpg
file1.attribute: 0x91
file1.size: 35069
file2.name: prosperocore-1785153547-0x0000008a-eboot.bin.prosperodmp
file2.attribute: 0x00
file2.size: 185476
```

`segmentVersion` is `0x01` in all 9. `formatVersion` is **0x11, 0x12 or 0x17** and is the
container version that governs the block layouts in §3 — it equals the u32 at
`COREFILE_INFO` payload+0x1c. `fileN.size` matches the real file size in all 9.

### 1.2 The JSON sidecars

`coredump_info.json` carries the field a triage tool should read first:

```json
{"appCategory":0,"cause":18446744072099069963,"systemLangTitle":"Title 2","titleId":"TITLE0002"}
```

`cause` is a **sign-extended 64-bit system error code**. Decoded: `0xFFFFFFFF_A002000B`
(Title 2) and `0xFFFFFFFF_A002C502` (Title 3) — i.e. take `cause & 0xFFFFFFFF`.
`report.log` gives the app name and a `reason` (`0x00000001` in all 7 that have it) plus the
uploader's `internal_progress` steps. `crash-video.json` gives `videoOutMode` and absolute
millisecond timestamps for the captured video segment.

---

## 2. The container

```
.prosperodmp = LZ4 frame(s)  ->  ELF64 ET_CORE
```

The LZ4 frame magic `04 22 4D 18` is at **offset 0** in all 9 dumps (no prefix header), and
every dump decompresses from a **single** frame with `eof=True` and no trailing bytes. A
multi-frame reader is still the safe implementation, but multi-frame dumps were not observed.

The decompressed image is a standard little-endian x86-64 ELF core:

| field | value in all 9 dumps |
|-------|---------------------|
| `e_ident` | class 2 (64-bit), data 1 (LSB), version 1, **osabi 0x00**, pad zero |
| `e_type` | 4 (`ET_CORE`) |
| `e_machine` | 0x3E (x86-64) |
| `e_entry`, `e_flags` | 0 |
| `e_phoff` | 0x40 |
| `e_phentsize` | 0x38 |
| `e_phnum` | 42 … 218 |
| `e_shoff`, `e_shnum`, `e_shentsize`, `e_shstrndx` | **0 — there are no section headers** |

Decompressed size ranges 2.6 MB … 7.0 MB from a 180 KB … 440 KB compressed file.

**Byte accountability.** Every byte of the decompressed image is accounted for by the ELF
header, the program-header table, and the segment payloads — with one exception: an
alignment gap of at most 8 bytes between the end of the phdr table and the first `PT_NOTE`
payload, which is zero-filled 16-byte alignment padding (present in 4 of 9 dumps, absent in
the other 5 where the table already ended aligned). There is no hidden trailer and no
undescribed region.

### 2.1 Program headers

Two segment types occur, and nothing else:

- **`PT_NOTE`** — one per state block (§3). `p_vaddr`, `p_paddr`, `p_memsz` and `p_flags` are
  all 0; `p_align` is 8. 24 … 26 of them.
- **`PT_LOAD`** — a captured window of process memory (§2.2). 18 … 192 of them.

### 2.2 What memory is captured (the mini-dump policy)

This is a **mini-dump**. It does not contain the process image; it contains small windows
selected by the register state. Measured policy, consistent across all 9 dumps:

| window | size | why it is there |
|--------|------|-----------------|
| one per thread | `0x4000` (some `0x10000`) | contains that thread's `RSP`. **Every** thread in **every** dump has one — 100% coverage, no exceptions. |
| one per thread | `0x60` | at the address in **register slot 71** of that thread's `THREAD_REG_INFO` record — the per-thread TCB/`FS_BASE` block. Matched 41/41, 25/25, 2/2, 31/31, 54/54 window bases exactly, in all 9 dumps. Bases are spaced `0x4000` apart in a dedicated region. |
| many | `0x400`, `0x410`, `0x470`, `0x880`, … | a rounded window around a value held in some other GPR of some thread |
| 1–2 | `0x80`, `--x` | executable bytes around a thread's `RIP` — the only executable windows |
| some | `0x40000` | a thread's declared stack, captured whole, for threads that are **not currently running on it** (§2.3) |

**Consequence for tooling.** The eboot's GOT is *not* captured, so an unresolved GOT slot can
never be found by scanning dump memory — it must be recovered from the call site instead.
More generally, absence of a byte range from the dump is not evidence about its contents.

### 2.3 Fiber-based titles: RSP is not always on the thread's stack

In the four Title 1 dumps — and **only** those four — 12 of the 25 threads have an
`RSP` that lies **outside** the stack range their own `THREAD_INFO` record declares. Those
four dumps are also the only ones that carry a `FIBER_ULT_INFO` block. The threads involved
are named `J00` … `J11`, i.e. a job system.

Measured, identically in all four dumps:

- the thread's declared stack (`0x7eec84000+0x40000` for `J00`, and so on down) **is**
  captured as a `PT_LOAD` whose base and size match the declared stack *exactly*, and no
  register points into it;
- the thread's actual `RSP` (e.g. `0x10005fff78`) sits in a **different** `0x10000` window in
  an unrelated address region (`0x1000_3xxxxx`–`0x1000_5xxxxx`, versus `0x7ee_xxxxxx` for
  thread stacks).

So the kernel captures both the fiber stack the thread is *running on* and the thread stack
it *owns*. This fully explains the large windows that no register points into.

**Consequence for diagnosis.** For a title that uses fibers/ULTs, a thread's stack bounds
from `THREAD_INFO` do **not** tell you where that thread's live frames are, and a stack walk
anchored to the declared stack will find nothing. Anchor on `RSP` and find the window
containing it. Treat the presence of `FIBER_ULT_INFO` as the flag that this applies.

---

## 3. State blocks (`PT_NOTE`)

Each `PT_NOTE` segment holds exactly **one** note, in standard ELF note framing:

```
u32 n_namesz   always 16
u32 n_descsz   payload size
u32 n_type     block id in the 0x0050xxxx namespace (§3.2)
char name[16]  the block name, NUL-padded ("MODULE_INFO")
u8  desc[n_descsz]   the payload, 4-byte aligned
```

### 3.1 The common block header

**Every** payload begins with the same 0x20-byte header. This was verified for all 30 block
types in all 9 dumps:

| offset | size | field | measured behaviour |
|--------|------|-------|--------------------|
| +0x00 | 4 | `struct_version` | per-block-type constant; **ten distinct values: 1, 2, 3, 6, 7, 9, 0x11, 0x12, 0x13, 0x15** (full table below). Never varies for a given block type across any dump. Set from the emitter's `struct_version` argument, not from the descriptor table (see below). |
| +0x04 | 4 | `header_size` | **always 0x18** |
| +0x08 | 4 | `revision` | **per-block layout revision.** Constant within a container `formatVersion` group in 30/30 block types; bumps across groups for 6 of them (§3.3). A parser must switch on this. |
| +0x0c | 4 | `block_id` | small `0x1000`-based id, or 0. Independent of `n_type` (§3.2). |
| +0x10 | 4 | UNKNOWN | per-block-type constant. Observed 0 (most), 1 (`COREFILE_INFO`, `THREAD_REG_INFO`), 0x13 (`STORAGE_INFO`), 0x14 (`DEVICE_INFO`, `GPU_META_INFO`), 0x15 (`SUMMARY_INFO`). Tested and **refuted**: it is not a collection-phase counter (not monotonic in note order). |
| +0x14 | 4 | `scope` (tentative) | per-block-type constant, and the values group meaningfully: **0x1** for process-scoped blocks (`PROCESS_INFO`, `THREAD_INFO`, `THREAD_REG_INFO`, `VMEM_INFO`, `MODULE_INFO`, `SYNC_PRIM_INFO`, `FIBER_ULT_INFO`, `WT_INFO`, `UNJOIN_THR_INFO`, `AMPR_CTR_INFO`, `APR_*`, `FREQUENCY_INFO`), **0x2** for both TTY blocks, **0x10/0x11** for `SYSTEM_INFO`/`SYSTEM_INFO8`, **0xFFFFFFFF** for the system, device and GPU blocks. The grouping is measured; the name `scope` is an interpretation. |
| +0x18 | 4 | zero | **0 in every block of every dump.** Not a length and not a count. |
| +0x1c | 4 | `count_or_size` | **meaning is per-block.** A record count in `THREAD_REG_INFO`; the first record's size in `MODULE_INFO`; the body length (`n_descsz - 0x24`) in the three GPU blocks; the container `formatVersion` in `COREFILE_INFO`. Do not treat it generically. |
| +0x20 | … | body | per-block (§4) |

Two body idioms recur:

- **length-prefixed string** — `u32 len` *including* the NUL, then the bytes, padded to 4.
- **size-prefixed record chain** — each record starts at its own `u32 total_size`.

#### Confirmed from the writer's own code

The table above was derived by measurement. It is now confirmed mechanically, from the
on-console writer whose block-header builder at
`FUN_00028f80` constructs every note it emits:

```c
void FUN_00028f80(u32 *out, const char *name, u32 n_type, u32 struct_version,
                  uint desc_index, int total_size)
{
    out[0] = 0x10;                       // n_namesz -- always 16
    out[1] = total_size - 0x1c;          // n_descsz
    out[2] = n_type;
    snprintf_like(out + 3, 0x10, "%s", name);   // char name[16]
    out[7] = struct_version;             // payload +0x00
    lVar1 = desc_index * 0x18;           // <-- static descriptor table
    *(u64*)(out +  8) = *(u64*)(&DAT_0003e390 + lVar1);   // payload +0x04..+0x0b
    *(u64*)(out + 10) = *(u64*)(&UNK_0003e398 + lVar1);   // payload +0x0c..+0x13
    *(u64*)(out + 12) = *(u64*)(&DAT_0003e3a0 + lVar1);   // payload +0x14..+0x1b
    out[8] = 0x18;                       // header_size, written unconditionally
}
```

This establishes four things the measurement could only infer:

1. **`n_namesz` is hardcoded to 16** and the name is a fixed `char[16]`, not a variable field.
2. **`header_size` at +0x04 is literally the constant 0x18**, written after the table copy —
   which is why it never varies.
3. **The six words at +0x04…+0x1b come from a static 0x18-byte-per-entry descriptor table**
   (`DAT_0003e390`) indexed by block type: `header_size`, `revision`, `block_id`, the +0x10
   word, the +0x14 word, and the +0x18 word. They are per-block-type constants *by
   construction*, exactly as §3.1 measured — not per-dump state. This also explains why
   +0x18 is always zero: it is a table column that happens to be zero for every entry.
4. **`n_descsz` is derived as `total_size - 0x1c`**, i.e. the note framing is 0x1c bytes
   (12 bytes of `namesz`/`descsz`/`type` plus the 16-byte name), which matches §3.

#### `n_descsz` is a *declared* size, not a written one

This matters for every block, and it is the resolution of the one place where the writer's
code and the measured dumps appeared to disagree.

`total_size` is supplied by the **caller** — each `emit_XXX(ctx)` reads it from its context
struct at `+0x10` and passes it in — and `FUN_00028f80` computes `n_descsz` from it
**before** any payload is written. Nothing anywhere ties the declared size to the number of
bytes the emitter subsequently copies. So `n_descsz` records what the writer *intended* to
emit; the payload is whatever it actually wrote, with the remainder left as untouched
zero-initialised buffer.

The console documents the gap itself. `SUMMARY_INFO` (§4.8) carries `allocated` and `used`
per block, and:

- `allocated` equals **note framing + `n_descsz`** in **240/240** emitted records across all
  dumps — so `allocated` *is* the caller's `total_size`;
- `used` is the byte count actually written.

Blocks where the two differ by exactly four bytes, in every dump that contains them:
`COREFILE_INFO`, `SYSTEM_INFO`, `THREAD_REG_INFO`, `GPU_INFO`, `GPU_INFO2`, `GPU_INFO3`,
`FREQUENCY_INFO`, `CONTROLLER_INFO`, `PROCESS_INFO`, `APP_INFO`. A four-byte over-declaration
is therefore a **general habit of this writer**, not a one-block anomaly.

`GPU_META_INFO` (0x68 written, `allocated` 0x68) and `VIDEOOUT_INFO` (0x100 written,
`allocated` 0x100) show no gap, so their agreement is genuine rather than coincidental — but
it is a property of those particular callers, not a structural guarantee. **A parser must
size a block from `n_descsz` and treat the tail as possibly unwritten**, and should read
`SUMMARY_INFO` when it needs to know how much of a block is real.

The descriptor-table **index** is a separate numbering from both `n_type` and `block_id`.
Observed at the five call sites in this binary:

| block | `n_type` | `struct_version` | descriptor index |
|-------|----------|------------------|------------------|
| `SYNC_PRIM_INFO` | 0x502005 | 3 | 7 |
| `USER_INFO` | 0x505001 | 1 | 0x1d |
| `CONTROLLER_INFO` | 0x506003 | 7 | 0x21 |
| `STORAGE_INFO` | 0x506004 | 1 | 0x22 |
| `SYSTEM_INFO3` | **0x509002** | 1 | 0x34 |

**The table has since been read directly out of the writer binaries** (`.data` at vaddr
0x3e390 by matching the `COREFILE_INFO` signature `rev=0, block_id=0x1000, +0x10=1, +0x14=0xffffffff`). It holds
**55 entries in fw4.03 (indices 0–54) and 63 in fw10.01 and fw12.00** — the registry grew by
eight entries between those firmwares.

All five call-site indices found in the decompilation land on the matching table row, which
validates the whole mechanism end to end:

| block | writer's `desc_index` | table row's `block_id` |
|-------|----------------------|------------------------|
| `SYNC_PRIM_INFO` | 7 | 0x1007 ✓ |
| `USER_INFO` | 0x1d | 0x100f ✓ |
| `CONTROLLER_INFO` | 0x21 | 0x1022 ✓ |
| `STORAGE_INFO` | 0x22 | 0x1023 ✓ |
| `SYSTEM_INFO3` | 0x34 | **0x1016** |

That last row is the payoff: **`SYSTEM_INFO3` carries `block_id` 0x1016**, a value no dump has
ever shown.

**`block_id`s in the registry that appear in none of the 9 dumps**: 0x1006, 0x100d, 0x100e,
0x1011, 0x1012, 0x1013, 0x1014, 0x1015, **0x1016** (`SYSTEM_INFO3`), 0x1017, 0x1018, 0x101b,
0x101c, 0x101d, 0x101e, 0x101f, 0x1021, 0x1027 — eighteen block types the console can emit and
these dumps never did. Note 0x1010 appears **twice** with different `+0x10` values (0 for
`VMEM_INFO`, 0x13 for an unseen type), so `block_id` alone does not uniquely key a block.

The table also confirms two header claims for **every** entry, not just the observed 30:
`+0x18` is zero in every row of every build, and the `+0x14` value set is exactly
{1, 2, 0x10, 0x11, 0xffffffff}. The `+0x10` column contains two values never seen in a dump:
**9** (row 31/37) and **0x12** (row 49/55).

**Every row is now attributed.** The emit call sites give it directly: each one loads the name,
the `n_type`, the `struct_version` and the descriptor index as immediates before calling the
emitter. `CPP_EXC_INFO` is the template —

```asm
lea  rsi, [rip + 0x21545]   ; "CPP_EXC_INFO"
mov  edx, 0x502011          ; n_type
mov  ecx, 0x10              ; struct_version
mov  r8d, 0x13              ; descriptor index
call 0x28f80                ; the emitter
```

Reading all 53 sites gives `n_type`, `struct_version` and index for every block. **The method
validates against the dumps with no exceptions**: all 21 blocks whose `struct_version` was
measured independently from the 9 dumps come back identical.

Descriptor index → block, fw4.03 (the rows previously stuck at `block_id` 0 are in bold):

| idx | block | `sv` | idx | block | `sv` |
|-----|-------|-----|-----|-------|-----|
| 0x01 | `SYSTEM_INFO` | 2 | 0x1d | `USER_INFO` | 1 |
| **0x02** | **`SYSTEM_INT_INFO`** | — | **0x1e** | **`USERFILE_INFO`** | 1 |
| 0x04 | `THREAD_INFO` | 2 | **0x1f** | **`HMD_INFO`** | 1 |
| 0x05 | `THREAD_REG_INFO` | 2 | 0x20 | `VIDEOOUT_INFO` | 1 |
| 0x06 | `MODULE_INFO` | 2 | 0x21 | `CONTROLLER_INFO` | 7 |
| 0x07 | `SYNC_PRIM_INFO` | 3 | 0x22 | `STORAGE_INFO` | 1 |
| **0x08** | **`FILE_INFO`** | 3 | 0x23 | `DEVICE_INFO` | 1 |
| 0x09 | `APP_INFO` | 2 | **0x24** | **`SYSTEM_INFO8`** | 9 |
| 0x0a | `FIBER_ULT_INFO` | 1 | **0x26** | **`HMD2_INFO`** | 0x11 |
| **0x0b** | **`ULT_SYNC_INFO`** | 3 | **0x27** | **`EXTNL_PROC_INFO`** | 2 |
| 0x0c | `VMEM_INFO` | 3 | **0x28** | **`EXTNL_VMEM_INFO`** | 3 |
| **0x0d** | **`JOBMANAGER_INFO`** | 3 | **0x29** | **`IPMI_INFO`** | 1 |
| **0x0e** | **`AMM_CMDBUF_INFO`** | 6 | **0x2a** | **`DMEM_INFO`** | 1 |
| **0x0f** | **`APR_CMDBUF_INFO`** | 6 | **0x2c** | **`VMEM_INFO2`** | 3 |
| **0x10** | **`AC_INFO`** | 9 | **0x2d** | **`RESOURCE_INFO`** | 1 |
| **0x11** | **`AMM_ERROR_INFO`** | 9 | **0x2e** | **`EXTNL_APP_INFO`** | 8 |
| **0x12** | **`APR_ERROR_INFO`** | 9 | **0x30** | **`APP_INFO2`** | 1 |
| **0x13** | **`CPP_EXC_INFO`** | **0x10** | **0x31** | **`CP_INFO`** | 1 |
| **0x14** | **`PACKAGE_INFO`** | 0x11 | 0x32 | `SUMMARY_INFO` | 2 |
| **0x15** | **`AMPR_CTR_INFO`** | 0x11 | **0x34** | **`SYSTEM_INFO3`** | 1 |
| **0x16** | **`APR_FILE_INFO`** | 0x11 | **0x35** | **`SYSTEM_INFO5`** | 1 |
| 0x17 | `TTY_INFO` | 1 | **0x36** | **`SYSTEM_INFO6`** | 1 |
| 0x18 | `SYSTEM_TTY_INFO` | 1 | 0x19 | `GPU_INFO` | 1 |
| 0x1a | `GPU_META_INFO` | 1 | | | |

This resolves the `block_id`-0 ambiguity completely: rows 0x0e–0x16 are the `AMM_*`/`APR_*`/
`AC`/`CPP_EXC`/`PACKAGE`/`AMPR` group, which is why they all shared
`(block_id 0, +0x10 0, +0x14 1)` and could not be told apart from the table alone.

Two `struct_version` values appear here that no dump contains: **0x10** (`CPP_EXC_INFO`) and
**0x8** (`EXTNL_APP_INFO`), extending the set in §3.1 to twelve distinct values.

**The descriptor index is a per-build table position, not a stable identifier.** The fw10.01
writer's emitter (`FUN_0002d0d0`, the counterpart of 4.03's `FUN_00028f80`) shows the same
blocks at different indices:

| block | `n_type` | `sv` | index on fw4.03 | index on fw10.01 |
|-------|----------|-----|-----------------|------------------|
| `SYNC_PRIM_INFO` | 0x502005 | 3 | 7 | 7 |
| `CONTROLLER_INFO` | 0x506003 | 7 | 0x21 | **0x27** |
| `UNJOIN_THR_INFO` | 0x502015 | 0x12 | — | **0x17** |

`CONTROLLER_INFO` shifted by 6 as the eight new entries were inserted ahead of it. Only
`n_type` and `block_id` are stable across firmware; **never key anything on the index**.

That table also attributes one of the `block_id`-0 rows: **`UNJOIN_THR_INFO` is index 0x17 on
fw10.01** (row: rev 1, `block_id` 0, +0x10 0, +0x14 1), and its emitter argument
`struct_version` 0x12 independently confirms the 0x12 measured from the dumps (§3.1 table).
Note fw4.03's index 0x17 is a *different* block — `TTY_INFO` — which is exactly the instability
just described.

**Mining these writers further has sharply diminishing returns.** The number of emit call sites
carrying a literal block name *falls* with firmware: **five on fw4.03**
(`SYNC_PRIM_INFO`, `USER_INFO`, `CONTROLLER_INFO`, `STORAGE_INFO`, `SYSTEM_INFO3`), **three on
fw10.01** (`SYNC_PRIM_INFO`, `CONTROLLER_INFO`, `UNJOIN_THR_INFO`), and **none at all on
fw12.00**, whose decompilation contains no block-name string. The remaining 13 unattributed
`block_id`-0 rows are not reachable from these three binaries.

#### The complete header table — every block type, measured

The observable half of that descriptor table, read out of the dumps themselves. Every value is
constant across all 9 dumps unless shown as `fv:value` pairs, which mark the revision-gated
fields of §3.3. This supersedes any partial listing elsewhere in this document.

| block | `n_type` | `sv` | `revision` | `block_id` | +0x10 | +0x14 | `count_or_size` |
|-------|----------|-----|-----------|-----------|-------|-------|-----------------|
| `COREFILE_INFO` | 0x501001 | 1 | 0 | 0x1000 | 1 | ffffffff | **= container `formatVersion`** |
| `SYSTEM_INFO` | 0x501002 | 2 | 0 | 0x1001 | 0 | 0x10 | 0x40 |
| `PROCESS_INFO` | 0x502001 | 2 | **5/6/9** | 0x1002 | 0 | 1 | 0x110/0x148/0x118 |
| `THREAD_INFO` | 0x502002 | 2 | **2/2/3** | 0x1003 | 0 | 1 | 0x138 |
| `THREAD_REG_INFO` | 0x502003 | 2 | 0 | 0x1004 | 1 | 1 | varies (record count) |
| `MODULE_INFO` | 0x502004 | 2 | 1 | 0x1005 | 0 | 1 | varies (first record size) |
| `SYNC_PRIM_INFO` | 0x502005 | 3 | 1 | 0x1007 | 0 | 1 | 0x60 |
| `APP_INFO` | 0x502007 | 2 | **2/4/4** | 0x1008 | 0 | ffffffff | 0x58/0x60/0x60 |
| `FIBER_ULT_INFO` | 0x502008 | 1 | 0 | 0x100c | 0 | 1 | 0x90 |
| `VMEM_INFO` | 0x50200a | 3 | 2 | 0x1010 | 0 | 1 | 0x48 |
| `APR_CMDBUF_INFO` | 0x50200d | 6 | 0 | 0 | 0 | 1 | 0x74 |
| `APR_ERROR_INFO` | 0x502010 | 9 | 0 | 0 | 0 | 1 | 0x2c |
| `AMPR_CTR_INFO` | 0x502013 | **0x11** | 0 | 0 | 0 | 1 | 0x80 |
| `UNJOIN_THR_INFO` | 0x502015 | **0x12** | 0 | 0 | 0 | 1 | 0x144 |
| `WT_INFO` | 0x502016 | **0x13** | 0 | 0 | 0 | 1 | 0x10 |
| `TTY_INFO` | 0x503001 | 1 | 0 | 0x100a | 0 | 2 | varies |
| `SYSTEM_TTY_INFO` | 0x503002 | 1 | 0 | 0x100b | 0 | 2 | 0x20038 |
| `GPU_INFO` | 0x504001 | 1 | **1/1/2** | 0x1009 | 0 | ffffffff | 0x100000 |
| `GPU_META_INFO` | 0x504002 | 1 | **2/2/3** | 0x1026 | 0x14 | ffffffff | 0x30 |
| `GPU_INFO2` | 0x504003 | 1 | 0 | 0 | 0 | ffffffff | 0xfc000 |
| `GPU_INFO3` | 0x504004 | 7 | 0 | 0 | 0 | ffffffff | 0x32000 |
| `USER_INFO` | 0x505001 | 1 | 1 | 0x100f | 0 | ffffffff | 0x68 |
| `VIDEOOUT_INFO` | 0x506002 | 1 | **1/3/4** | 0x101a | 0 | ffffffff | 0xc8/0x104/0x104 |
| `CONTROLLER_INFO` | 0x506003 | 7 | 0 | 0x1022 | 0 | ffffffff | 8 |
| `STORAGE_INFO` | 0x506004 | 1 | 0 | 0x1023 | 0x13 | ffffffff | 1 |
| `DEVICE_INFO` | 0x506005 | 1 | 0 | 0x1025 | 0x14 | ffffffff | 2 |
| `FREQUENCY_INFO` | 0x506007 | 9 | 0 | 0 | 0 | 1 | 0x20 |
| `SUMMARY_INFO` | 0x508004 | 2 | 0 | 0x3000 | 0x15 | ffffffff | 1 |
| `SYSTEM_INFO8` | 0x509005 | 9 | 0 | 0 | 0 | 0x11 | varies (body length) |
| `SYSTEM_INFO10` | 0x509007 | **0x15** | 0 | 0 | 0 | ffffffff | 0x2c0 |

Two header claims hold without exception across all 30 block types in all 9 dumps, confirming
the writer's code path: **`header_size` is 0x18 everywhere**, and **+0x18 is zero everywhere**.

The revision-gated blocks are exactly the six named in §3.3 — `PROCESS_INFO`, `THREAD_INFO`,
`APP_INFO`, `GPU_INFO`, `GPU_META_INFO`, `VIDEOOUT_INFO` — independently reconfirmed here.

Note the four blocks with `struct_version` ≥ 0x11 (`AMPR_CTR_INFO` 0x11, `UNJOIN_THR_INFO`
0x12, `WT_INFO` 0x13, `SYSTEM_INFO10` 0x15) all carry `block_id` 0, consistent with §3.2's
reading that the zero-`block_id` blocks are later additions. Their versions are near-
consecutive, suggesting a separate numbering series from the 1–9 used by the older blocks —
but that is an observation, not a proof.

**`SYSTEM_INFO3` (`n_type` 0x509002) is a block type absent from all 9 dumps**, confirming the
namespace is larger than the observed set. Its `n_type` also extends §3.2's `0x509xxx`
"extended system" range, which previously held only `SYSTEM_INFO8` (0x509005) and
`SYSTEM_INFO10` (0x509007).

**The writer is `/system/sys/coredump.elf`**, shipped in the firmware — the file analysed here
as `coredump_fw4.03.elf` is that binary renamed (the descriptor table sits at file offset
0x42390 in both). It is the **complete** writer: the raw binary contains all 15 block-name
strings and all 16 `n_type` constants.

> **A methodological warning, learned the hard way here.** Searching the *decompiled C* for
> `n_type` constants finds only the five that appear as immediates in code, which invites the
> false conclusion that the binary emits only five blocks. It does not: the names and types
> live in `.data` and the emitter is **table-driven**. A second 0x18-stride table at file
> offset **0x48290** holds the `n_type` column — index 0 = 0x501001 (`COREFILE_INFO`),
> index 1 = 0x501002 (`SYSTEM_INFO`), aligning with descriptor rows 0 and 1. Search the raw
> binary, not the decompilation, before concluding anything is absent.

Locating it took one scan of the firmware tree for three independent signatures — the
`COREFILE_INFO` descriptor row, block-name strings, and `n_type` constants. Of 536 files in the
4.03 tree, exactly one carries the descriptor table. Two other system binaries reference block
names without the table: `SceSysCore.elf` (`PROCESS_INFO`, `USER_INFO`) and
`Sce.PlayStation.Orbis.dll.sprx` (`MODULE_INFO`, `GPU_INFO`, `APP_INFO`) — consumers or
contributors, not the writer. The many `.dll.sprx` hits for `APP_INFO`/`USER_INFO` alone are
unrelated name collisions with VSH types.

### 3.2 The `n_type` namespace

`n_type` is `0x0050_PQRS`, where the third nibble group is a subsystem:

| range | subsystem | blocks |
|-------|-----------|--------|
| `0x501xxx` | dump/system identity | `COREFILE_INFO` 0x501001, `SYSTEM_INFO` 0x501002 |
| `0x502xxx` | process & threads | `PROCESS_INFO` 0x502001, `THREAD_INFO` 0x502002, `THREAD_REG_INFO` 0x502003, `MODULE_INFO` 0x502004, `SYNC_PRIM_INFO` 0x502005, `APP_INFO` 0x502007, `FIBER_ULT_INFO` 0x502008, `VMEM_INFO` 0x50200a, `APR_CMDBUF_INFO` 0x50200d, `APR_ERROR_INFO` 0x502010, `AMPR_CTR_INFO` 0x502013, `UNJOIN_THR_INFO` 0x502015, `WT_INFO` 0x502016 |
| `0x503xxx` | logging | `TTY_INFO` 0x503001, `SYSTEM_TTY_INFO` 0x503002 |
| `0x504xxx` | GPU | `GPU_INFO` 0x504001, `GPU_META_INFO` 0x504002, `GPU_INFO2` 0x504003, `GPU_INFO3` 0x504004 |
| `0x505xxx` | user | `USER_INFO` 0x505001 |
| `0x506xxx` | devices | `VIDEOOUT_INFO` 0x506002, `CONTROLLER_INFO` 0x506003, `STORAGE_INFO` 0x506004, `DEVICE_INFO` 0x506005, `FREQUENCY_INFO` 0x506007 |
| `0x508xxx` | summary | `SUMMARY_INFO` 0x508004 |
| `0x509xxx` | extended system | `SYSTEM_INFO3` **0x509002** (never populated in these 9 dumps; found in the writer, §3.1), `SYSTEM_INFO8` 0x509005, `SYSTEM_INFO10` 0x509007 |

#### The complete namespace, from the writer's `n_type` enumeration

`coredump.elf` carries a second 0x18-stride table — a flat enumeration of every `n_type` the
writer knows (file offset 0x48290 on 4.03; located in any build by the `0x501001` entry
signature). It is **not** the descriptor table and is not index-aligned with it: the emitter
takes `n_type` as an explicit call argument, so this table is a separate enumeration, most
likely the collection order.

Read out of all three writers, it gives the namespace in full: **61 distinct block types**, of
which the 9 dumps exhibit only 29.

**Every type is now named.** The names are reached only by RIP-relative `lea` — there is no
name pointer array anywhere in the binary — and the `n_type` is a plain `imm32` beside it
(Ghidra renders it `&DAT_005xxxxx` because the value looks like an address). Scanning the text
segment for RIP-relative references to each name string and reading the nearby immediate
recovers the mapping for **all 53 names on fw4.03 and all 60 on fw10.01**, with a single
unambiguous candidate for every one.

The method self-validates: all 26 blocks whose `n_type` was independently measured from the
dumps come back **exactly right**, including `SYSTEM_INFO3` = 0x509002, which matches the emit
call site found in the decompilation.

| `n_type` | name | | `n_type` | name |
|----------|------|-|----------|------|
| 0x501001 | `COREFILE_INFO` | | 0x502019 | `FGC_INFO` \* |
| 0x501002 | `SYSTEM_INFO` | | 0x503001 | `TTY_INFO` |
| 0x501003 | `SYSTEM_INT_INFO` \* | | 0x503002 | `SYSTEM_TTY_INFO` |
| 0x502001 | `PROCESS_INFO` | | 0x504001 | `GPU_INFO` |
| 0x502002 | `THREAD_INFO` | | 0x504002 | `GPU_META_INFO` |
| 0x502003 | `THREAD_REG_INFO` | | 0x504003 | `GPU_INFO2` |
| 0x502004 | `MODULE_INFO` | | 0x504004 | `GPU_INFO3` |
| 0x502005 | `SYNC_PRIM_INFO` | | 0x505001 | `USER_INFO` |
| 0x502006 | `FILE_INFO` \* | | 0x505002 | `USERFILE_INFO` \* |
| 0x502007 | `APP_INFO` | | 0x505003 | `USERSTRING_INFO` \* |
| 0x502008 | `FIBER_ULT_INFO` | | 0x506001 | `HMD_INFO` \* |
| 0x502009 | `ULT_SYNC_INFO` \* | | 0x506002 | `VIDEOOUT_INFO` |
| 0x50200a | `VMEM_INFO` | | 0x506003 | `CONTROLLER_INFO` |
| 0x50200b | `JOBMANAGER_INFO` \* | | 0x506004 | `STORAGE_INFO` |
| 0x50200c | `AMM_CMDBUF_INFO` \* | | 0x506005 | `DEVICE_INFO` |
| 0x50200d | `APR_CMDBUF_INFO` | | 0x506007 | `FREQUENCY_INFO` |
| 0x50200e | `AC_INFO` \* | | 0x506008 | `HMD2_INFO` \* |
| 0x50200f | `AMM_ERROR_INFO` \* | | 0x507001 | `EXTNL_PROC_INFO` \* |
| 0x502010 | `APR_ERROR_INFO` | | 0x507002 | `EXTNL_VMEM_INFO` \* |
| 0x502011 | `CPP_EXC_INFO` \* | | 0x507003 | `IPMI_INFO` \* |
| 0x502012 | `PACKAGE_INFO` \* | | 0x507004 | `DMEM_INFO` \* |
| 0x502013 | `AMPR_CTR_INFO` | | 0x507006 | `VMEM_INFO2` \* |
| 0x502014 | `APR_FILE_INFO` \* | | 0x507007 | `RESOURCE_INFO` \* |
| 0x502015 | `UNJOIN_THR_INFO` | | 0x507008 | `EXTNL_APP_INFO` \* |
| 0x502016 | `WT_INFO` | | 0x508002 | `APP_INFO2` \* |
| 0x502017 | `MID_LID_INFO` \* | | 0x508003 | `CP_INFO` \* |
| 0x502018 | `AIO_SUBMIT_INFO` \* | | 0x508004 | `SUMMARY_INFO` |
| 0x509001 | `SYSTEM_INFO2` \* | | 0x509005 | `SYSTEM_INFO8` |
| 0x509002 | `SYSTEM_INFO3` \* | | 0x509006 | `SYSTEM_INFO9` \* |
| 0x509003 | `SYSTEM_INFO5` \* | | 0x509007 | `SYSTEM_INFO10` |
| 0x509004 | `SYSTEM_INFO6` \* | | | |

`*` = never appears in any of the 9 dumps (32 of the 61).

**`0x507xxx` is the external-process subsystem.** Previously an unnamed range with nothing ever
observed, it is now readable: `EXTNL_PROC_INFO`, `EXTNL_VMEM_INFO`, `EXTNL_APP_INFO`,
`IPMI_INFO`, `DMEM_INFO`, `VMEM_INFO2`, `RESOURCE_INFO`. The format can evidently capture a
**second process** — its modules, memory map and app identity — alongside the faulting one,
presumably when the crash involves an IPMI peer.

The `SYSTEM_INFO` series is numbered 2, 3, 5, 6, 8, 9, 10 — **`SYSTEM_INFO4` and
`SYSTEM_INFO7` do not exist** in any of the three writers.

Three things fall out of this that no amount of dump analysis could have shown:

1. **An entire subsystem, `0x507xxx`, exists and is invisible in every dump** — 7 block types,
   none ever populated. The subsystem table earlier in this section had no `0x507` row at all.
2. **`SUMMARY_INFO` (0x508004) is absent from this enumeration**, though it is present in
   every dump. Consistent with its role as the *index* of the other blocks (§4.8): it is
   emitted outside the normal collection loop. Note the enumeration does list 0x508001–3,
   none of which has ever been seen.
3. **The registry grew by exactly 8 types between 4.03 and 10.01** — 0x502015
   (`UNJOIN_THR_INFO`), 0x502016 (`WT_INFO`), 0x502017, 0x502018, 0x502019, 0x505003,
   0x509006, 0x509007 (`SYSTEM_INFO10`) — going 53 → 61 entries. This independently matches
   the descriptor table growing 55 → 63 over the same firmware step (§3.1). Two separate
   tables, same delta of 8: strong mutual confirmation that both were read correctly.

#### The block names the dumps never show

The writer also carries the name strings. Extracting every `*_INFO` string gives **42 names on
fw4.03 and 47 on fw10.01** (none removed between them). Against the 30 block types these dumps
exhibit, that reveals **23 block types by name** that no dump has ever contained:

| name | plausible domain | first seen in |
|------|-----------------|---------------|
| `HMD_INFO`, `HMD2_INFO` | head-mounted display / VR state | 4.03 |
| `IPMI_INFO` | inter-process messaging | 4.03 |
| `DMEM_INFO` | direct (physical) memory | 4.03 |
| `EXTNL_VMEM_INFO`, `EXTNL_PROC_INFO`, `EXTNL_APP_INFO` | state of an *external* process — a second process captured alongside the faulting one | 4.03 |
| `CPP_EXC_INFO` | C++ exception state | 4.03 |
| `AMM_ERROR_INFO`, `AMM_CMDBUF_INFO` | an `AMM` subsystem paired exactly like the `APR_*` blocks (§4.18) | 4.03 |
| `APR_FILE_INFO` | third `APR_*` block | 4.03 |
| `FILE_INFO`, `USERFILE_INFO` | open file state | 4.03 |
| `JOBMANAGER_INFO` | job/task scheduler | 4.03 |
| `PACKAGE_INFO` | the title's package | 4.03 |
| `RESOURCE_INFO` | — | 4.03 |
| `ULT_SYNC_INFO` | user-level threading, sibling of `FIBER_ULT_INFO` | 4.03 |
| `SYSTEM_INT_INFO` | — | 4.03 |
| `AIO_SUBMIT_INFO` | async I/O submissions | **10.01** |
| `FGC_INFO` | — | **10.01** |
| `MID_LID_INFO` | — | **10.01** |
| `USERSTRING_INFO` | — | **10.01** |

Several of these would be valuable in a dump that carried them. `CPP_EXC_INFO` would name the
in-flight C++ exception on a `std::terminate` abort; `FILE_INFO` would give open file handles;
the `EXTNL_*` trio implies the format can capture a *second* process's state alongside the
faulting one; and `AMM_ERROR_INFO`/`AMM_CMDBUF_INFO` mirror the `APR_*` pair that §4.18 showed
appears only when that subsystem is the cause of death — so an `AMM` fault would likely produce
its own matched pair.

The names could not be paired to specific `n_type` values: the string table and the `n_type`
enumeration are separate, differently ordered, and of different lengths (47 names against 61
types), so any pairing by position would be a guess. What is established is the *set* of names
and which firmware introduced each. Note the extraction pattern requires a `_INFO` suffix, so
it misses `SYSTEM_INFO3/8/10`, `GPU_INFO2/3` and `WT_INFO`, all of which are known from
elsewhere; the true name count is therefore a few higher than 47.

`block_id` (+0x0c) is a *different*, older numbering and is **not** derivable from `n_type`:
`0x1000` `COREFILE_INFO`, `0x1001` `SYSTEM_INFO`, `0x1002` `PROCESS_INFO`, `0x1003`
`THREAD_INFO`, `0x1004` `THREAD_REG_INFO`, `0x1005` `MODULE_INFO`, `0x1007` `SYNC_PRIM_INFO`,
`0x1008` `APP_INFO`, `0x1009` `GPU_INFO`, `0x100a` `TTY_INFO`, `0x100b` `SYSTEM_TTY_INFO`,
`0x100f` `USER_INFO`, `0x1010` `VMEM_INFO`, `0x101a` `VIDEOOUT_INFO`, `0x1022`
`CONTROLLER_INFO`, `0x1023` `STORAGE_INFO`, `0x1025` `DEVICE_INFO`, `0x1026` `GPU_META_INFO`,
`0x3000` `SUMMARY_INFO`. The remaining block types carry `block_id` **0** —
`GPU_INFO2`, `GPU_INFO3`, `SYSTEM_INFO8`, `SYSTEM_INFO10`, `FREQUENCY_INFO`, `AMPR_CTR_INFO`,
`UNJOIN_THR_INFO`, `APR_CMDBUF_INFO`, `APR_ERROR_INFO` — consistent with these being later
additions that were never assigned one. **Key on `n_type` or the name, never on `block_id`.**

### 3.3 Versioning rules

Two independent version axes, both measured:

1. **`struct_version`** (+0x00) never changed for any block type in any dump. Treat a new
   value as "unknown layout, do not parse".
2. **`revision`** (+0x08) tracks the container `formatVersion`. It is constant within a
   version group for 30/30 block types, and bumps across groups for exactly six:

   | block | fv 0x11 | fv 0x12 | fv 0x17 |
   |-------|---------|---------|---------|
   | `APP_INFO` | 2 | 4 | 4 |
   | `PROCESS_INFO` | 5 | 6 | 9 |
   | `THREAD_INFO` | 2 | 2 | 3 |
   | `GPU_INFO` | 1 | 1 | 2 |
   | `VIDEOOUT_INFO` | 1 | 3 | 4 |
   | `GPU_META_INFO` | 2 | 2 | 3 |

   A revision bump means **the payload grew or moved**. `PROCESS_INFO` is the worked example:
   `n_descsz` is 0x214 at rev 5, 0x25c at rev 6 and 0x22c at rev 9. The *prefix* stayed put —
   pid at +0x20 and faulting tid at +0x30 verified correct in all three revisions against the
   filename pid and the `THREAD_REG_INFO` tid set — but the *tail* shifted: a second copy of
   the faulting tid sits at +0x130 in rev 5 and +0x138 in rev 9. Anything past roughly +0x130
   must be read per revision.

#### Where the revisions come from — and how to date a dump

The `revision` values are not properties of the dump: they are **columns of the writer's
descriptor table**, so they are fixed by the *firmware that produced the dump*. Reading the
table out of three writer builds settles this:

| block | `coredump_fw4.03` | `coredump_fw10.01` | `coredump_fw12.00` |
|-------|------------------|--------------------|--------------------|
| `PROCESS_INFO` | 5 | 9 | **10** |
| `THREAD_INFO` | 2 | 3 | 3 |
| `APP_INFO` | 2 | 4 | 4 |
| `GPU_INFO` | 1 | 2 | 2 |
| `GPU_META_INFO` | 2 | 3 | 3 |
| `VIDEOOUT_INFO` | 1 | 4 | 4 |
| `FIBER_ULT_INFO` | 0 | 1 | 1 |

Compare against the revisions actually observed (§3.3), and the dumps line up with writers:

| dump group | observed revisions (`PROC`/`THR`/`APP`/`GPU`/`GPUM`/`VOUT`) | writer |
|------------|--------------------------------------|--------|
| fv 0x11 (7 dumps) | 5, 2, 2, 1, 2, 1 | **exactly `fw4.03`** |
| fv 0x12 (`dump_3_1`) | 6, 2, 4, 1, 2, 3 | matches none of the three — an intermediate firmware between 4.03 and 10.01 |
| fv 0x17 (`dump_2_4`) | 9, 3, 4, 2, 3, 4 | **exactly `fw10.01`** — and *not* 12.00, which bumps `PROCESS_INFO` to rev 10 |

Two consequences worth stating plainly:

1. **A dump's producing firmware can be identified from its block revisions alone**, without
   `SYSTEM_INFO` (§4.5). `PROCESS_INFO`'s revision is the single most discriminating field —
   it is the only one that separates 10.01 from 12.00.
2. **`dump_2_4` was written by a 10.01-era firmware, not 12.00.** That is a measurement, not an
   assumption, and it bounds what that dump can be used as evidence for.

The `formatVersion` in the manifest tracks the same axis but more coarsely: 0x11 → 4.03-era,
0x12 → an intermediate build, 0x17 → 10.01-era. It is not the firmware version.

### 3.4 Block census

Measured across the 9 dumps. "note bytes" is the summed `n_descsz`, showing where the format's
bulk actually lives — the three GPU blocks are **81.3%** of it. Note however that those three
are ~97% zero fill (§4.13), so this table measures *allocation*, not information.

| block | in N/9 dumps | `n_descsz` min…max | total note bytes |
|-------|--------------|-------------------|------------------|
| `GPU_INFO` | 9 | 0x100024 (fixed) | 9,437,508 |
| `GPU_INFO2` | 9 | 0xfc024 (fixed) | 9,290,052 |
| `GPU_INFO3` | 9 | 0x32024 (fixed) | 1,843,524 |
| `SYSTEM_TTY_INFO` | 9 | 0x2005c (fixed) | 1,180,476 |
| `TTY_INFO` | 9 | 0x43cc … 0x48e6c | 987,084 |
| `VMEM_INFO` | 9 | 0x8534 … 0x5488c | 678,260 |
| `THREAD_REG_INFO` | 9 | 0x124c … 0x1e98c | 533,996 |
| `SYNC_PRIM_INFO` | 9 | 0x5a54 … 0xfd6c | 306,444 |
| `SYSTEM_INFO8` | 9 | 0x7bcc … 0x88ac | 304,796 |
| `MODULE_INFO` | 9 | 0x4664 … 0x7b7c | 211,924 |
| `THREAD_INFO` | 9 | 0x229c … 0x786c | 164,492 |
| `FREQUENCY_INFO` | 9 | 0x2784 (fixed) | 91,044 |
| `CONTROLLER_INFO` | 9 | 0x2c … 0x15e44 | 90,020 |
| `SYSTEM_INFO` | 9 | 0x1df4 … 0x1f8c | 69,420 |
| `FIBER_ULT_INFO` | 4 | 0x2af4 (fixed) | 43,984 |
| `SUMMARY_INFO` | 9 | 0xe7c … 0x109c | 34,052 |
| `USER_INFO` | 8 | 0x1cc … 0x9b4 | 12,008 |
| `UNJOIN_THR_INFO` | 1 | 0x2164 | 8,548 |
| `DEVICE_INFO` | 9 | 0x324 … 0x334 | 7,252 |
| `AMPR_CTR_INFO` | 9 | 0x224 (fixed) | 4,932 |
| `PROCESS_INFO` | 9 | 0x214 … 0x25c | 4,884 |
| `VIDEOOUT_INFO` | 9 | 0xe4 … 0x124 | 2,180 |
| `APP_INFO` | 9 | 0x7c … 0x8c | 1,172 |
| `SYSTEM_INFO10` | 1 | 0x2e4 | 740 |
| `GPU_META_INFO` | 9 | 0x4c (fixed) | 684 |
| `STORAGE_INFO` | 9 | 0x34 (fixed) | 468 |
| `COREFILE_INFO` | 9 | 0x2c (fixed) | 396 |
| `APR_ERROR_INFO` | 1 | 0x154 | 340 |
| `APR_CMDBUF_INFO` | 1 | 0x94 | 148 |
| `WT_INFO` | 1 | 0x34 | 52 |

**30 distinct block types**, 25,310,880 note bytes total.

---

## 4. Block layouts

Decoded so far: `THREAD_INFO` (§4.1), `TTY_INFO` (§4.2) and `SYSTEM_TTY_INFO` (§4.3), plus
`PROCESS_INFO`, `THREAD_REG_INFO` and `MODULE_INFO` (§4.4, carried over from the existing
extractor and re-verified here). The remaining 24 block types are **not yet decoded** — §5.

### 4.1 `THREAD_INFO` — `n_type` 0x502002, `block_id` 0x1003, `struct_version` 2

Present in 9/9 dumps. `n_descsz` 0x229c … 0x786c. Revision 2 (fv 0x11/0x12) and 3 (fv 0x17);
no layout difference was observed between them for the fields below.

**The thread table: tid, name, and stack bounds.** This is the block that names threads.

Records form a **size-prefixed chain starting at payload+0x1c** (the same idiom as
`MODULE_INFO`, and note that the `count_or_size` word at +0x1c *is* the first record's size —
0x138 in all 9 dumps). Record count equals the `THREAD_REG_INFO` thread count exactly in
9/9 dumps, and the two tid sets are **identical** in 9/9.

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` | chain walks cleanly to a record count matching the thread count, 9/9 |
| +0x04 | 4 | u32 | `tid` | the record tid set equals the `THREAD_REG_INFO` tid set exactly, 9/9 |
| +0x08 | 4 | u32 | `name_len` | length including the NUL |
| +0x0c | `name_len` | char[] | `name` | 4-byte padded. Matches the klog `thread name:` for the faulting thread in the 7 dumps whose klog names one. Values are real thread names: `eboot.bin` (main), `AsyncIOThread`, `SceUserServiceEvent`, `SceCoredumpHandler`, `Foreground Worker #0`, `J00` … |
| +N | 4 | u32 | UNKNOWN | observed only 3 and 4. The main thread is always 3. Not proven to be state or priority. |
| +N+4 | 8 | u64 | `stack_base` | **proven**: `RSP` from `THREAD_REG_INFO` lies inside `[stack_base, stack_base+stack_size)` for every thread in 5 of 9 dumps, and for the 13 non-fiber threads in each of the other 4 (§2.3) |
| +N+12 | 8 | u64 | `stack_size` | same proof. Observed 0x200000 for the main thread in 9/9, then 0x4000 … 0x60000 per thread |
| +N+20 | 0xc0 | | the fixed middle | decomposed below |
| +N+0xe0 | … | | the primitive list | zero-terminated chain, 0–2 entries |
| … | 8 + 8×N | | the trailing counted array | always `(8, 8)` and always all-zero |

`N` = `0x0c + align4(name_len)`.

#### The record tail is fully decoded

The section below used to say the tail was "not decoded". It is now walked end to
end, and the walk is self-checking: walking **forward** from `stack_size` through a fixed
192-byte middle and the primitive list lands on exactly the offset obtained by solving the
trailing `(count, elem_width=8, N × u64)` array **backwards** from the record end — in
**286 of 286** thread records across all dumps, with no record admitting a second candidate
offset. Two independent derivations meeting on every record is what makes this safe.

The 192-byte middle decomposes exactly:

| offset from `stack_size` end | size | content |
|------------------------------|------|---------|
| +0x00 | 0x18 | a 12-byte self-sized blob (its first `u32` is 12 in 286/286) plus 8 further bytes. **UNKNOWN** |
| +0x18 | 0x08 | `count` = 8, `element_width` = 8 |
| +0x20 | 0x40 | **the wait descriptor** — 8 × `u64`, below |
| +0x60 | 0x60 | `u64` ×6, `u32` ×4, `u64` ×4. **UNKNOWN** |

and `0x18 + 8 + 0x40 + 0x60 = 192`, landing on the primitive list.

#### The wait descriptor — what each thread is blocked on

This is the most useful thing in the block, and it was hiding in what §4.4 previously
described as a fixed 8-slot array of unknown purpose.

| element | field | evidence |
|---------|-------|----------|
| 0 | `reason_code` | a **deterministic function of the kind of primitive named in element 2**, with no exceptions: `0x1004` ⇒ condvar (120/120), `0x4` ⇒ event flag (56/56), `0x5` ⇒ semaphore (32/32), `0x2` ⇒ event queue (13/13). Two further codes are named below by a second, independent method |
| 1 | timeout / deadline | `0xFFFFFFFFFFFFFFFF` in 226/286 and 0 in 18; the remainder are large values consistent with a deadline in TSC ticks. The `-1` reading as "no timeout" is well supported; the tick reading of the others is **UNPROVEN**, and **REFUTED for reason `0x6`** — see below |
| 2 | **the primitive being waited on** | equals the address/handle of a primitive in this same record's nested list in **221/221** records that have one |
| 4 | the associated primitive | equals the *second* listed primitive in **120/120** records that list two — i.e. the mutex a condvar wait re-acquires |
| 3, 5, 6, 7 | UNKNOWN | |

A thread that is **not** blocked carries a stale descriptor: `reason_code` is 0 and the
remaining slots hold whatever was last there (element 2 was non-zero garbage in 4 records).
A parser must gate on the reason code and not present those bytes as fields.

#### Naming the reason codes from RIP — and what it settles

The primitive-kind method can only name codes whose threads *list* a primitive. Codes `0x3`
and `0x6` list none, so they were stuck. They are recoverable a second way, entirely from
material already in the dumps: join each thread's `reason_code` to that same thread's RIP
(§4.9 `THREAD_REG_INFO`, slot 18), resolve the RIP through `MODULE_INFO` to a module offset,
and read the syscall number out of the libkernel stub it lands in (`48 c7 c0 <imm32>` =
`mov rax, N`). Across all 10 dumps, **every code maps to exactly one stub**:

| reason | libkernel site | syscall | threads |
|--------|----------------|---------|---------|
| `0x1004` | `+0x38c` | — | 120/120 |
| `0x4` | `+0x1b2a` | — | 56/56 |
| `0x5` | `+0x1c8a` | — | 32/32 |
| `0x2` | `+0x144c` | **363 `kevent`** | 13/13 |
| `0x3` | `+0x10ec` | **240 `nanosleep`** | 15/15 |
| `0x6` | `+0x5aa` / `+0x7aa` | **29 `recvfrom`** / **54 `ioctl`** | 4/4 |

**`0x2` is the control.** It was already known to mean "event queue" from the primitive kind,
and the RIP correlation independently lands on `kevent` — the method reproduces a known-good
answer, which is what licenses trusting it for `0x3` and `0x6`.

So **`0x6` = blocked inside a kernel I/O syscall on a file descriptor.** Both members of the
class are fd-blocking calls, and neither is a userland primitive, which is exactly why those
records list none. Note the captured RIP is the `0f 05` **syscall instruction itself** for
`ioctl` and `recvfrom`, not the return address after it.

**Refuted:** element 1 as a deadline, for reason `0x6`. The two observed values
(`0x1607971b81448`, `0x7b30fb1a0476c`) convert with the dumps' own `TSC Frequency` (§4.3,
~1.5963 GHz) to 2.81 and 15.71 days, against a ~202 s uptime measured from the reason-`0x3`
records in the same dumps. Whatever element 1 carries for a kernel-syscall wait, it is not a
timeout. It stays **UNKNOWN**, reported raw.

**Not named:** `0x1`, `0x7`, `0xa`, `0xd`, `0x2000`. `0xd` is the interesting one — its 4
records put the RIP in `eboot.bin`, not in libkernel at all, so it is not a syscall wait.

Worked example, Title 1 `dump_1_1` — 18 of 25 threads blocked, every edge read from
the thread's own record:

```
J00 … J11                 eventflag wait   -> evf
AutoSave                  semaphore wait   -> Semaphore
FMOD mixer thread         semaphore wait   -> FMOD Semaphore
SceUserServiceEvent       eventflag wait   -> SceUserServiceGetEvent_0000019c
SceVideoOutServiceThread  eventqueue wait  -> (unnamed)
```

**This makes a `.prosperodmp` a wait-for graph.** §4.4's honest assessment — that
`SYNC_PRIM_INFO` is an inventory and not a wait-for graph — stands for *that block*, but the
edges it lacks are carried per thread here.

#### The trailing counted array — a negative result

The `(count, element_width, N × u64)` array at the very end of the record is **not** a call
stack and **not** a held-lock list.

- From the writer: it is built by **eight unconditional `push_back` calls** in the per-thread
  filler (`FUN_0000aee0`) from eight fixed, individually-addressed offsets
  (`+0x188 … +0x1c0`) of the opaque `sceDebugGetThreadInfo` result. There is no loop, no cap
  check, no stack walk and no lock-queue traversal, and `element_width` is the hard-coded
  literal 8 rather than a field. The count is therefore always 8 by construction.
- From the dumps: the count is 8 in **286/286** records and every one of the 2,288 values is
  **zero**.

So it is an allocated-but-never-filled 8-slot block. **Refuted**: both the "captured call
stack" and the "held-lock list" readings — the shape of the producer excludes them and the
data is empty in every dump. A parser should report it and move on.

There is a **second, structurally identical** 8-element array earlier in the record — the one
at middle +0x18 — and *that* one is the wait descriptor above. The two were easy to confuse;
they are distinguished by position, and only the earlier one carries data.

The main thread is always the first record, is always named `eboot.bin`, and always has a
`0x200000` (2 MiB) stack based at `0x7eedfc000` — in all 9 dumps across all 3 titles.

**UNRESOLVED**: the record chain does not consume the whole payload (it ends at 0x4078 of
0x607c in the Title 3 dump). Whatever follows the per-thread records is undecoded.

#### The record tail, from the writer's serialiser

`THREAD_INFO`'s emit path is `n_type` 0x502002, `struct_version` 2, descriptor index 4
(`emit_THREAD_INFO` at 0x26670). It writes the 0x38-byte note header, then the records built by
`FUN_00026790`, then **pads the block to an 8-byte boundary** (`((size + 7) & ~7) - size`) —
so trailing bytes after the last record are alignment, not data.

The records are enumerated per thread and serialised by `FUN_0002f7a0`, whose write sequence
*is* the record layout. In emission order:

| # | width | source offset | note |
|---|-------|---------------|------|
| 1 | u32 | — | total record size — **reserved first and backpatched at the end**, which is why the chain walks by size |
| 2 | u32 | +0x04 | tid |
| 3 | string | +0x08 | thread name (dedicated string writer) |
| 4 | u32 | +0x30 | UNKNOWN — only ever 3 or 4 |
| 5–6 | u64 ×2 | +0x34, +0x3c | `stack_base`, `stack_size` |
| 7 | 12 bytes | +0x44 | self-sized blob, then 8 further bytes |
| 8 | counted array | +0x50 | **the wait descriptor** — `(8, 8, 8 × u64)` |
| 9–14 | u64 ×6 | +0x7c … +0xa4 | three of these come from `sceDebugReadThreadRegisterForSDBGP` with selectors 0x10012 / 0x10005 / 0x10004; the selectors are UNKNOWN |
| 15–18 | u32 ×4 | +0xac … +0xb8 | UNKNOWN |
| 19–22 | u64 ×4 | +0xbc … +0xd4 | UNKNOWN |
| 23 | **nested list** | +0xe4 | the primitives this thread is blocked on, serialised by the shared `FUN_0002f6c0` and terminated by a `u32 0` |
| 24 | u32 | derived | count `N` = `(end − begin) / 8` of a `std::vector<uint64_t>` |
| 25 | u32 | literal | element width — literal **8** |
| 26 | `N` × u64 | +0xfc | the counted array — always 8 elements, always zero (above) |

Source offsets are into the struct filled by `FUN_0000aee0`, which is passed **unmodified** to
the serialiser — the single-thread path (`FUN_0001fc60`) fills a buffer and hands the same
address straight to `FUN_0002f7a0`, which is what proves the correspondence. Note the task
list named `FUN_0000ad80` as the per-thread filler; it is not — it is the thread *count*
query (`sceDebugGetThreadList` with a 1-slot buffer). `FUN_0000ade0` fetches the tid array
and `FUN_0000aee0` fills one thread.

Both `THREAD_INFO` and `VMEM_INFO` terminate their record chains with a **`u32 0`** rather than
relying on a count (§4.6). Treat that as the format's general convention for enumerated blocks.

### 4.2 `TTY_INFO` — `n_type` 0x503001, `block_id` 0x100a, `struct_version` 1

Present in 9/9 dumps. `n_descsz` 0x43cc … 0x48e6c. `revision` 0 in all 9.

**This is a structured, fully attributed log.** Every line carries the pid, the tid, the
process name, the thread name, two timestamps and the message text. It is *not* the klog —
the klog crash report lives in `SYSTEM_TTY_INFO` (§5) as unstructured text.

Records form a **size-prefixed chain starting at payload+0x1c** (`count_or_size` at +0x1c is
the first record's size). The chain walks the payload exactly in all 9 dumps, leaving only
4 or 8 zero bytes of final padding, and every record is consumed to the byte (measured
trailing slack: 0 for all 6,433 records across all 9 dumps).

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` | chain closes exactly on the payload end, 9/9 |
| +0x04 | 4 | u32 | marker | **0xFFFFFFFF in all 6,433 records of all 9 dumps** |
| +0x08 | 4 | u32 | UNKNOWN | 1 in 6,426 records, 2 in 7. A level/channel flag; the rare value was not tied to any message property. |
| +0x0c | 4 | u32 | `pid` | matches this dump's pid (from the filename) for exactly the records whose process name is the crashed game, 9/9 |
| +0x10 | 4+ | lp-string | `process_name` | e.g. `eboot.bin`, `SceShellUI`, `AgcCompositor.elf`, `orbis_audiod.elf` |
| +N | 4 | u32 | `tid` | **proven**: for records carrying this dump's pid, the tid is a member of the `THREAD_REG_INFO` tid set in **100%** of cases (1944/1944, 12/12, 2/2 … across all 9 dumps) |
| +N+4 | 4+ | lp-string | `thread_name` | **proven**: equals `THREAD_INFO`'s name for that tid in **100%** of those records |
| +M | 8 | u64 | `timestamp_local` | same tick rate as below, but a different epoch; **not** globally monotonic (it is per-process) |
| +M+8 | 8 | u64 | `timestamp_system` | **non-decreasing across the whole block in 9/9 dumps** — a system-wide monotonic counter |
| +M+16 | 4+ | lp-string | `message` | the log line, normally NL-terminated |

All strings are length-prefixed (length includes the NUL) and padded to 4 bytes.

**Tick rate: 1,596,300,000 Hz.** Derived by regressing `timestamp_system` against the
`[HH:MM:SS.ffffff]` wall-clock stamps that some system processes print inside their own
message text: 1,596,300,028 / 1,596,299,966 / 1,596,300,031 / 1,596,300,168 / 1,596,300,126
ticks per second in the five dumps whose sampled log window does not cross midnight. (The
other three dumps yield inflated rates purely because those wall-clock stamps carry no date,
so a log spanning midnight looks like a 17-hour window. They are not counter-evidence.)
Divide by 1.5963e9 for seconds.

**Why this block matters.** Most of `TTY_INFO` is *other processes*: in the Title 1
dumps only 2 of ~600 records belong to the crashed game, the rest coming from
`SceVoiceAndAgent`, `AgcCompositor.elf`, `SceMediaCoreServer` and so on. Any tool that
scrapes log text out of a dump without filtering on `pid` is reading other processes' logs.
This block makes that filter exact — attribution is by numeric pid **and** tid, cross-checked
against two other blocks, not by guessing from the text.

### 4.3 `SYSTEM_TTY_INFO` — `n_type` 0x503002, `block_id` 0x100b, `struct_version` 1

Present in 9/9 dumps, `n_descsz` **always exactly 0x2005c**, `revision` 0. This is the
system-wide kernel log, held as **raw text**, and it is where the `# registers:` /
`# backtrace:` / `#  xotext:` crash report actually lives.

The size decomposes exactly:

```
+0x00  0x20   common block header (count_or_size at +0x1c = 0x20038 = 0x38 + 0x20000)
+0x20  4      0xFFFFFFFF
+0x24  0x38   ring descriptor
+0x5c  0x20000  the ring itself: 128 KiB of text
```

The 0x38-byte descriptor is **byte-identical in all 9 dumps**, so it carries no per-dump
state and in particular **no write cursor**. Its only decoded field is a u32 `0x00020000` at
+0x50 — the ring size, matching the measured 0x20000. The rest is UNKNOWN (constant bytes
`90 00 00 00`, and two `01` words at +0x2c and +0x38).

#### The ring is delivered in chronological order — it does **not** need un-wrapping

This was the open question, and it is settled. Evidence, consistent across all 9 dumps:

- the ring is **full** — only 8 NUL bytes in 128 KiB;
- the ring **head** always starts mid-line (`'pmgr_create_app(), appid=8018...'`), i.e. the
  oldest surviving line was partially overwritten;
- the ring **tail** always ends with a *complete* line plus exactly 8 NUL bytes of padding;
- there is **no interior splice**: no run over 400 bytes without a newline anywhere;
- and decisively, where a dump contains more than one crash report, the report belonging to
  **this** dump's pid is the **last** one, in **9/9 dumps**, always at 82–90% through the ring.

So the oldest data is at the start and the newest at the end. A linear read is correct; there
is no wrap point to rotate around. The only artifact is that the first line is truncated.

#### There can be several crash reports, and picking the wrong one is easy

Each report begins `# A user thread receives a fatal signal`. Measured:

| dump | reports | pids present | this dump's report |
|------|---------|-------------|--------------------|
| Title 3 (`dump_3_1`) | 2 | 322, **334** | #2, at 90.0% |
| Title 2 (`dump_2_1`) | 2 | 131, **138** | #2, at 89.4% |
| Title 2 (`dump_2_2`) | 2 | 203, **212** | #2, at 89.4% |
| the other six | 1 | — | #1, at 81.8–88.2% |

The extra reports are **earlier crashes of earlier runs of the same title** — the pids differ
(131 then 138; 203 then 212; 322 then 334) because the title was relaunched. A parser must
select the report whose `proc ID:` equals the dump's own pid, never "the first" or "the most
recent match". Selecting the last report also works on this evidence, but pid matching is the
safer rule and is independently anchored.

#### Fields the report carries

`# exception: 0x... (NAME)` **or** a `# signal: N (SIGxxx)` + `# reason:` pair — not both.
Observed exception codes `0xa0020101 (PRX_NOT_RESOLVED_FUNCTION)` and
`0xa002c502 (APR_FATAL_ERROR_ASYNC)`; observed signal forms `10 (SIGBUS) / general protection
fault`, `12 (SIGSYS)`, and a bare `abort is called`. Then `# thread ID:`, `# thread name:`,
`# proc ID:`, `# proc name:`, the register block, `# backtrace:` and the module map.

**Cross-check against the sidecar**: the exception code in the ring matches
`coredump_info.json`'s `cause & 0xFFFFFFFF` exactly — `0xa002c502` for the Title 3 dump.
That gives two independent sources for the crash cause.

### 4.4 `SYNC_PRIM_INFO` — `n_type` 0x502005, `block_id` 0x1007, `struct_version` 3

Present in 9/9 dumps, `n_descsz` 0x5a54 … 0xfd6c, `revision` 1. An **inventory of named
synchronisation primitives** in the process: 179 … 709 records per dump.

Records form a size-prefixed chain from payload+0x1c (`count_or_size` = 0x60 = the first
record's size, the usual idiom).

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` | chain walks to a consistent record count in 9/9 |
| +0x04 | 4 | u32 | `class` | only ever **0** or **2**, in all dumps. See below — it is the key space, not a type |
| +0x08 | 4 | u32 | `id` | small, ascending through the chain (2, 3, 4 …), with larger values later |
| +0x0c | 8 | u64 | `addr_or_handle` | **one `u64`, not two `u32`s** — the writer emits an 8-byte copy here (field #4 of `FUN_0002f6c0`), and the name string begins at +0x14, which brackets it exactly |
| +0x14 | 4 | u32 | `name_len` | including the NUL |
| +0x18 | `name_len` | char[] | `name` | 4-byte padded |
| +N | … | | state sub-record | see below |

`N` = `0x18 + align4(name_len)`. The remainder is a nested sub-record whose own first word is
its length: `[u32 sub_size][u32 kind][u32 inner_size][state…]`. `sub_size` equals the
remaining bytes exactly.

**`class` is the key space.** Measured over 3,539 records: for `class` 2 the `u64` at +0x0c
**equals `id`** in **588/588** records, and for `class` 0 it never equals `id` in **2,951/2,951**.
So class 2 primitives are kernel objects addressed by handle and class 0 are user-space
primitives addressed by memory address. The earlier reading of +0x10 as "8 for class 0, 0 for
class 2" was the upper half of that `u64`, not a field.

**Refuted**: some primitive names embed a 16-hex-digit address (`SceLibcIHeap00000008001D3978`),
and it is tempting to read that as the record's own address. It is not — the embedded value
disagrees with the `u64` at +0x0c in **14/14** such records. The name carries the *heap's*
address; the record carries the lock inside it.

The names are real and identify the primitive: `SceLibcI_Malloc`, `SceLibcI_Atexit`,
`SceLibcI_Stream`, `SceLibcIHeap00000008001D3978`, `sceSysmoduleLock`, `SceNetLibnetSync`,
`SceAgcSubmitMtx00`, `FledgeSemaphore`, `FMOD Semaphore`, `Scheduler`, `User Malloc`.

**Owner/waiter tids exist but are almost never populated.** A word holding a live tid occurs
at sub-record offset +0x14 for class 0, and +0x20/+0x24 for class 2 — but only in a handful
of records per dump: **7, 0, 1, 1, 1, 0, 0, 2, 5** across the nine dumps. The records that do
carry one are `SceNetCtl`, `FledgeSemaphore`, `SceNpSmManagerSelector`,
`SceNpSessionSigCallout`, `Scheduler` (×2) and `FMOD Semaphore`, and the tids are all members
of the proven thread set.

**Honest assessment for deadlock work**: this block does *not* give a general "who holds
what" map. A primitive appears to record a tid only while actually held or waited on at
capture time, and in these dumps that is a handful of primitives — **zero** in both Title 2 dumps.
It is an inventory, not a wait-for graph. Do not expect it to name a deadlock
holder on its own.

> That assessment stands for this block, but it is no longer the last word on the format:
> the **wait edges live in `THREAD_INFO`** (§4.1), one per blocked thread, cross-checked
> against the primitive list embedded in the same record. Read the two together and a dump
> does give a wait-for graph.

**Trailing section**: the record chain stops ~0x2000 bytes short of the payload end in every
dump (0x2004 … 0x2010). That region is **entirely zero** — the block is simply
over-allocated. It is not undecoded data.

#### The record and its state sub-record, from the writer

`SYNC_PRIM_INFO` uses the same template as `THREAD_INFO` and `MODULE_INFO`: enumerate, collect
into a linked list of 0x3b0-byte nodes (`FUN_00025960`), serialise each, terminate with `u32 0`.
The per-record serialiser is `FUN_0002f6c0`:

| # | width | note |
|---|-------|------|
| 1 | u32 | record size — reserved, backpatched |
| 2 | u32 | |
| 3 | u32 | |
| 4 | u64 | |
| 5 | string | primitive name |
| 6 | sub-record | the state block — see below |

**The state sub-record is a tagged union, not a struct.** `FUN_0002f490` writes a reserved
size, then a `u32` **kind** discriminator, then branches to one of *fourteen* different
serialisers. This is why the sub-record resisted byte-level analysis: mutexes, condition
variables, semaphores, rwlocks and the rest do not share a layout, so averaging across records
could never converge. **A parser must switch on the kind field**, and must tolerate the
default case emitting nothing.

#### The kinds are named

Two independent lines of evidence, agreeing:

- **The primitives' own names.** The name is written by whatever created the primitive, so it
  is evidence entirely outside the writer. Over 3,539 records the separation is total — no
  semaphore-named primitive carries kind 5 and no event-flag-named primitive carries kind 6.
- **The writer's classifier at `FUN_0000b760`**, which maps the raw kernel object type
  returned by `sceDebugGetSyncObjectData` onto the kind, and the per-kind serialisers'
  payload shapes.

| kind | raw type | name | name evidence in the dumps | corroboration from the writer |
|------|----------|------|----------------------------|-------------------------------|
| 1 | 0x101 / 0x201 | **mutex** | `SceLibc_Mtx` ×403; 1,256 mutex-keyword hits of 2,535 records | owner scalars + one waiter list |
| 2 | 0x102 / 0x202 | **condvar** | `SceLibc_Cnd` ×35, and it is the kind a condvar wait names in every `THREAD_INFO` wait descriptor | **no state fields at all** — just a waiter list, which is exactly a condition variable |
| 3 | 0x103 / 0x203 | **rwlock** | every `*RWLock` and `port-…-rwl` name in the set | **proven**: the filler builds *two* lists, from `sceDebugGetSyncWaiterList` and `sceDebugGetSyncExclusiveWaiterList` — shared vs writer waiters |
| 4 | 0x104 / 0x204 | **UNKNOWN** | never appears in any dump | one scalar + a waiter list |
| 5 | 0x110 | **event flag** | `evf` ×52, `/vmicDdEvfAin` ×10 | a genuine 8-byte field (a 64-bit pattern) + 2 scalars |
| 6 | 0x106 / 0x206 / 0x120 | **semaphore** | `Semaphore` ×135, `FMOD Semaphore` ×47 | six scalars + a waiter list |
| 7 | 0x107 | **event queue** (a kqueue-style fd, *not* a lock) | `SceVideoOutServiceEq`, `EOP QUEUE`, `VideoOutQueue` | **proven**: filled from `sceDebugGetEventListForEQueueFd` and `sceDebugGetEventSubscriptionListForEQueueFd`, and it serialises two blobs of 32-byte kevent-style records rather than waiter tids |
| 0x80000001 … 0x80000007 | — | **UNKNOWN** | never appear | serialisers exist at 0x2ebc0 … 0x2f220; a scan of all 33,705 instructions found **no fw4.03 code path that produces them** |
| anything else | — | no payload | | the sub-record is just size + kind |

**The counted arrays inside these sub-records are waiter tid lists** — proven by NID, since
every one of kinds 1, 4, 5 and 6 fills them from `sceDebugGetSyncWaiterList`. The filler
zero-extends 32-bit kernel tids into `uint64_t`, which is why the element width is always 8.

**How clean the name evidence actually is.** Searching every record for names implying a
type, and counting how many carry a *different* kind:

| names implying | records | counter-examples |
|----------------|---------|------------------|
| mutex (`*_Mtx`, `*mutex*`) | 485 | **0** |
| semaphore | 172 | **0** |
| event flag (`evf`) | 22 | **0** |
| rwlock | 12 | **0** |
| condvar (`*_Cnd`) | 34 | **3** |

The three condvar exceptions are records named `SceLibc_Cnd` carrying kind 1 — libc's
condition variable and the mutex that guards it share a name, so the mutex inherits it. That
is an artefact of naming, not a contradiction. `eventqueue` is deliberately absent from this
table: "queue" in a name usually means a software command queue guarded by a mutex/condvar
pair (`SceNpSmRequestCmdQueue`), not a kernel event queue, so the naming test is worthless
there — kind 7 rests on the NID proof instead.

**The independent check that carries the most weight** does not use names at all. Each
blocked thread's wait descriptor (§4.1) carries a reason code *and* names a primitive, and
the two agree on the type in **221 of 221** cases across four kinds — condvar 120/120,
event flag 56/56, semaphore 32/32, event queue 13/13, with no mismatches. Two structures
written by different parts of the writer agree on what every primitive is.

Observed census across all dumps — only 6 of the 14 kinds ever occur:

| kind | class | records | `(sub_size, inner_size)` |
|------|-------|---------|--------------------------|
| 1 mutex | 0 | 2,535 | (0x28, 0x20) |
| 2 condvar | 0 | 301 | (0x14, 0x0c) mostly, (0x1c, 0x14) ×12 |
| 3 rwlock | 0 | 77 | (0x2c, 0x24) |
| 5 event flag | 2 | 298 | (0x28, 0x20) / (0x30, 0x28) |
| 6 semaphore | 2 | 290 | (0x2c, 0x24) / (0x34, 0x2c) |
| 7 event queue | 0 | 38 | variable, 0x14 … 0xd4 |

The earlier note that "`sub_type` is 1 for class-0 records and 5 or 6 for class-2" was
incomplete: class 0 also carries kinds 2, 3 and 7.

**Two practical findings from the builder:**

- **The primitive list is capped at 0x4000 (16,384) entries.** If the process has more, the
  writer takes the first 0x4000 and sets an error code of **0x800a0004**. A dump can therefore
  silently truncate this block, and 16,384 records is the signature of that having happened.
- **`FUN_0002f6c0` is shared**: it serialises both these records *and* the nested list inside
  each `THREAD_INFO` record (§4.1, item 23). So **every thread record embeds a list of sync
  primitives** — which is precisely the data needed to reconstruct a lock-ownership graph, and
  means a deadlock chain is recoverable from a dump without inferring it from stacks.

### 4.5 `SYSTEM_INFO` — `n_type` 0x501002, `block_id` 0x1001, `struct_version` 2

Present in 9/9 dumps, `n_descsz` 0x1df4 (8 dumps) / 0x1f8c (1), `revision` 0. **A labelled
key/value table of 45 entries** — the console's self-description, and the block that answers
"what firmware did this crash come from".

Entries form a size-prefixed chain from payload+0x1c, ending 8 bytes short of the payload
(zero padding).

| offset in entry | size | type | field |
|-----------------|------|------|-------|
| +0x00 | 4 | u32 | `entry_size` |
| +0x04 | 4 | u32 | UNKNOWN (1) |
| +0x08 | 4 | u32 | UNKNOWN (1) |
| +0x0c | 4 | u32 | UNKNOWN (0x34) |
| +0x10 | 4 | u32 | `key_len` (including NUL) |
| +0x14 | `key_len` | char[] | `key`, 4-byte padded |
| +N | 4 | u32 | `value_size` — 0x0c for a 4-byte value, 0x10 for an 8-byte value |
| +N+4 | 4 | u32 | `value_type` — 0 = u32, 1 = s32, 2 = u64 (inferred from widths) |
| +N+8 | 4 or 8 | | `value` |

The 45 keys, in order: `System software SDK version`, `vsh build number`,
`PS4 System software SDK version`, `auto update vsh build number`,
`System software SDK version 64`, `Auto update SDK version`, `Auto update SDK version 64`,
`HW Info`, `HW type`, `Hardware ID`, `NEO Hardware`, `CPU Info`, `CPUID Info`, `HDD Info`,
`HMD Status`, `NVMe Info`, `NVMe SMART Info`, `HMD2 Status`, `GPI Switch`, `System Language`,
`HDR MaxFFTML`, `HDR MaxTML`, `HDR MinTML`, `IDU mode`, `NEO Mode`, `Boost Mode`, `GPU Mode`,
`RTC Value`, `System Time`, `TSC Frequency`, `TSC Value`, and `Runtime Config 0` … `13`.

#### Firmware version

`System software SDK version` is the firmware, encoded **BCD-style — read the bytes as
decimal digits, not as binary**:

| dump | raw | firmware | `PS4 System software SDK version` | `vsh build number` |
|------|-----|----------|-----------------------------------|--------------------|
| Title 1 ×4 | `0x04030000` | **4.03** | `0x09040001` | 801383 |
| Title 2 `dump_2_1` / `dump_2_2` / `dump_2_3` | `0x04030000` | **4.03** | `0x09040001` | 801383 |
| Title 3 `dump_3_1` | `0x05500008` | **5.50** | `0x09690001` | 995707 |
| Title 2 `dump_2_4` | `0x10010000` | **10.01** | `0x12090001` | 1550770 |

So `0x04` `0x03` reads as 4.03, and `0x10` `0x01` as 10.01 — a binary reading would give
"16.01" and be wrong. Seven of the nine dumps are from firmware **4.03**.

The `PS4 System software SDK version` of `0x09040001` on the 4.03 consoles is the same value
this project uses as its target SDK, which is a useful independent corroboration of both.

#### TSC Frequency confirms the TTY clock

`TSC Frequency` reads **1,596,300,075 … 1,596,300,195 Hz** across the nine consoles (it is a
per-console calibration, so it varies in the last few digits). This **independently confirms**
the tick rate derived in §4.2 by regressing `TTY_INFO` timestamps against wall-clock stamps in
the log text, which gave 1,596,300,028 … 1,596,300,168. Two unrelated derivations agreeing to
seven significant figures. Use this field rather than the constant when converting timestamps.

### 4.6 `VMEM_INFO` — `n_type` 0x50200a, `block_id` 0x1010, `struct_version` 3

Present in 9/9 dumps, `n_descsz` 0x8534 … 0x5488c, `revision` 2. **The virtual-memory region
map**: 460 … 5,107 named regions per dump. Size-prefixed record chain from payload+0x1c,
ending ~0x200 bytes short (zero padding).

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` | chain walks consistently in 9/9 |
| +0x04 | 8 | u64 | `start` | the first region is `0x400000`, the eboot load base |
| +0x0c | 8 | u64 | `end` | **inclusive** — the first region ends `0x4853fff` |
| +0x14 | 4 | u32 | UNKNOWN | mostly 0 |
| +0x18 | 4 | u32 | UNKNOWN | mostly 0 |
| +0x1c | 4 | u32 | `prot` | **fully decoded** — see below |
| +0x20 | 4 | u32 | UNKNOWN | 0, occasionally 12 |
| +0x24 | 4 | u32 | `type` | observed 0, 1, 2, 6, 10 (see below) |
| +0x28 | 8 | u64 | `committed_size` | equals `end - start + 1` for committed regions; **0** for reservations |
| +0x30 | 4 | u32 | `name_len` | including NUL |
| +0x34 | `name_len` | char[] | `name` | 4-byte padded |
| +T | 4 | u32 | UNKNOWN | **zero in 14,564/14,564 records** |
| +T+4 | 1 | u8 | UNKNOWN | zero in all |
| +T+5 | 1 | u8 | UNKNOWN | zero in all |
| +T+6 | 2 | u16 | UNKNOWN | zero in all |

`T` = `0x34 + align4(name_len)`. The record does **not** end at the name: the callback emits
four more fields after it, taken from source `+0x2c`, `+0x30`, `+0x31` and `+0x32`. That is
what makes the size identity work — `record_size == align4(name_len) + 60` holds for
**14,564/14,564** records across all dumps, with 0x34 bytes of head and 8 bytes of tail
around the name. The four tail fields exist but are never populated in any dump.

Region `type` **8** also occurs (2 records), alongside the 0, 1, 2, 6 and 10 tabulated below.

**Validation — the strongest in this spec**: every `PT_LOAD` window in the core falls inside
a `VMEM_INFO` region, in **all 9 dumps** (145/145, 102/102, 104/104, 99/99, 18/18, 112/112,
192/192 …). Module segments from `MODULE_INFO` land inside a region about 90% of the time
(e.g. 194/208, 174/192); the shortfall is not explained and is left open.

`committed_size` is a real field, not a mis-parse: every region where it differs from
`end - start + 1` has `committed_size == 0` and `type == 1` — pure address-space
**reservations** with nothing committed. In the largest dump 4,589 of 5,107 regions are such
reservations.

#### `prot` — decoded against the SDK's own header

`SCE_KERNEL_PROT_*` in the PS5 SDK 10.00 `target/include` defines exactly this bit layout:

| bit | constant | value |
|-----|----------|-------|
| 0 | `SCE_KERNEL_PROT_CPU_READ` | 0x01 |
| 1 | `SCE_KERNEL_PROT_CPU_WRITE` / `_CPU_RW` | 0x02 |
| 2 | `SCE_KERNEL_PROT_CPU_EXEC` | 0x04 |
| — | `SCE_KERNEL_PROT_CPU_ALL` | 0x07 |
| 4 | `SCE_KERNEL_PROT_GPU_READ` | 0x10 |
| 5 | `SCE_KERNEL_PROT_GPU_WRITE` | 0x20 |
| — | `SCE_KERNEL_PROT_GPU_ALL` / `_GPU_RW` | 0x30 |

Every observed value now decodes:

| observed | meaning |
|----------|---------|
| 0 | no access |
| 1 | CPU read |
| 3 | CPU read+write |
| 4 | CPU execute |
| 17 (0x11) | CPU read + GPU read |
| 19 (0x13) | CPU read+write + GPU read |
| 51 (0x33) | CPU read+write + GPU read+write |
| 195 (0xC3) | CPU read+write + bits 0x40 and 0x80, which are **not defined** in the SDK header |

This also **proves** the `MODULE_INFO` segment-flag reading in §4.10: the fixed sequence
4, 1, 1, 3 is CPU-execute, CPU-read, CPU-read, CPU-read+write. That was an inference from the
shared encoding; it is now confirmed against vendor constants.

`type` groups the regions, by the names they carry:

| type | count (one dump) | sample names |
|------|------------------|--------------|
| 0 | 2 | `(NoName)SceSysCore.elf`, `SceGnmDingDong` |
| 1 | 13 | unnamed reservations, `Context 0_64KB`, `SceAgcRegShadow`, `SceAgcDriver` |
| 2 | 148 | `executable`, `SceKernelTlsBlkApp8`, `SceNpSdkClient` |
| 6 | 43 | thread stacks — `FMOD feeder thread`, `SceNetStun`, `SceNpSessionSigWorker` |
| 10 | 260 | module images — `libSceRazorCpu.sprx`, `libSceRandom.sprx`, `anon:000800a8cefd` |

Names are genuinely useful: the eboot's own mappings are `executable`, module images carry
the module filename, thread stacks carry the thread name, and there are 42 regions named
`stack guard`.

#### How `VMEM_INFO` is written — from the writer's code

The emit path is `n_type` 0x50200a, `struct_version` 3, descriptor index 0xc, then:

1. the 0x38-byte note header (§3.1);
2. a region enumerator (`call 0xca70`) invoked with a **per-region callback at 0x28830**;
3. a terminating `u32 0` — so the record chain ends with a zero size, not at a count.

The callback writes each record as a sequence of explicit writes, which gives the record layout
directly:

```asm
mov  eax, dword ptr [rdi + 0x34]   ; variable-length part of the source entry
add  eax, 0x3f
and  eax, 0xfffffffc               ; total_size = (len + 0x3f) & ~3
mov  dword ptr [rbp - 0x2c], eax
call write                          ; u32 total_size      -> record +0x00
lea  rsi, [rbx]        ; edx=8  -> write                  ; u64 src+0x00  -> record +0x04
lea  rsi, [rbx + 8]    ; edx=8  -> write                  ; u64 src+0x08  -> record +0x0c
lea  rsi, [rbx + 0x1c] ; edx=8  -> write                  ; u64 src+0x1c  -> record +0x14
```

The full write order, read out of the callback at 0x28830 (which Ghidra leaves undefined —
disassemble the range 0x28830–0x289ef directly), maps every emitted field to its source
offset and confirms the byte-level table above field for field:

| record | size | source | record | size | source |
|--------|------|--------|--------|------|--------|
| +0x04 | 8 | src+0x00 | +0x24 | 4 | src+0x14 |
| +0x0c | 8 | src+0x08 | +0x28 | 8 | src+0x24 |
| +0x14 | 8 | src+0x1c | +0x30 | 4 | src+0x34 (name length) |
| +0x1c | 4 | src+0x10 | +0x34 | var | `*(src+0x38)`, 4-byte padded |
| +0x20 | 4 | src+0x18 | +T … +T+7 | 4,1,1,2 | src+0x2c, +0x30, +0x31, +0x32 |

The highest source offset touched is +0x38 (a pointer), so the **source entry is exactly
0x40 bytes**, and the fixed wire bytes total 0x3c.

**Not located**: the function that fills that source entry. `get_xrefs_to(0x28830)` returns
nothing — the callback is reached only through an untyped function-pointer table — and none
of the binary's virtual-memory imports produce a struct of this shape. This binary imports
only two: `sceDebugGetVirtualMemoryInfoForCoredump` and
`sceDebugGetVirtualMemoryDetailInfoForCoredump`, and both of their wrappers
(`FUN_0000c600`/`c730`/`c860`/`c940` and `FUN_0000cc30`) embed the region name **inline in a
fixed 32-byte buffer** rather than as the length+pointer pair at +0x34/+0x38 that 0x28830
requires. There is no `sceKernelVirtualQuery`-shaped import at all. So the semantic names for
source +0x00/+0x08/+0x10/+0x14/+0x18/+0x1c/+0x24/+0x2c/+0x30-0x32 are **not** available from
the writer; the names in the table above rest on the dump-side evidence (the first region
being the eboot load base, the `prot` bits matching the SDK header, `committed_size` being
zero exactly for `type` 1 reservations).

**Note the block-name collision.** This binary carries three distinct strings: `VMEM_INFO`
(0x3d80b), `VMEM_INFO2` (0x3daa2) and `EXTNL_VMEM_INFO` (0x3dda8). `VMEM_INFO2` is built by
`FUN_00028a70` over `sceDebugGetVirtualMemoryDetailInfoForCoredump` and emits a **flat fixed
0x78-byte record with the name inline** — a different and simpler shape. Do not read the two
paths as one.

Two things follow that the byte-level analysis could not establish:

- **The record is a fixed ~0x40-byte head plus a variable tail**, since `total_size` is derived
  as `(variable_len + 0x3f) & ~3`. That explains why the chain walks cleanly but the tail
  length varies per region.
- **The field at record +0x14 is a `u64`, not two `u32`s.** It is written as a single 8-byte
  copy from source offset +0x1c, so the "+0x14 / +0x18 unknown" pair listed in §5 is one
  64-bit value, and splitting it was a parsing artefact. Note also the source skips +0x10..+0x1b
  entirely — the writer deliberately does not emit that part of the kernel's entry.

The same technique applies to the other blocks with unexplained record tails: the emit sites are
`FUN_00026480` (`THREAD_INFO` and `THREAD_REG_INFO`, which share one function),
`FUN_00020680` (`MODULE_INFO`), and the callback pattern above for anything enumerated. Note
that several of these call sites sit in code Ghidra leaves undefined, so they need
`create_function` before they will decompile.

### 4.7 `PROCESS_INFO` — `n_type` 0x502001, `block_id` 0x1002, `struct_version` 2

Present in 9/9 dumps. Three struct revisions: **5** (`n_descsz` 0x214, 7 dumps), **6** (0x25c,
Title 3) and **9** (0x22c, Title 2 `dump_2_4`). The fields below sit at the same
offsets in **all three** revisions — it is the region past ~+0x130 that moves (§3.3).

| offset | size | type | field | evidence |
|--------|------|-------|----------|
| +0x20 | 4 | u32 | `pid` | equals the pid in the filename, 9/9 |
| +0x2c | 4 | u32 | UNKNOWN | 0x33 |
| +0x30 | 4 | u32 | `faulting_tid` | member of the `THREAD_REG_INFO` tid set, 9/9 |
| +0x60 | 4 | u32 | `fault_sub_size` | 0x54 |
| +0x64 | 4 | u32 | `fault_sub_type` | 2 |
| **+0x68** | 4 | u32 | **`fault_code`** | **see below** |
| +0x6c | 4 | u32 | UNKNOWN | 8 |
| +0xe8 | 4+ | lp-string | `process_name` | `eboot.bin` |
| +0xf8 | 4+ | lp-string | `process_path` | `/app0/eboot.bin`, `/app0/./base_game/eboot.bin` |

#### The fault code at +0x68

This is the field a triage tool should read instead of scraping klog text. It holds **either**
a system exception code **or** a POSIX signal number — the same either/or the klog text shows:

| dump | +0x68 | klog says | corroborated by |
|------|-------|-----------|-----------------|
| Title 3 `dump_3_1` (rev 6) | `0xa002c502` | `exception: 0xa002c502 (APR_FATAL_ERROR_ASYNC)` | `coredump_info.json` cause `0x…A002C502` |
| Title 2 `dump_2_1` / `dump_2_2` | `0xa0020101` | `exception: 0xa0020101 (PRX_NOT_RESOLVED_FUNCTION)` | — |
| Title 2 `dump_2_4` (rev 9) | `0xa002000b` | *(no numeric code — "abort is called")* | `coredump_info.json` cause `0x…A002000B` |
| Title 1 ×4 | `10` | `signal: 10 (SIGBUS)` | — |
| Title 2 `dump_2_3` | `12` | `signal: 12 (SIGSYS)` | — |

Proven in **8/9** dumps against the klog text, and in the 9th — where the klog prints no
numeric code at all — against `coredump_info.json`. Note that dump: the structured field
gives you `0xa002000b` where the text gives you only the words "abort is called". **The block
is strictly better than the text here.** Discriminate the two forms by magnitude: values with
the top bits set (`0xa002…`) are system exception codes, small values are signal numbers.

### 4.8 `SUMMARY_INFO` — `n_type` 0x508004, `block_id` 0x3000, `struct_version` 2

Present in 9/9 dumps, `n_descsz` 0xe7c … 0x109c, `revision` 0. **A self-describing manifest of
the whole dump** — it indexes every state block by `n_type` and accounts for the captured
memory. Read this block first; it tells you what the dump contains and how complete each part
is.

A flat array of **fixed 0x44-byte records** starting at **payload+0x20** (54 … 62 records).

> The writer's "literal `u32` 1 before the records" **is** the `count_or_size` word at +0x1c,
> inside the common header — it is not an extra word in the body. So the first record starts
> at +0x20, not +0x24. Verified by the 0xffffffff sentinel: starting at +0x20 gives 56 clean
> records in the Title 3 dump and starting at +0x24 gives zero.

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `n_type` | matches the note `n_type` of a real block |
| +0x04 | 16 | | zero | in every record of every dump |
| +0x14 | 4 | u32 | UNKNOWN | 0x15 … 0x1e |
| +0x18 | 4 | u32 | UNKNOWN | large, varies per block |
| +0x1c | 4 | u32 | UNKNOWN | large, varies per block |
| +0x20 | 8 | u64 | `allocated` | **equals the block's `PT_NOTE` `p_filesz` exactly — 215/215 records across all 9 dumps, zero mismatches.** Equivalently it equals note framing + `n_descsz`, verified 240/240 including the 10th dump — i.e. it *is* the caller's declared `total_size` (§3.1) |
| +0x28 | 8 | u64 | `used` | bytes actually written (≤ `allocated`) |
| +0x30 | 8 | u64 | UNKNOWN | usually equals `used` |
| +0x38 | 8 | u64 | UNKNOWN | small (4, 12) |
| +0x40 | 4 | u32 | terminator | **0xFFFFFFFF in every record** |

#### The record layout, from the writer

`emit_SUMMARY_INFO` (0x254f0) writes the 0x38-byte note header, then a literal **`u32 1`**, then
one record per block descriptor — iterating `FUN_00001e60()` entries via `FUN_00001e80(i, &p)`.
Unlike the other enumerated blocks it has **no `u32 0` terminator**; the count comes from the
descriptor enumeration.

Each record is a fixed **0x44 (68) bytes**, written in this order:

| record offset | width | source | note |
|---------------|-------|--------|------|
| +0x00 … +0x1c | 8 × u32 | `p+0x30, 0x34, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c` | consecutive `u32`s from the descriptor |
| +0x20 … +0x38 | 4 × u64 | `p+0x10, 0x18, 0x20, 0x28` | the allocated/used byte counts |
| +0x40 | u32 | literal **0xffffffff** | written from a constant — a per-record sentinel, not data |

This resolves the fields previously listed as unknown: record **+0x14, +0x18 and +0x1c are the
sixth, seventh and eighth `u32`s** of the leading run (source `p+0x44`, `p+0x48`, `p+0x4c`) —
the same family as the five before them, not a distinct structure. The four `u64`s follow them,
which is why a parser that assumed the `u64`s began earlier mis-framed the tail.

Note the trailing 0xffffffff is emitted per record from a fixed local, so it is a reliable
record-boundary check when walking this block.

#### It does not account for itself

The set of `n_type`s `SUMMARY_INFO` marks as emitted (`allocated > 0`) equals the set of
blocks actually present in the dump **exactly**, in all 10 dumps — with one systematic
exception: `SUMMARY_INFO`'s own `n_type` 0x508004 is present in the dump but carries
`allocated = used = 0`. It is written last and cannot size itself. A tool that uses this
block as an index must add itself back.

#### `used` explains the padding

Where `used` < `allocated`, the difference is exactly the zero padding observed inside the
block. `SYNC_PRIM_INFO` in the Title 3 dump reports `allocated` 0xfd88 and `used`
0xdd7c — and §4.4 independently found its record chain ending at 0xdd5c (+0x20 header =
0xdd7c). The console's own accounting confirms the padding conclusion. Likewise `THREAD_INFO`
reports used 0x4098 of 0x6098, matching §4.1's observation that its record chain stops short.

#### The memory record

One record carries `n_type` **0x2000** rather than a `0x0050xxxx` block id. Its `allocated`
and `used` both equal **the exact sum of every `PT_LOAD` `p_filesz` in the core** — verified
in **9/9 dumps** (0xb6140, 0x3ff750, 0x3fff70, 0x3feb30, 0xbc90, 0x8ad90, 0xfc610 …). So
this record accounts for the captured process memory.

Note the three Title 1 values — 0x3ff750, 0x3fff70, 0x3feb30 — all sit just under
**0x400000 (4 MiB)**. That is strong evidence of a **4 MiB budget on captured memory**, which
would explain the mini-dump behaviour of §2.2: dumps with many threads (25) crowd right up to
the cap, while the 2-thread Title 2 dumps use only 0xbc90. Treated as a likely cap rather
than a proven one, since no dump exceeds it to demonstrate truncation.

#### It also reveals blocks that were not emitted

30 … 37 records per dump carry `allocated = used = 0` for `n_type`s that appear in **no**
dump seen here. These are block types the collector knows about but that produced nothing:
`0x501003`, `0x502006`, `0x502009`, `0x50200b`, `0x50200c`, `0x50200e`, `0x50200f`,
`0x502011`, `0x502012`, `0x502014`, `0x505002`, `0x506001`, `0x506008`, `0x507001`–`0x507008`,
`0x508001`–`0x508003`, `0x509001`–`0x509004`, `0x509006`. So the format's catalogue is
substantially larger than the 30 block types these 9 dumps happen to contain — a parser
should expect unknown `n_type`s and skip them gracefully.

### 4.9 `THREAD_REG_INFO` — `n_type` 0x502003, `block_id` 0x1004, `struct_version` 2

Thread count at +0x1c, fixed **0x910**-byte records from +0x24.

**The record is self-describing** — do not hardcode the register-file geometry:

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` | 0x910 |
| +0x04 | 4 | u32 | `tid` | matches THREAD_INFO / TTY_INFO tid sets |
| +0x08 | 4 | u32 | `slot_count` | **72 in all 230 threads of all 9 dumps** |
| +0x0c | 4 | u32 | `slot_stride` | **0x20 in all 230** |
| +0x10 | count×stride | | register file | `0x10 + 72 × 0x20 = 0x910` — exactly the record size |

Slot assignment (index = x86 ModRM number for the GPRs), measured over all 230 threads:

**The 0x20 stride is uniform allocation, not vector width.** Measured over all 230 threads:
**48 of the 72 slots have their upper 24 bytes zero in every thread of every dump.** For the
GPRs, `rip`, `rflags` and `fs_base` the slot is an 8-byte value followed by 24 bytes of
padding. Only slots 31–54 ever use more than 8 bytes.

Slot assignment (index = x86 ModRM number for the GPRs), measured over all 230 threads:

| slots | meaning | evidence |
|-------|---------|----------|
| 0–15 | `rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8`…`r15` | match the klog register block |
| 18 | `rip` | matches the klog |
| 21 | `rflags` | matches the klog |
| 22 | x87 control word | **0x037f in all 230** |
| 30 | x87 tag word (**inferred**) | **constant 0x2ffff in all 230.** Its low 16 bits are `0xffff` — the tag-word encoding for *all eight x87 registers empty* — which independently agrees with slots 31–38 carrying the empty/indefinite pattern. Two fields corroborating each other is why this is named where slot 29 is not; the upper bits (`0x2`) remain unexplained. |
| 29 | x87 status word (**inferred**) | non-zero in all 230; values 0x9fc0/0x9fe0. Named by its position in the FXSAVE ordering below, not proven. |
| **31–38** | **`ST0` … `ST7`** — the x87 register stack | 8 consecutive slots, **low 8 bytes zero and bytes 8–9 = `0xffff` in all 230 threads** — the 80-bit empty/indefinite pattern (zero mantissa, all-ones exponent). Their position immediately before the 16 XMM slots matches the FXSAVE layout exactly. |
| **39–54** | **`xmm0` … `xmm15`** | exactly 16 consecutive slots, holding IEEE float bit patterns (`0xbf800000` = −1.0f, `0x3f800000` = +1.0f, `0x3f000000` = 0.5f) and ASCII fragments from SIMD string operations (`0x2a2a2a2a2a2a2a2a` = `"********"`, `"rn Novic"`, `"host\tPha"`). Bytes 0–16 are used (128-bit XMM); bytes 16–32 are non-zero in a **minority** of threads (2–25 of 230 per slot), consistent with AVX upper halves being present only for threads that used them. |
| 61 | UNKNOWN | **constant 0xffff4ff0 in all 230** |
| 71 | `fs_base` / TCB pointer | equals the base of a captured 0x60 window, for every thread in every dump (§2.2) |
| **16, 17, 19, 20** | **reserved — always zero** | fully zero in all 230 threads |
| 24–28, 55–60, 62–70 | reserved — always zero | fully zero in all 230 threads |
| 23 | UNKNOWN | low 8 bytes non-zero in only 14 of 230 threads (values 0x20, 0x30) |

Taken together, slots 22 and 29–54 form a complete **FXSAVE-style FPU/SSE state block**: control
word, status word, tag word, `ST0`–`ST7`, then `XMM0`–`XMM15`.

### 4.10 `MODULE_INFO` — `n_type` 0x502004, `block_id` 0x1005, `struct_version` 2

Size-prefixed record chain from +0x1c. Strings at record+0x50 are name, original name, path and
a fingerprint (length-prefixed, 4-aligned); segment entries follow.

Newly decoded in the previously-unknown record header:

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x0c | 4 | u32 | **`sdk_version`** | see below |
| +0x10 | 4 | u32 | UNKNOWN | 0x00200101 for every module |
| +0x04, +0x08, +0x14…+0x50 | | | UNKNOWN | addresses and sizes, not individually proven |

**`sdk_version` at +0x0c** is the SDK the module was built against, in the same BCD encoding
as §4.5. In every dump the dominant value equals that console's firmware exactly — those are
the firmware-supplied modules — while a handful of modules carry a different, older value:

| dump | firmware | firmware modules | game-bundled modules | the eboot |
|------|----------|------------------|----------------------|-----------|
| Title 1 ×4 | 4.03 | `0x04030000` ×41–43 | `0x04000042` ×5–7 | `0x04000042` |
| Title 2 ×3 | 4.03 | `0x04030000` ×30–47 | `0x04000042` ×7–8 | `0x04000042` |
| Title 2 `dump_2_4` | 10.01 | `0x10010000` ×59 | `0x04000042` ×6 | `0x04000042` |
| Title 3 | 5.50 | `0x05500008` ×47 | `0x04000042` ×4 | `0x06000038` |

This is directly useful to a backporting tool: it reads, per module, which SDK that module
claims — including the eboot's own. Note the Title 3 eboot reports SDK `0x06000038`
(6.00) while its console is firmware 5.50, whereas the Title 2 and Title 1 eboots
report `0x04000042` (4.00).

**Segment flags** are perfectly regular: every module has **exactly 4 segments** with flags
**4, 1, 1, 3** in that order — 438 modules across all 9 dumps, no exceptions. The encoding is
`SCE_KERNEL_PROT_CPU_*` (read 0x01, write 0x02, exec 0x04), **confirmed against the SDK header**
(§4.6), so the four segments are CPU-execute, CPU-read, CPU-read, CPU-read+write. These are
*not* ELF `p_flags`, where read+exec would be 5.

#### The record header, from the writer's serialiser

`MODULE_INFO` is built exactly like `THREAD_INFO` (§4.1): enumerate, collect into a linked list
of 0x160-byte nodes (`build_MODULE_INFO_records` at 0x215e0), serialise each node, terminate
with a `u32 0`. The serialiser is `FUN_000316c0`, and its write sequence is the record layout:

| # | width | note |
|---|-------|------|
| 1 | u32 | total record size — reserved first, backpatched at the end |
| 2 | u64 | |
| 3 | u32 | the SDK version already documented at record +0x0c |
| 4–5 | u16 ×2 | |
| 6–7 | u64 ×2 | |
| 8–11 | u32 ×4 | |
| 12 | length-prefixed, **0x1c bytes** | fixed 28-byte blob, element width 4 |
| 13–15 | 3 × length-prefixed string | |
| 16 | u32 count + `count` bytes | variable blob, element width 4 |
| 17 | **nested list**, each element **0x18 bytes** | the **segment entries** — 0x18 matches the segment stride already established |
| 18 | u32 0 | terminates the segment list |
| 19 | u32 count, u32 `8`, `count` × u64 | counted 64-bit array, same shape as `THREAD_INFO`'s tail |
| 20 | u32 count + `count` bytes | second variable blob |
| 21–22 | u32 ×2 | |
| 23 | u64 | final field |

This accounts for the record head that was previously unexplained outside +0x0c/+0x10, and it
independently confirms the 0x18-byte segment entry size.

**Verified against real records — the head is fully accounted for.** Walking a record from
+0x00 in the order above lands exactly where the existing tooling expects:

| offset | field | measured (`dump_1_1`, first record) |
|--------|-------|-------------------------------------|
| +0x00 | u32 total size | 0x26c |
| +0x04 | u64 | 0 |
| +0x0c | u32 | 0x4000042 — the module's SDK version |
| +0x10 / +0x12 | u16 ×2 | 0x101 / 0x20 |
| +0x14 | u64 | 0x400010 — the load address |
| +0x1c | u64 | 0x1c0ec80 |
| +0x24 … +0x30 | u32 ×4 | 3, 4, 0, 1 |
| +0x34 | **self-sized 0x1c blob** | its first word is its own length (0x1c), so it spans +0x34…+0x4f |
| +0x50 | length-prefixed fields begin | `"eboot.bin"`, `"Game.elf"`, `"/app0/eboot.bin"`, then a 0x14-byte binary fingerprint |

The subtlety is in the writer helper: `FUN_0002d600(fd, ptr, len, 4)` writes `len` bytes
**starting at `ptr`**, and `ptr`'s first `u32` *is* `len` — the length word lives inside the
blob rather than preceding it. That is why the 28-byte structure sits before the strings
without displacing them.

#### Where the head fields come from — and what is still unnamed

The per-module filler is `FUN_0000c0a0`, called from `build_MODULE_INFO_records` (0x215e0).
Its imports, resolved by NID:

| NID | name | role |
|-----|------|------|
| `HaI8g79+OOA` | `sceDebugGetModuleList` | module count (`FUN_0000bf90`) and the module-id array (`FUN_0000c030`) |
| `+cSD1hGmg+0` | `sceDebugGetModuleInfo` | fills the whole per-module source struct in one call |
| `18ylu1q-Us8` | `sceDebugGetModuleMetaData` | called once with a NULL buffer for the size, then again to fill a metadata byte vector |

The four previously-unexplained `u32`s now have their source offsets, and nothing more:

| record | source offset | status |
|--------|---------------|--------|
| +0x24 | src+0x098 | **UNKNOWN** |
| +0x28 | src+0x0a0 | **UNKNOWN** |
| +0x2c | src+0x088 | **UNKNOWN** |
| +0x30 | src+0x648 | **UNKNOWN** — far from the other three, sitting immediately before the third string buffer |

**The 0x1c blob at +0x34 is decoded structurally**: `[u32 0x1c][u64 src+0xb8][u32 src+0xc0]
[u64 src+0xc8][u32 src+0xd0]` = 4+8+4+8+4 = 28 bytes. Its leading length is a **hard-coded
literal**, not a count of anything variable — it exists purely so a parser can skip the fixed
sub-block. The four payload fields are **UNKNOWN**.

**Refuted**: that the 0x1c blob is the segment table. The `(flags, addr, size)` triples live
in their own variable-length list further down the record — built in `FUN_0000c0a0` from
source +0x0d8 with a 24-byte stride and a parallel flag array, and written by
`FUN_000316c0` as `[u32 count][N × 0x18-byte entries]`. That is item 17 of the emission
order, exactly where the existing parser already reads them.

Also newly visible: record +0x12 is **computed, not copied** — 0x10 by default, 0x20 when
src+0x094 is 1, and 0 when it is anything else non-zero. A tri-state flag whose meaning is
**UNKNOWN**.

`sceDebugGetModuleInfo` returns an opaque SCE-private struct and this binary carries no
DWARF, no struct typedefs and no naming strings for it, so the offsets above are as far as
static analysis reaches. These are honest holes, not unexamined ones.

`MI_STRINGS_OFF = 0x50` is exactly
right and its fourth length-prefixed field genuinely is the fingerprint. An earlier revision of
this section suspected a conflict between the writer's emission order and the extractor's
offsets; there is none — the apparent conflict came from misreading that helper. What the walk
does add is the previously unexplained head: the four `u32`s at +0x24…+0x30 and the self-sized
blob at +0x34.

### 4.11 `APP_INFO` — `n_type` 0x502007, `block_id` 0x1008, `struct_version` 2

Present in 9/9, `n_descsz` 0x7c … 0x8c. Revisions **2** (fv 0x11) and **4** (fv 0x12/0x17).
Three length-prefixed strings from payload+0x20, then a short numeric tail:

| field | value |
|-------|-------|
| `title_id` | `TITLE0002`, `TITLE0001`, `TITLE0003` |
| `title_name` | `Title 2`, `Title 1`, `Title 3` |
| `app_version` | `01.000.028`, `01.004.001`, `01.005.400` |
| +0x00 (tail) | **`sdk_version`** — `0x04000042` for Title 2 and Title 1, `0x06000038` for Title 3 |
| +0x0c | 0xFFFFFFFF |
| +0x10 | 1 |
| +0x14 | `sdk_version` **repeated** |
| +0x1c | constant `0x80a80006` (rev 2; absent/shifted in rev 4) |

The `sdk_version` here **equals the eboot's `sdk_version` from `MODULE_INFO`+0x0c** (§4.10) in
all 9 dumps — two independent fields agreeing, which confirms both.

### 4.12 `FIBER_ULT_INFO` — `n_type` 0x502008, `block_id` 0x100c, `struct_version` 1

Present in **4/9 dumps — exactly the four Title 1 dumps**, the fiber-using title
identified in §2.3. `n_descsz` 0x2af4 in all four.

Size-prefixed chain from payload+0x1c: **76 fixed-size records of 0x90 bytes** in every one of
the four dumps, ending 0x18 bytes short (zero padding).

| offset in record | size | type | field |
|------------------|------|------|-------|
| +0x00 | 4 | u32 | `record_size` (0x90) |
| +0x04 | 4 | u32 | `name_len` (6) |
| +0x08 | 6 | char[] | `name` — `"fiber"`, 4-byte padded |
| +0x10 | 8 | u64 | UNKNOWN (e.g. 0x27893a0) |
| +0x18 … +0x90 | | | UNKNOWN — addresses and sizes, not individually proven |

76 fibers in a title with 25 threads, 12 of which were running on non-thread stacks, is
consistent with the job system inferred in §2.3. Fields beyond the name are **not decoded**.

### 4.13 The GPU blocks — and why they are mostly empty

`GPU_INFO` (0x504001), `GPU_INFO2` (0x504003) and `GPU_INFO3` (0x504004) have **fixed**
`n_descsz` of 0x100024, 0xfc024 and 0x32024 in all 9 dumps, and together account for 20.5 MB
of the 25.3 MB of note payload. That makes them look like the bulk of the format. **They are
almost entirely zero.**

Measured over the body (payload past the 0x20 header), as a percentage of **non-zero bytes**:

| block | fill | detail |
|-------|------|--------|
| `GPU_INFO` | **2.5 – 5.9%** | content is sparse but spread out to ~0xcc4fe of 0x100004 |
| `GPU_INFO2` | **0.0%** | **entirely zero in 8 of 9 dumps.** Only Title 2 `dump_2_4` has any content at all, and its last non-zero byte is at 0x4015 of 0xfc004 |
| `GPU_INFO3` | **0.0 – 0.2%** | **entirely zero in 8 of 9 dumps**; the same one dump reaches 0x9e10 of 0x32004 |

So roughly **19 MB — about 75% of the entire note payload of these 9 dumps — is zero fill in
pre-allocated GPU buffers.** The format's apparent bulk is reservation, not data. A tool that
skips these three blocks loses almost nothing and avoids most of the decompressed size.

Cross-dump comparison per 4 KiB page (identical across all 9 dumps vs varying):

| block | pages | all-zero and identical | identical non-zero | varying |
|-------|-------|------------------------|--------------------|---------|
| `GPU_INFO` | 256 | 86 | 0 | 170 |
| `GPU_INFO2` | 252 | **251** | 0 | 1 |
| `GPU_INFO3` | 50 | **47** | 0 | 3 |

No page is identical-and-non-zero in any block, so none of this is a static table of reset
values — what content exists is genuine per-capture state.

> **RETRACTED 2026-08-20 — the `GPU_INFO3` = register-shadow identification below is WRONG,
> and the method that produced it is unsafe.** It rested only on `0x32000` matching the two
> `0x19000` shadow buffers. Content refutes it: `GPU_INFO3` is byte-identical and **all-zero
> across five dumps** of one title, while `memtrace` sampling of the actual shadow buffers
> shows **11 of 64 bytes changing** — on a backported title *and* on a stock, non-backported
> one. The shadow is live on both; this block is not it.
>
> Two lessons, both paid for: **matching a block to a region by size alone is a coincidence
> detector, not an identification** — and **a single sample of a sparse region cannot
> distinguish live from dead.** A working title's shadow reads mostly-zero at any one instant,
> which is exactly how "this block is empty, therefore the region is empty" survived several
> rounds of checking.
>
> `GPU_INFO2` = `SceAgcDdid` rests on the same size-match evidence and must be treated as
> **unconfirmed**, even though the klog `gc: ddid:` line independently agrees it is empty.
> The sizes below are measured and correct; the region *names* attached to them are not.

#### What `GPU_INFO2` and `GPU_INFO3` actually are, from a live memory map

Their fixed sizes match named GPU regions **exactly**, taken from `ps5dbg maps` on a live
4.03 title (FF7 Rebirth) while it was rendering:

| block | body size | region | live extent |
|-------|-----------|--------|-------------|
| `GPU_INFO` | `0x100000` | `SceGnmDumpArea` | `0xfe0300000 – 0xfe0400000` |
| `GPU_INFO2` | `0x0fc000` | `SceAgcDdid` | `0xf00008000 – 0xf00104000` |
| `GPU_INFO3` | `0x032000` | the **register shadow** | 2 × `0x19000`, see below |

All three match to the byte, which refines the earlier "`Sce.Debug:Gn2` is the likely source
of `GPU_INFO2`" note: whatever name the query uses, the *region* is `SceAgcDdid`.

`GPU_INFO2` being empty is corroborated by a second, independent source — the console's own
klog prints the DDID queue state during a GPU reset, and all four queues read empty:

```
gc: ddid: (Q0:w0,r0,i0) (Q1:w0,r0,i0) (Q2:w0,r0,i0) (Q3:w0,r0,i0)
```

`GPU_INFO3`'s `0x32000` is not a region extent but a **declared content size**. The live
`SceAgcRegShadowInfo` area (`0xf00140000`) holds a table of `0x28`-byte descriptors, two
populated and the rest zero:

```
entry 0:  va = 0x0000000fe0008000   size = 0x19000   3bf 2000 2281 2400 2843 0
entry 1:  va = 0x0000000fe0021000   size = 0x19000   3bf 2000 …
```

Entry 1's base is exactly entry 0 + `0x19000`, the mapped `SceAgcRegShadow` region is
`0x34000` (two buffers plus padding), and 2 × `0x19000` = `0x32000` = `GPU_INFO3`'s body. The
VA and size fields are solid; the trailing five u32s are **not decoded** — reading them as
register ranges is a guess off one 64-byte sample.

Measured on a 4.03 `GPU_FAULT_BAD_COMMAND_ASYNC` dump, `GPU_INFO3` holds **8 non-zero bytes in
204,836** (header fields only), and live reads of `SceAgcRegShadow` / `SceAgcRegShadowCopy` at
+0, +0x1000, +0x10000 and +0x19000 are zero throughout *while the title is actively
rendering*. The shadow buffers are allocated, described, and never populated.

#### Mis-attribution trap: `0x2bff` is also an ordinary constant

The bad-command record's "offending register offset" reads `0x00002bff` on this title. The
same value occurs **eleven more times** in `GPU_INFO`, at `0x90520`–`0x92660`, and those are
*not* faults: they sit at a fixed `0x1c0` stride inside eight byte-identical records

```
00000104 009a0080 00080008 01000100 05000500 09000900 09100910 04bc0000
00002bff 00004040 00000001 00000001 00000001 00000008 …
```

i.e. a repeated hardware-configuration structure in which `0x2bff` is a constant field. Only
the occurrence inside `body + slot[7] + 8` is the fault value. This is the same class of trap
as the `GRBM_STATUS` one above: locate a value by its record, never by searching the block.

It also weakens a tempting reading of the fault value itself. That `0x2bff` is a *register
offset* — `0x2c00` (SH base) − 1, implying a `SET_SH_REG` with a `0xffff` offset field — is
inferred from the klog wording `"Privilege reg."`, not from any decode. Finding the same value
as a benign constant elsewhere in the block is a reason to confirm before building on it.

**On PM4 packets — a corrected claim.** Walking the body as AMD PM4 packets (type-3 header
`[31:30] = 3`, dword count in `[29:16]`) from every plausible start offset yields a longest
self-consistent chain of **0 packets**. That rules out *the body being a flat PM4 stream*, and
nothing more. It does **not** mean the block contains no PM4 data — see the SDK evidence
below, which shows it does, nested inside sections.

#### `GPU_INFO` body layout, from the vendor's parser

Recovered by decompiling `gpuinfo_parser_sdk10.dll` (47 functions; the whole
`sceGpuInfoParserGetOverallText` chain) and cross-checking every claim against the 9 dumps.

The body starts at payload **+0x20** — the normal common header (§3.1), *not* 0x24. The
parser's entry point takes a pointer to the version word and a size of exactly the
`count_or_size` value at +0x1c, and `descsz = 0x20 + count_or_size + 4`, with those last
4 bytes zero in all 9 dumps. That 4-byte trailing pad is a general property, not GPU-specific:
`SYSTEM_TTY_INFO` shows it too (`0x20 + 0x20038 + 4 = 0x2005c`).

| offset in body | size | type | field | evidence |
|----------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `version` | parser rejects unless `0x100 <= v <= 0xFFFFFF`; measured `0x10f` / `0x111` / `0x11c`. Also the **validity flag** for `gpudump.elf`, which refuses the block when this is 0 |
| +0x04 | 4 | u32 | UNKNOWN | measured 0; **never read** by the parser. Constant 0 across 5 further 4.03 dumps |
| +0x08 | 4 | u32 | UNKNOWN | measured `0xc91f0` (`0xc9150` on 4.03); **never read** by the parser, constant per firmware |
| **+0x0c** | 4 | u32 | **`reason_code`** — the GPU crash cause | **identified 2026-08-19**, see below. NOT unknown: read by `gpudump.elf` and gated against a 9-value accepted set |
| **+4·i** | 4 | u32 | `slot[i]` — body-relative offset of section *i* | indexed by fixed compile-time IDs, never iterated |

##### `+0x0c` is `reason_code`, not an unknown

This field was previously recorded as "UNKNOWN, measured `0xfe`, never read". It is read —
just not by the Windows DLL. The firmware's own `/system/sys/gpudump.elf` (4.03) reads it at
exactly this offset and uses it to decide whether a crash is a GPU crash at all:

```c
uint32_t reason = *(uint32_t *)(body + 0x0c);       /* FUN_0000a7c0 */
if (!(reason - 0xa0d0c004 < 0xf && (0x631f >> (reason - 0xa0d0c004)) & 1)) {
    printf("This is NOT Gpu crash. reason_code:0x%08x,0x%08x", reason, second);
    return 0x8000000c;                               /* no .prosperogpudmp is written */
}
```

The bitmask `0x631f` over base `0xa0d0c004` yields the **accepted set**:

`0xa0d0c004`, `0xa0d0c005`, `0xa0d0c006`, `0xa0d0c007`, `0xa0d0c008`,
`0xa0d0c00c`, `0xa0d0c00d`, `0xa0d0c011`, `0xa0d0c012`

Confirmed against five 4.03 dumps of one title: the field holds `0xa0d0c006`
(`GPU_FAULT_BAD_COMMAND_ASYNC`) in the four that died of a GPU fault and `0x000000fe` in the
one that did not — while `+0x00`, `+0x04`, `+0x08` and `+0x10` stayed byte-identical across
all five. **It is the only word in the first 0x14 bytes that varies with crash cause**, which
is what identifies it. The spec's earlier `0xfe` reading was simply the non-GPU-crash value:
the original 9-dump corpus contained no GPU fault.

This also **independently corroborates that the body starts at `+0x20`**, not `+0x24`. The
`+0x24` reading is tempting because `coredump.elf`'s writer (`0x1e560` on 4.03) emits the note
as one 0x38-byte write (0x18 ELF note prologue + 0x20 header), then a separate 4-byte write,
then the payload — which reads as "0x20 header, 4-byte field, body". But under a `+0x24` body
the varying word would land at body`+0x08` and `gpudump`'s `reason_code` read at body`+0x0c`
would pick up a constant `0x68`, which is not in the accepted set and would make the firmware
reject every GPU crash. Two independent consumers agreeing on `+0x20` outweighs the writer's
apparent split; the 4-byte write is the `version` word itself.

##### Where the block comes from, and its sibling file

`GPU_INFO`'s body is a verbatim copy of a **live 1 MiB area in the crashed process**, exposed
by name through `sceDebugGetProcessPropertyForCoredump(pid, "Sce.Debug:Gnm", &addr, &size)`
(NID `KC23EegtMiY`). `gpudump.elf` demands `size == 0x100000` exactly and logs
`Error. GpuInfoSizeInvalid:%ld` otherwise — which is why the block's `n_descsz` is fixed at
`0x100024` rather than varying with content. A second area, `Sce.Debug:Gn2`, is queried the
same way and is the likely source of `GPU_INFO2`.

That also explains §4.13's "mostly empty" finding: these are **pre-allocated debug areas**
sized for the worst case, copied whole regardless of how much the driver filled in.

`/system/sys/gpudump.elf` is a **separate producer from `coredump.elf`**, EXEC'd by the kernel
immediately after the coredump completes, and it writes a different artifact with a different
extension — **`.prosperogpudmp` / `.sprosperogpudmp`** (`"Saved .prosperogpudmp."`), not the
`.prosperogpuextdmp` that `coredump.elf`'s format strings name. Anything filtering crash-folder
files by suffix needs both. It is produced only when every one of these holds:

| gate | failure |
|---|---|
| `sceKernelIsCEX()` non-zero, **or** `sceRegMgrGetInt(0x6e090000)` == 1 | returns `0x8000000a` **silently** — no message at all |
| `sceDebugInitForCoredump()`, `libmdbg_syscore` loads | `0x80000002` |
| the `Sce.Debug:Gnm` area resolves, is 0x100000 bytes, and reads back | `0x80000003` |
| body `+0x00` (`version`) non-zero | `0x80000003`, `"There is no GpuInfo."` |
| body `+0x0c` (`reason_code`) in the accepted set | `0x8000000c`, silent to the caller |
| target is not a system process | `0x8000000b`, `"System process is unsupported."` |

All of its diagnostics go to **`printf`**, i.e. stdout — *not* klog, so a failing `gpudump.elf`
appears in klog only as `gpudump.elf calls exit() exit_value=ffffffff`. That `0xffffffff`
carries no information: `main` collapses every internal code with `ret = -(err != 0)`.

> **CORRECTED — the slot table starts at body+0, not body+0x10.** The parser
> holds the body as a `uint *` and indexes it *directly*: `param_1[6]` is the u32 at byte
> **`0x18`**, not at `0x10 + 4·6`. Read at 0x180001e90 (`sceGpuInfoParserGetOverallText`):
> ```c
> lVar3 = (longlong)param_1 + (ulonglong)param_1[6] + 8;   // record = body + slot[i] + 8
> if (*(int *)(lVar3 + 4) == 0) {          // 0 => not populated, fall through
>     lVar3 = (longlong)param_1 + (ulonglong)param_1[7] + 8;
>     if (*(int *)(lVar3 + 4) == 0) {
>         lVar3 = (longlong)param_1 + (ulonglong)param_1[0x13] + 8;
> ```
> So `slot[i] = u32 at body + 4·i`, the record is at `body + slot[i] + 8`, and the
> populated flag is `record + 4`. The old `+0x10 + 4·i` reading is off by four entries,
> which is why the previously recorded slot values reproduced in only one dump and landed
> on GPU register lists rather than the documented records. The earlier "slots 4, 5, 8–14"
> values are void — they were read with the wrong stride.

`version` tracks firmware: **`0x10f` on the seven 4.03 dumps, `0x111` on 5.50, `0x11c` on
10.01** — a per-block format version rising with the system software, independent of the
container `formatVersion` axis of §3.3.

**Two earlier hypotheses are refuted by the code.** The parser never reads +0x04, +0x08 or
+0x0c, so `0xc91f0` is *not* used as a "used size" and `0xfe` is *not* a section count. And it
never walks the offset table — it dereferences three hardcoded indices only: `slot[6]`,
`slot[7]` and `slot[0x13]`. The table is a fixed-ID slot array, not an enumerable list. Every
other slot is never dereferenced by this DLL, so its contents remain unknown.

#### Decoded results, and a mis-attribution trap

The busy word at `record + 0x0c` decodes as **`GRBM_STATUS`**: the parser only tests its
**sign bit**, which is AMD's `GUI_ACTIVE` (bit 31). Measured `0xa2613028` in three dumps
(Title 2 10.01, Title 3 5.50, Title 1 4.03) — **bit-identical across three
titles and three firmwares**. That constancy is the tell:

> **`GPU_INFO` is a GLOBAL GPU snapshot, not a per-process one.** `GRBM_STATUS` and the
> shader-busy masks describe the whole GPU at capture time, including the system
> compositor, which is still rendering while `SceCoredumpHandler` runs. A "GS and VS busy"
> reading therefore does **not** mean the crashing title's shaders were busy. This is the
> same attribution trap as the klog `gc_gfx_queue_status` lines —
> attribute before quoting. Verified against the shipped decode: for Title 2 the gfx
> ring shows `rptr == wptr` (drained, nothing pending) while `GRBM_STATUS` says busy, and
> both are true because they describe different things.

**Section descriptor.** For a slot value `S`, the section is at `body + S`: a u32 at `+0x00`
that is never read, a **populated flag** at `+0x04`, and the record proper from `+0x08`.

The formatter picks *one* diagnostic in priority order — protection fault, else bad command
header, else GPU state — rather than printing everything.

> **That priority is a PRESENTATION choice, not a statement about which records are
> populated — measured 2026-08-27.** On a 4.03 `GPU_FAULT_BAD_COMMAND_ASYNC` dump
> (`PPSA08666_1787728516`), the bad-command record wins the priority, and the GPU-state
> record at `slot[0x13]` is *simultaneously populated* with useful content:
>
> ```
> me_last_command  = 0x76  SET_SH_REG
> pfp_last_command = 0x42  PFP_SYNC_ME
> busy_raw         = 0xe5e10028   (busy; PS busy on both game and system)
> ```
>
> A reimplementation that copies the `else` chain therefore **discards the two bytes that
> matter most on precisely the fault where they matter most**: on a bad-command header, the
> CP's last *accepted* opcode is what brackets the packet that was rejected. Read all three
> records whenever their populated flag is set, and let the priority decide only which one
> to headline.
>
> Two further notes from the same measurement:
>
> - Sony gates the ME/PFP reads behind "GPU is busy". The bytes are latched regardless, and
>   an idle GPU that has just rejected a command still holds the rejected stream's last
>   opcode. Read them unconditionally, but label them as *last seen*, since on a genuinely
>   idle GPU they may be stale.
> - The bad-command record is longer than the five fields the vendor parser prints. The tail
>   from `+0x20` is non-zero in real captures — measured
>   `34000000 01000000 …(zeros)… 20000000 01000000` — and is currently undecoded. Emit it raw
>   rather than dropping it, so the block is not mistaken for exhausted when it is only
>   unread.

##### Protection-fault record (`body + slot[6] + 8`) — the GPU page fault

| offset | size | type | field |
|--------|------|------|-------|
| +0x0c | 4 | u32 | `reason`: 0 = unmapped page accessed, 1 = read-only page accessed, 2 = write-only page accessed, other = unknown |
| +0x10 | 1 | u8 | process kind: 1 = game process, else system process |
| +0x14 | 4 | u32 | client request: 0 = read, non-zero = write |
| +0x18 | 8 | u64 | **faulting GPU address** |
| +0x20 | ≤16 | char[] | client name, NUL-terminated |
| +0x30 | 8 | u64 | timestamp |

##### Bad-command-header / submission record (`body + slot[7] + 8`)

| offset | size | type | field |
|--------|------|------|-------|
| +0x08 | 4 | u32 | **the offending PM4 packet header** (added below) |
| +0x0c | 4 | u32 | `pid` |
| +0x10 | 1 | u8 | ring kind: 0 = fixed-function (name from +0x11), 1 or 2 = compute pipe, else unknown |
| +0x11 | 1 | u8 | when kind 0: non-zero = HP3D, zero = GFX; when 1/2: compute pipe index |
| +0x12 | 1 | u8 | process kind: 1 = game process, else system process |
| +0x14 | 4 | u32 | **the offending register offset** (added below) |
| +0x18 | 8 | u64 | timestamp |

Note this is a *single* section: the "per-submission vmid/pid/ring/timestamp" data and the
"Bad command header information" heading come from the same record.

**`+0x08` and `+0x14` added from a 10th dump set** — a fourth title, fw 4.03, dying of
`GPU_FAULT_BAD_COMMAND_ASYNC` (`0xa0d0c006`), captured 7 times. Both are pinned by the
console's own klog line, which prints them in the same order:

```
# GPU Bad packet error:Privilege reg. vmid: game process, opcode:0xc0004200 0 0 0x2bff
```

`+0x08` reads `0xc0004200`, matching `opcode:` exactly; `+0x14` reads `0x00002bff`, matching
the trailing value. In the same dumps `+0x10/+0x11/+0x12` read `00 00 01` — ring kind 0, GFX,
game process — which is the rest of that klog line, so the existing rows are independently
reconfirmed.

`+0x18` being a **timestamp is confirmed, not assumed**: across the 7 captures every other
field is byte-identical while `+0x18` takes uniformly distributed values (`0x19d8933c`,
`0x6974fec6`, `0x153c49fa`, `0x6233da57`, `0xa5d8caa2`, `0x0739d22a`, …) with `+0x1c` a small
high half. An address would cluster; a free-running clock does exactly this.

##### GPU-state record (`body + slot[0x13] + 8`)

| offset | size | type | field |
|--------|------|------|-------|
| +0x0c | 4 | s32 | busy status — sign bit clear = GPU idle, set = busy (other bits unknown) |
| +0x1c, +0x20 | 4+4 | u32 | shader-busy bitmasks, tested against `0x3FE3F` |
| +0x141 | 1 | u8 | ME last command — PM4 opcode, resolved via a static name table |
| +0x161 | 1 | u8 | PFP last command — same |
| +0x41c | 4 | u32 | opcode-table selector: < 2 selects an 83-entry table, ≥ 2 a 139-entry table |

Shader-busy bits: 0 = LS, 1 = HS, 2 = ES, 3 = GS, 4 = VS, 5 = PS, 9 = CSG, 10–17 = CS0–CS7.
The mask `0x3FE3F` is exactly bits 0–5 plus bits 9–17, which confirms the assignment.

**"Last 8 commands" was not found *by the SDK 10.00 formatter*.** It exposes only the two
single opcode bytes above — no count, no loop, no array. That remains true of the binary.

##### FOUND IN THE DUMPS: the command history lives in `slot[0x0b]`

The history the SDK 4.00 strings advertise **is present in the block**; the 10.00 formatter
simply never prints it. Located by walking `slot[0x0b]`'s section (`body + 0x630`, length
`0x510`, in the 10th dump set) rather than by decompiling a parser.

The section is a container of sub-records, each introduced by a 32-bit tag followed by
`0x00000020`. Two of them are **runs of 24 consecutive PM4 type-3 headers**:

| at | run |
|----|-----|
| section +0x2c0 | `c01e7600 c0016400 c0016300 c0005300 c0019f00 c0065800 c0000c00 c0005200 c0004200 …` |
| section +0x3e0 | `c0004200 c0001700 c0017904 c0064900 c0064900 c0064900 c0023f00 c0001700 c0000e00 …` |

**Headers only — the operands are not retained.** Each entry is exactly one dword and they sit
back to back, while the count fields say the real packets are wider (`c0017904` is opcode
`0x79` with count 1, `c0064900` is opcode `0x49` with count 6). So the ring records *what* the
CP executed, never the payload. This is why §4.13's PM4 walk over the body finds a longest
self-consistent chain of 0 packets and yet the block genuinely does carry PM4 data: it is a
header ring, not a stream, and it is nested inside a section rather than laid flat.

Practical consequence, worth stating plainly for anyone hoping to recover a draw call: **a
`.prosperodmp` does not contain the command buffer.** Confirmed independently by scanning all
248 captured `PT_LOAD` windows (1.2 MB) of one dump plus `GPU_INFO`, `GPU_INFO2`, `GPU_INFO3`
and `GPU_META_INFO` for any well-formed PM4 run of ≥8 packets: zero hits anywhere. The DCB
lives in GPU-visible memory the mini-dump does not take, so register *values* and packet
operands can only come off a live console.

The same section also holds **lists of captured register offsets**, stored twice in
succession, e.g. `c000–c003`, `c069–c06e`, repeated `21a1`/`21a2`/`21a4`, `c0c6–c0d1`,
`21f7`, then a `2c07–2e15` block and `30ee`/`30f1`. In the fault above, the offending register
`0x2bff` is **absent** from those lists, which begin at `0x2c07` — it sits immediately below
the captured range.

The list's own **count is in the section header**: `section+0x0c` = `0x90` = 144 = the 72
offsets stored twice, which is what "stored twice in succession" measures to. The 72 decode as
`c000–c003` (4), `c069–c06e` (6), `21a1`×8, `21a2`×8, `21a4`×8, `c0c6–c0d1` (12), `21f7`,
fourteen SH, seven SH, `c0d6 c0d5`, `30f1 30ee`. The SH entries are **six stages at a `0x40`
stride**, each contributing `x7/x8/x9`: `2c07/08/09`, `2c47/48/49`, `2c87/88/89`,
`2cc7/c8/c9`, `2d07/08/09`, `2d47/48/49`, plus `2e0c/0d/15`.

**The register list is a static driver table, not per-title.** Compared byte-for-byte between
a title dying of `GPU_FAULT_BAD_COMMAND_ASYNC` and an unrelated title that runs normally
(different engine, different publisher, same firmware): same count `0x90`, same 72 offsets,
same 21 SH registers. It therefore cannot be used to infer which register ranges a title
drives. The second title also shows `reason_code = 0x000000fe` with `slot[7]` unpopulated,
independently confirming the non-GPU-crash reading of both fields.

#### The full slot map of a populated 4.03 GPU-fault dump

Measured, with `section+0x08` = the section's own size and `section+0x0c` = the populated
flag (i.e. the parser's `record+4`, since `record = body + slot[i] + 8`):

| slot | offset | size | flag | content |
|------|--------|------|------|---------|
| `0x04` | `0x000068` | `0x08` | — | secondary offset table (`0xa8198, 0xc81b0, 0xc90b8, 0xc8238`) |
| `0x06` | `0x000070` | `0x38` | 0 | protection-fault record — **unpopulated on a bad-command fault** |
| `0x07` | `0x0000a8` | `0x20` | **1** | bad-command record (opcode / vmid / register) |
| `0x08` | `0x0000c8` | `0x34` | 1 | |
| `0x09` | `0x000100` | `0x20` | 1 | |
| `0x0a` | `0x000120` | `0x510` | 0x71 | |
| `0x0b` | `0x000630` | `0x510` | 0x90 | CP command history + register lists |
| `0x0c`/`0x0d` | `0xb40`/`0x1050` | `0x510` | 0x6c | |
| `0x0e` | `0x001560` | `0x8010` | `0x2000` | **the driver ring — a real PM4 stream WITH operands**, see below |
| `0x0f` | `0x009570` | `0x410` | 0x100 | |
| `0x10` | `0x009980` | `0x10` | 0 | |
| `0x11` | `0x009990` | `0x5dce8` | 0 | **per-wavefront enumeration** — see below |
| `0x12` | `0x067678` | `0x40` | 0x13fb | |
| `0x13` | `0x0676b8` | `0x510` | 0 | GPU-state record — **unpopulated here** |
| `0x14` | `0x067bc8` | `0x20008` | 0 | 3.25% filled; head `c0310800` (PM4 type-3, opcode `0x08`, 50 dw) |
| `0x15` | `0x087bd0` | `0x110` | 0x1f | |
| `0x16` | `0x0c82a8` | **`0`** | 0 | **empty slot** — do not infer a size from the gap to the next offset |
| `0x17` | `0x087ce0` | `0x44c` | 0 | |
| `0x18` | `0x08812c` | `0x20050` | **1** | register/constant state — see below |
| `0x19` | `0x0a8180` | `0x18` | 0 | |

Slot values are **not** in ascending offset order (`0x16` precedes `0x17`/`0x18` numerically
but sits far later in the body), so a section's extent must be read from its own size field,
never from the delta to the next slot value. That mistake makes `slot[0x16]` look like a
`0x37d5c` block when it is empty.

##### `slot[0x11]` — the per-wavefront enumeration, and how to tell a failed capture

`0x5dce8` bytes of **length-prefixed records**: `+0x00` is the record's own length (`0xf0`),
so the region walks as a chain rather than a fixed array. Structure measured on a 4.03 dump:

- **1440 records**, in **18 contiguous groups of 80** at stride `0xf0`
- `+0x20` = `0x0f000000 | slot`, with exactly **20 distinct values × 72 occurrences each**
- `+0x40` = a flat index with **1440 distinct values**, `0 … 1439`

That is the PS5 GPU's wave-slot geometry exactly: **18 WGPs × 4 SIMD32 × 20 wave slots**
(36 CUs as 18 WGPs). All group gaps are ~8 bytes except one large gap between groups 8 and 9,
which is the shader-engine boundary — 9 WGPs per SE.

**Every record is a placeholder.** 44–49 non-zero bytes each, `+0x2c` = `0x11`, `+0x54` =
`0xa00`, `+0x64/68/6c` constant across all 1440, and `+0x58/+0x5c` = `ffffffff`. No wave
carries state. This is the recorded *failure* of the capture, and the klog says why:

```
dbggc_wfdebug_trapmemarea_query_num_wavefronts_in_trap_handler: trapmemarea not available
gbase_get_wave_info(): WARNING: Timed out while waiting for all wavefronts to exit trap handler
```

So a fully-enumerated-but-empty `slot[0x11]` means the wave capture timed out, **not** that no
waves were running. Treat it as evidence about the debugger, not about the shader.

##### `slot[0x0e]` — the driver ring, a PM4 stream WITH operands

**This qualifies the "no command buffer" finding above.** `slot[0x0e]` is `0x10` bytes of
header followed by exactly `0x2000` = 8192 dwords (`0x8010 − 0x10 = 0x8000`), and from entry
index 5 it walks as a **valid PM4 type-3 chain of 1104 packets** — headers *and* operands,
each header's count field landing exactly on the next header.

The earlier "zero well-formed PM4 runs anywhere" scan missed it for two reasons: the stream
starts at a non-zero entry index behind a small header, and the original 9-dump corpus had
`GPU_INFO` at 2.5–5.9% fill versus 11.7% here.

Its opcode census is **title-independent**, which is what identifies it:

| dump | packets | opcodes |
|------|---------|---------|
| Title A, `GPU_FAULT_BAD_COMMAND_ASYNC` | 1104 | `0x10`×74 `0x22`×147 `0x28`×74 `0x37`×148 `0x3f`×221 `0x49`×146 `0x8b`×73 `0x90`×147 `0x93`×74 |
| Title B, no GPU fault, different engine | 1096 | `0x10`×74 `0x22`×146 `0x28`×73 `0x37`×146 `0x3f`×219 `0x49`×146 `0x8b`×73 `0x90`×146 `0x93`×73 |

Same nine opcodes, counts within 1%, dominated by `0x3f` `INDIRECT_BUFFER`. That is a **ring
buffer** — preamble, chain out to the title's IBs, postamble — not per-frame work.

**Consequence for fault analysis, and it is a hard limit.** None of the opcodes in the CP
command history (`slot[0x0b]`: `76 64 63 53 9f 58 0c 52`, `42 2f 64 76 64 63 9f 58`) appear in
this stream. The CP was executing inside an IB the ring chained to, and that IB is not
captured. So the two PM4 sources in a dump are complementary and both incomplete:

| source | operands | contains the faulting opcode |
|--------|----------|------------------------------|
| klog / `slot[0x0b]` history | **no** — headers only | yes |
| `slot[0x0e]` ring | **yes** | no |

A faulting packet's *operands* are therefore not recoverable from a `.prosperodmp` by any
route. Confirming, for example, that a `SET_SH_REG` carried a `0xffff` offset field requires a
live capture of the chained IB.

Note also `slot[0x18]`'s header count `0x454` = 1108, four away from this stream's 1104
packets — suggestive of a shared counter, **not verified**.

##### `slot[0x18]` — genuine register/constant state

One of only two slots with the populated flag set. `0x20050` bytes, ~23% filled, dense between
`+0x13000` and `+0x18000`. It carries real graphics state rather than templates:

- `0x3f800000` (float `1.0`) appears **512 times**
- `+0x2060 … +0x20d4` alternates 8-byte pairs `(80000000, 40004000)`, then switches to
  `(00000000, 3f800000)` at `+0x20d8`
- `+0x13000` holds plausible pipeline values — `0.01`, `18.8516`, `0.96875`, and **`-960.0`**,
  which is −(1920/2), the shape of a viewport offset for a 1920-wide target

Header: `+0x1c` = `0x454`, then four values `0x2067, 0x3dbb, 0x3dfb, 0x4a2b`, all less than the
section size and so plausibly sub-block offsets — **not decoded**, and the first is not
4-aligned, so treat the reading as unconfirmed.

The SDK 4.00 host tools ship **`prospero_gpuinfo_parserM.dll`** (1.5 MB) and
`prospero-gpu-coreviewer.exe` — a dedicated parser for exactly this block. Diagnostic strings
extracted from that DLL confirm several things measured above and correct one:

- `"Warning: This GPU_INFO seems to be vacant (version = 0x0)"` — **"vacant" is a defined
  state of the block.** This is the explanation for `GPU_INFO2` and `GPU_INFO3` being entirely
  zero in 8 of 9 dumps: they are vacant, not merely unused padding.
- `"...(version = 0x%x. For ppr, this must be >= 0x100)"` — confirms the **first word of the
  body is a version field**, and the measured `0x111` satisfies the stated `>= 0x100`
  requirement for Prospero. `0x111` is therefore `m_gpu_info_version`.
- `"PM4 Packets are parsed as Orbis"`, `"See \"Last 8 commands\" section for packet history"`,
  and references to parsing **DCBs** — the block *does* carry PM4 command data, held in named
  **sections** (consistent with the offset table above), which is why a flat scan finds none.
- `"Invalid submit log count"`, `"Submit Log Information is not available"` — a **submit log**
  section exists.
- `"this is a gen2 coredump"` — a further container generation distinction beyond the
  `formatVersion` axis of §3.3.

The section contents remain **not decoded at byte level** here; `prospero_gpuinfo_parserM.dll`
(SDK 4.00, 1.5 MB) and `gpuinfo_parser.dll` (SDK 10.00, 24 KB) are the authoritative
references if that is ever needed.

**What `GPU_INFO` contains**, from the format strings in the SDK 10.00 parser — this tells us
the block's semantics even though the offsets are unknown:

- a per-submission record: `vmid`, `pid`, `ring` (`ComputePipe%u` or a graphics ring),
  `timestamp`, and whether the submitter is a `game process` or `system process`;
- **GPU protection-fault information**: `vmid`, `address` (printed as `0x%010llx`),
  `client name`, `client request`, `timestamp`, and a `reason` from the set
  *"unmapped page was accessed"*, *"read only page was accessed"*,
  *"write only page was accessed"*, *"reason is unknown"*;
- GPU busy/idle state: `GPU is IDLE`, `GPU is busy (shader is idle)`,
  `Game shader or System shader is busy`;
- the command processor's last commands: `ME last command`, `PFP last command`, plus
  `Bad command header information`.

So `GPU_INFO` is where a **GPU page fault** would be diagnosed — faulting address, which
client caused it, and the last commands the command processor ran. For a title crashing in
the graphics driver this is the block to decode next.

#### What the SDK does *not* contain

Searched exhaustively, two independent ways.

**By name**: the full PS5 SDK 4.00 tree, and from SDK 10.00 the Target Manager, Memory
Analyzer and Debugger installers (including the nested `prospero_corefileapi_x64.dll`,
`prospero_debugserver_x64.exe`, `prospero_dsm_x64.exe` and `prospero_coreview.exe`).
**No shipped SDK file references `THREAD_REG_INFO`, `SYNC_PRIM_INFO`, `VMEM_INFO`,
`COREFILE_INFO` or `UNJOIN_THR_INFO` as a string.**

**By numeric constant**: every candidate binary was byte-scanned for the little-endian u32
encodings of all 14 known `n_type` values, with each hit mapped through the PE section table
to its virtual address. Result: **not one hit lands in `.text` in any binary.** The handful of
matches sit in `.rdata` and in `.rsrc` (8.5 MB of compressed resource data), and 5 of 6 are
not even 4-byte aligned — i.e. they are coincidental byte sequences straddling other data, not
constants. `ProsperoTargetManager.exe` and `ProsperoConsoleOutput.exe` show an identical hit
pattern because they embed the same resource blobs, so they are one coincidence counted twice.
**No SDK binary compares against a note type ID in code.** The debug core-file API exposes only its own RPC verbs
(`GET_PROCESS_INFO`, `GET_THREAD_INFO`, `GET_MODULE_INFO`, `GET_FIBER_INFO`) and delegates to
the debug server. The note-block layouts are therefore **not** recoverable from these SDK
packages — everything in §4 stands on measurement. `GPU_INFO` is the sole exception, because
the vendor ships a parser for it.

`GPU_META_INFO` (0x504002, `block_id` 0x1026, 0x4c bytes) is **byte-identical in all 9
dumps**: an 8-byte body `00 30 61 a2 00 00 00 50` followed by zeros. Being invariant across
three titles and three firmwares, it carries no per-crash information. Not decoded.

### 4.14 `USER_INFO` — `n_type` 0x505001, `block_id` 0x100f, `struct_version` 1

Present in **8/9** dumps (absent from Title 3). `n_descsz` 0x1cc … 0x9b4.
**Application-supplied crash context** — data the game itself attached to the report, so its
content is title-specific. Two shapes were observed, both introduced by a `SCEFD` magic or a
length-prefixed text blob:

- **Title 1** (0x9b4): the game's own crash handler's **register dump as ASCII text** —
  `rax 0000000000000000\nrbx 0000002000DEED80\nrcx …\nrsp 00000007EEFFBBE0\n…`. Note `rsp`
  lands in the thread-stack range, consistent with the rest of the dump.
- **Title 2** (0x1cc … 0x2a4): **Engine build metadata** as `SCEFD` key/value
  pairs — `Branch Name` = `EngineBranch`, `Build Date` = `[Date]`, `Build Version` = `Engine-CL-0`,
  `Engine…`.

This makes `USER_INFO` a genuine provenance source: it identifies the engine and build date
of the title that crashed. The `SCEFD` container's field encoding is **not fully decoded**.

**Confirmed against the PS5 SDK.** `USER_INFO` is the output of the SDK's user-data APIs, and
the two observed shapes correspond to the two ways a title can write it:

- `sce::CoredumpStructuredData::StructuredUserdata` (`coredump_structureddata.h`) — its
  constructor "writes a header block to the userdata section", its destructor "writes a footer
  block", and in between `addValue(const char *name, …)` writes **typed name/value pairs**
  (string, float, double, bool, and every int width), plus `addArray`, `addBinary`, `addGuid`.
  That is exactly the `SCEFD` key/value structure seen in the Title 2 dumps.
- `sceCoredumpWriteUserData(data, size)` and `sceCoredumpDebugTextOut(str, len)`
  (`coredump.h`) — raw writes, matching the plain-text register dump in the Title 1
  dumps.

The header also documents `sceCoredumpAttachUserFile(uint32_t user_value, const char *path)`
and `sceCoredumpAttachMemoryRegionAsUserFile(...)`, which is the mechanism behind the extra
files in the crash-report directory (§1) and the `fileN.attribute` values in the manifest —
including the `-ampr.sm.prosperomemdmp` sidecar.

### 4.15 `FREQUENCY_INFO` — `n_type` 0x506007, `block_id` 0, `struct_version` 9

Present in 9/9 dumps, `n_descsz` **always 0x2784**. **A clock-frequency time series**:
**315 fixed 0x20-byte records** from payload+0x1c, ending 8 bytes short.

| offset in record | size | type | field | evidence |
|------------------|------|------|-------|----------|
| +0x00 | 4 | u32 | `record_size` (0x20) | 315/315 |
| +0x04 | 4 | u32 | zero | |
| +0x08 | 8 | u64 | `timestamp` | monotonically increasing; ~0x185b0 ticks between samples ≈ 62.5 µs at the 1.5963 GHz TSC |
| +0x10 | 4 | **f32** | CPU clock, GHz | `0x40600000` = **3.5** exactly — the documented CPU clock |
| +0x14 | 4 | **f32** | CPU clock (second value), GHz | `0x40600000` = 3.5 |
| +0x18 | 4 | **f32** | GPU clock, GHz | `0x400e5882` ≈ **2.224**, varying per sample |
| +0x1c | 4 | **f32** | GPU clock target/cap, GHz | `0x400eb852` = **2.23** — the documented GPU clock |

The values decode as IEEE-754 single floats to exactly the platform's published clocks, which is
what proves the interpretation. The GPU column varies sample to sample (2.224, 2.2264, 2.2295…)
while the target stays pinned at 2.23 — i.e. this is the variable-frequency behaviour being
sampled.

### 4.16 The remaining blocks — measured, not decoded

| block | `n_type` | in | `n_descsz` | what was measured |
|-------|----------|-----|-----------|-------------------|
| `COREFILE_INFO` | 0x501001 | 9/9 | 0x2c | Flat struct, not a chain; **descriptor index 0** — the first block the writer emits. +0x1c = the manifest's `formatVersion`. Body at +0x20 is `01 00 00 00 02 00 00 00 00 00 00 00` at fv 0x11/0x17 and `01 00 00 00 00 00 00 00 …` at fv 0x12. **The body carries a dump-kind code** (`emit_COREFILE_INFO` at 0x1a6b0): the writer queries the kind, validates it, and maps it through an 8-way switch — `0x1000→3, 0x1001→4, 0x1002→5, 0x1003→8, 0x1004→10, 0x1005→0xb, 0x8000→6, 0x10000→9` — leaving 0 if none match (which is what Title 3 shows). So this field records *why* the dump was taken. Emitted as one fixed 0x44-byte write, while the caller declares 0x48 — see below. |
| `SYSTEM_INFO8` | 0x509005 | 9/9 | 0x7bcc…0x88ac | **Encrypted, not compressed — see §4.17.** Framing fully decoded; the payload is opaque. |
| `GPU_META_INFO` | 0x504002 | 9/9 | 0x4c | **Framing confirmed from the writer** (`emit_GPU_META_INFO` at 0x1e6d0): not a chain — a single fixed **0x68-byte write**, and `0x68 − 0x1c` note framing = **0x4c**, exactly the measured `n_descsz`. The payload is filled wholesale by `FUN_0000f210`. Body 0x2c. Only two words used in 8 of 9 dumps: +0x00 = **0xa2613000** and +0x04 = **0x50000000**, both identical across three unrelated titles on three consoles — so firmware-static, not per-crash. `dump_2_4` (fv 0x17, rev 3) differs: +0x00 = **0xa0403000**, and it alone populates +0x24 = 0x5979046c and +0x28 = 0x30. **Refuted**: the values are not the sizes of the other GPU blocks (0x100000 / 0xfc000 / 0x32000 or their +0x20/+0x24 variants), so the block does not describe them. Not decoded. |
| `SYSTEM_INFO10` | 0x509007 | 1/9 | 0x2e4 | `struct_version` 0x15, +0x14 = 0xffffffff (console-scoped). Body opens with two u64s (0x1f579, 0x1f248), then a **0x40-stride table** whose entries carry the pair `(0x61a8, 0x7530)` = **(25000, 30000)** at entry +0x00/+0x04, repeating at body +0x60 and +0xa0. No strings. The round decimal pair suggests limits or thresholds rather than samples. Not decoded. `dump_2_4` only. |
| `DEVICE_INFO` | 0x506005 | 9/9 | 0x324…0x334 | **Decoded — it is a dump of raw USB descriptors.** `count_or_size` is the device count (2 in every dump). See below. |
| `STORAGE_INFO` | 0x506004 | 9/9 | 0x34 | **The 0x14-byte body is all zeros in all 9 dumps** — every non-zero byte is in the common header. There is nothing to decode: the console emits the block but never fills it. Header is `block_id` 0x1023, +0x10 = 0x13, +0x14 = 0xffffffff, `count_or_size` = 1. |
| `WT_INFO` | 0x502016 | 1/9 | 0x34 | `struct_version` **0x13** — the only block outside the 1/2/3/6/7/9 set (§3.1). Body 0x10 bytes: `u32 4`, then `0x0f0a0cb5`, then 8 zero bytes. `block_id` 0, +0x14 = 1 (process-scoped). `dump_2_4` only. |
| `CONTROLLER_INFO` | 0x506003 | 9/9 | 0x2c, **0x15e44** | **Decoded — it is a controller input-history ring.** See below. |
| `VIDEOOUT_INFO` | 0x506002 | 9/9 | 0xe4, 0x124 | **Structure from the writer** (`emit_VIDEOOUT_INFO` at 0x285f0): not a record chain at all — the whole block is a **single fixed 0x100-byte write** (`0x100 - 0x1c` note framing = **0xe4**, exactly the measured `n_descsz`). The payload is 0xc8 = **200** bytes, which is why `count_or_size` reads 0xc8. The buffer holds **six parallel ~0x20-byte sub-structures** — consistent with one entry per video-output head — filled by `FUN_00011130`. On query failure the writer **zeroes all six and writes 200 into the size field**, so an all-zero payload means "query failed", not "no displays". Resolution fields still not isolated; the 0xbb8 = 3000 / 0x5dc = 1500 pair is not a standard mode. |
| `AMPR_CTR_INFO` | 0x502013 | 9/9 | 0x224 | **Empty in all 9 dumps.** The 0x204-byte body's only non-zero byte is the first (`u32` = 4); everything after is zero — so the "0x21 non-zero" is the 0x20 header plus that one word. `count_or_size` claims 0x80. `struct_version` 0x11. Nothing to decode unless a dump appears with AMPR actually active. |
| `APR_CMDBUF_INFO` | 0x50200d | 1/9 | 0x94 | Decoded — §4.18. |
| `APR_ERROR_INFO` | 0x502010 | 1/9 | 0x154 | Decoded — §4.18. |
| `UNJOIN_THR_INFO` | 0x502015 | 1/9 | 0x2164 | One 324-byte record then ~8 KB of zeros. Carries a thread name string — `Achievement Unlock` — so it records threads that were never joined. |

#### `DEVICE_INFO` — the console's USB bus, verbatim

The block is a dump of **raw USB descriptors**, one entry per attached device, taken through
the full `sceUsbd*` API. `emit_DEVICE_INFO` (0x1b140) writes the 0x40-byte head with the
device count at head +0x18, then one record per device; the collector `FUN_0001afb0` →
`FUN_0000cdd0` calls, in order: `sceUsbdInit`, `sceUsbdGetDeviceList` (whose return value
*is* the device count), then per device `sceUsbdOpen`, `sceUsbdGetBusNumber`,
`sceUsbdGetDeviceAddress`, `sceUsbdGetDeviceDescriptor`, `sceUsbdGetConfigDescriptor`,
`sceUsbdGetStringDescriptor` ×3, `sceUsbdClose`.

Records start at **payload+0x24** and the stride is the `u32` at **record+0x00**:

| offset in record | size | field | evidence |
|------------------|------|-------|----------|
| +0x00 | 4 | `record_size` | the writer computes `(serialLen + mfgLen + cfgLen + prodLen + 0x2d) & ~7`. Walking by it **ends exactly on the payload's last byte in 10/10 dumps** |
| +0x04 | 8 | zero | one 8-byte zero write |
| +0x0c | 1 | `usb_bus` | `sceUsbdGetBusNumber` |
| +0x0d | 1 | `usb_address` | `sceUsbdGetDeviceAddress` |
| +0x0e | 2 | zero | |
| +0x10 | 4 | `descriptor_bytes` | the writer sums `0x12 + config + the three string lengths` |
| +0x14 | 0x12 | **USB DEVICE descriptor**, verbatim | `sceUsbdGetDeviceDescriptor` |
| +0x26 | var | the **CONFIGURATION descriptor chain** | `sceUsbdGetConfigDescriptor` plus an interface/endpoint walk |
| … | var ×3 | three **USB STRING descriptors** — `iManufacturer`, `iProduct`, `iSerialNumber` | `sceUsbdGetStringDescriptor`; each written at its own `bLength`, UTF-16LE |
| tail | var | zero padding | `record_size − consumed − 0x26` |

That makes the 0x26-byte head exactly: `u32` size, `u32`, `u32`, `u8`, `u8`, `u16`, `u32`,
then the 0x12-byte device descriptor.

**Why this is proven rather than pattern-matched.** Three independent closures: the record
walk lands on the payload end to the byte in every dump; the descriptor chain, walked by each
entry's own `bLength`, closes exactly on the CONFIGURATION descriptor's `wTotalLength`; and
the string descriptors decode as clean UTF-16LE text. On top of that the writer's import list
is an unambiguous `sceUsbd*` surface.

| console | device 0 | device 1 |
|---------|----------|----------|
| all | `0x1286:0x2059` Marvell, *Bluetooth and Wireless LAN Composite Device* | — |
| Title 1 ×4 + Title 2 ×3 | — | `0x174c:0x2463` ASMedia, *ASM246X series*, serial `[SerialRedacted]` |
| Title 3 | — | `0x04e8:0x6200` Samsung, *External SSD* |
| Title 2 `dump_2_4` | — | `0x0951:0x1780` Kingston, *External SSD* |

Device 0 is the internal Marvell Bluetooth/WLAN combo chip and is byte-identical
everywhere. Device 1 is the attached external drive and **differs per console** — which is
the §0 rule ("constant per console ⇒ hardware identity") paying off, and incidentally
confirms that the four Title 1 and three 4.03 Title 2 dumps come from the *same*
console while Title 3 and the 10.01 Title 2 dump come from two others.

**Refuted**, and worth recording because it was wrong in two different ways: the earlier
reading of "up to **two** 0x100-byte **C-string** fields … then an optional trailer". There
are **three** such fields, not two plus a trailer, and they are not C strings — they are USB
STRING descriptors written at their own length, so the 0x100 is the writer's scratch-buffer
width and never appears on disk. That reading's "fixed 0x12-byte field" was right, though:
it is the USB DEVICE descriptor.

#### `CONTROLLER_INFO` — the input-history ring, confirmed

The earlier reading had the structure right — a fixed head, a record stream, a `u32 0`
terminator (`FUN_0001a4c0`, callbacks `FUN_0001a5f0`/`FUN_0001a640`) — but placed the stream
at +0x40 and called the "input-history ring" guess neither confirmed nor needed. Both points
are now settled from the one dump that carries records.

The stream is a **size-prefixed chain from payload+0x24**, with the **record count at +0x20**:

| offset | field | evidence |
|--------|-------|----------|
| +0x1c | `count_or_size` | the literal **8** in all 9 dumps — not a count of anything here |
| +0x20 | `record_count` | **2037**, and the chain from +0x24 walks to exactly **2037** records |
| +0x24 | records | fixed **0x2c** bytes each, ending at 0x15e40 with a `u32 0` at 0x15e40 and the payload ending at 0x15e44 — the block closes to the byte |

Per record:

| offset | size | field | evidence |
|--------|------|-------|----------|
| +0x00 | 4 | `record_size` | 0x2c in all 2,037 |
| +0x04 | 8 | `timestamp` | **strictly increasing in 2036/2036 steps**, step ≈ 1,250 units |
| +0x1c | 4 | `buttons` | 0 in 1,989 records; the rest are single-bit values — 0x4000 ×21, 0x80 ×10, 0x20 ×9 |
| +0x20 | 4 | **axes** | four bytes, and **all 8,148 of them lie in 0x70…0x90** — analog sticks at rest. The commonest tuples are `(7f, 7f, 80, 7f)` ×1030 and `(7f, 7e, 80, 7f)` ×918 |
| +0x24, +0x28 | 4+4 | zero | 0 in all 2,037 |

Four bytes that never once leave a ±16 band around 0x80, across 8,148 samples, is not
something an unrelated field does. Together with a monotone timestamp and a single-bit mask,
this is a pad-state ring.

**The timestamp unit is UNKNOWN**, but constrained: the ≈1,250-unit step is 0.78 µs at the
TSC rate, which would mean a 31 kHz poll and only 0.06 s of history — implausible. Read as
**microseconds** it gives an 800 Hz poll and ≈2.5 s of history, which matches standard controller polling.
The microsecond reading is stated as the plausible one, not as proven.

#### `COREFILE_INFO`'s four missing bytes — resolved

`emit_COREFILE_INFO` (0x1a6b0) ends with a single 0x44-byte write, which implies `n_descsz`
0x28, yet every dump measures 0x2c. The four bytes are accounted for, from three independent
directions:

1. **The writer.** `FUN_0002a260(handle, buffer, 0x44)` is the *only* write in the function —
   a full decompile shows no second or trailing write, which kills the "a field is emitted
   outside the traced path" explanation.
2. **The mechanism.** `n_descsz` comes from the caller's `total_size`, computed before the
   payload is written and unrelated to its length (§3.1). The caller declares **0x48**; the
   emitter writes **0x44**.
3. **The console's own accounting.** `SUMMARY_INFO` records `COREFILE_INFO` as
   `allocated` = 0x48, `used` = 0x44 — a four-byte gap, **in all 10 dumps examined**. The
   writer states the discrepancy itself.

And the payload's last four bytes are **zero in every dump**, exactly as untouched buffer
should be.

So the writer declares four bytes it never writes. The wider lesson is in §3.1: this is not
special to `COREFILE_INFO` — nine other block types over-declare by the same four bytes in
every dump, and it was only noticed here because this is the block whose emitter had been
read closely. **Refuted**: that the 0x44 write is not the only emission on some firmware, and
that a caller appends a field afterwards.

#### The `-ampr.sm.prosperomemdmp` sidecar — decompressed

The Title 3 sidecar (224 bytes) is an LZ4 frame that **decompresses to 148 bytes**: a
table of **7 records of 0x14 bytes** followed by an 8-byte tail
(`05 11 02 00 08 c0 81 fe`). 7 × 0x14 + 8 = 148 exactly.

| offset | size | field | measured behaviour |
|--------|------|-------|--------------------|
| +0x00 | 4 | tag | `0x20000428` or `0x00000428` — the low half `0x0428` is constant, only bit 29 of the high half varies |
| +0x04 | 4 | constant | `0x0001ffff` in all 7 records |
| +0x08 | 4 | constant | `0x7fffffff` in all 7 records |
| +0x0c | 4 | counter | `0x6793bde4`, `0x6795bde4`, `0x6797bde4`, `0x6799bde4`, `0x679bbde4`, `0x679dbde4`, `0x679fbde4` — **strictly incrementing by 0x20000 per record** |
| +0x10 | 4 | payload | varies: `0x25000002`, `0x41ac0002`, `0x25040002`, `0x14340002`, `0x0dd40002`, `0x14380002` — low half constant `0x0002` |

The perfectly regular 0x20000 step in the counter column is what makes this a counter series
rather than addresses, and it matches the "AMPR counter" sense of `AMPR_CTR_INFO` (0x502013).
No strings. The 7-record shape mirrors `APR_ERROR_INFO`'s 7 slots (§4.18), though whether that
is significant or coincidence cannot be decided from one sample.

---

### 4.17 `SYSTEM_INFO8` — `n_type` 0x509005, `block_id` 0, `struct_version` 9

At 305 KB across the 9 dumps this was the largest unexplained payload in the format, and the
standing hypothesis was that it was compressed. **It is not: it is encrypted**, behind a
12-byte cleartext descriptor. The framing is now fully accounted for; the payload is not.

The common block header is identical in all 9 dumps — `struct_version` 9, `header_size` 0x18,
`revision` 0, `block_id` 0, +0x10 = 0, +0x14 = 0x11, +0x18 = 0 — and `count_or_size` at +0x1c
is the body length, i.e. `n_descsz - 0x20`. Body offsets below are relative to the body
(add 0x20 for the payload offset):

| offset | size | field | measured behaviour |
|--------|------|-------|--------------------|
| +0x00 | 4 | `version` | **0x00010000 in all 9 dumps**, across all three container `formatVersion`s. |
| +0x04 | 4 | `plaintext_length` | 0x7b84…0x8861. Governs the body size exactly (below). Not 16-aligned — it is the true content length, before padding. |
| +0x08 | 4 | UNKNOWN — count or flags | Small: 0, 4, 5, 5, 8, 0xa, 0xb, 0xc, 0xf. Never ≥ 0x10, so plausibly a 4-bit field or a count of something ≤ 15. Does **not** correlate with `formatVersion`, title or console. |
| +0x0c | 16 | IV (or MAC) | The exact offset at which entropy jumps from 3.9 to 7.8 bits/byte. |
| +0x1c | … | ciphertext | `ceil16(plaintext_length)` bytes, running to the final byte of the block. |

**The size arithmetic closes with zero slack in all 9 dumps:**

> `body_length == 0x0c + 16 + ceil16(plaintext_length)`

Verified individually across all 9 dumps. One case in Title 1 (`dump_1_3`) is particularly useful —
its `plaintext_length` (0x8430) is already 16-aligned, so it takes zero padding and the
identity still holds. A 12-byte descriptor, an explicit 16-byte IV and a stored plaintext
length so padding can be stripped is the standard shape of **CBC mode with a 128-bit block**.

Evidence that it is encrypted rather than compressed:

- Entropy is **7.994–7.995 bits/byte** in every dump, with all 256 byte values present and a
  flat histogram (most frequent byte 161 occurrences against ~130 expected); 0.4% zeros.
- **No decompressor accepts any offset 0x00–0x40 of the body in any of the 9 dumps** — raw
  deflate, zlib, gzip, LZ4 frame, and LZ4 block at three candidate output sizes were all
  tried exhaustively.
- There is no compression framing at the head, and the apparent gzip/zlib magic bytes found
  by a naive scan sit at unrelated offsets in 3 of 9 dumps and are absent from the rest —
  coincidence in random data.
- The ciphertext region is exactly 16-byte aligned in 9/9 dumps; the plaintext length is not.

**UNKNOWN**: the cipher, the key, and the contents. The block is system-scoped (+0x14 = 0x11,
like `SYSTEM_INFO`), so it is console state rather than title state. Whether +0x0c is an IV or
a MAC is not determined — both occupy 16 bytes here.

**The same shape appears elsewhere in the format.** `prosperocore-report.prosperostate` (§5) is
a 16-byte cleartext header — magic `TPER`, version 1, a length equal to the file size, a
reserved word — followed by exactly 16 cipher blocks. A small versioned descriptor followed by
block-aligned ciphertext is evidently the console's standard way of embedding encrypted state,
so a key recovered for one would be worth trying against the other.

**Not addressable by standard SELF strippers.** Neither this block nor `prosperostate` is a SELF: there is no
signed container to strip, and `SYSTEM_INFO8` sits inside a note payload of an
already-plain ELF. Standard packaging tools unwrap signed containers; they do not decrypt payloads.

#### The cipher, from the writer's imports — and why the key is not here

`coredump.elf` links `libSceLibreSsl.prx`, and its imported NIDs name the primitives outright:

| NID | symbol |
|-----|--------|
| `Z55J-I6291o#M#N` | **`AES_cbc_encrypt`** |
| `RpzLa-jjWnA#M#N` / `wr-YBWA7pdY#M#N` | `AES_set_encrypt_key` / `AES_set_decrypt_key` |
| `05Uo75yDn-s#M#N` | `AES_cfb128_encrypt` |
| `o35I9yFo0sA#M#N`, `bKolEm5dHJs#M#N`, `wt5Hku2i1nY#M#N` | `HMAC_Init_ex`, `HMAC_Update`, `HMAC_Final` |
| `1LBVOD6fQok#M#N` | `EVP_sha256` |
| `VcKj43HAQDk#M#N`, `X-ncAvI14sg#M#N`, `bR0UooC+SX8#M#N`, `zYLz0S-xya0#M#N` | `RSA_public_encrypt` / `_public_decrypt` / `_private_encrypt` / `_private_decrypt` |
| `DWzAHSX9KW8#M#N` | `sceLibreSslInit` |

**`AES_cbc_encrypt` independently confirms the CBC reading** derived above purely from the size
arithmetic — two unrelated lines of evidence agreeing. The `HMAC_*` + `EVP_sha256` set means
the 16-byte field at +0x0c may be an authentication tag rather than an IV, which the framing
alone could not distinguish; and the presence of `RSA_*` alongside AES is the signature of an
**RSA-wrapped session key**.

The decisive import, though, is this one:

| `z0rTBoG5zX8#C#D` | **`sceDebugIpmiGetEncryptedInfoAllForCoredump`** |
|---|---|

The writer fetches this content **already encrypted**, over IPMI, from another process. It
never holds the plaintext and never holds the key. That closes the question of whether the key
is recoverable from this binary: **it is not, because it was never there.** Combined with the
RSA imports, the design reads as report data sealed to an off-console (vendor) key — crash
reports are uploaded, and only the recipient can read them. `prosperostate`, which shares the
same descriptor-then-ciphertext shape, is almost certainly sealed the same way.

This also explains the `IPMI_INFO` (0x507003) and `EXTNL_*` block types (§3.2): the writer is an
IPMI client that collects state from other processes, so it can describe them — and receive
sealed blobs from them.

**Refuted**: "suspected compressed" (§5, previous revision). Also refuted, from this work: an
early reading of the bytes at +0x0c as a 16-entry ascending table — the ascending runs are
13, 14, 11, 13, 5, 8, 2, 3 and 12 bytes long across the 9 dumps, i.e. chance ordering in
random data, not a structure. And AES-ECB is ruled out: zero repeated aligned 16-byte blocks
in 1977–2183 blocks per dump.

---

### 4.18 The APR blocks — the audio processor's dying words

`APR_ERROR_INFO` (0x502010) and `APR_CMDBUF_INFO` (0x50200d) appear in **exactly one dump each,
and it is the same dump**: Title 3 `dump_3_1`, whose fault code is
`0xa002c502 (APR_FATAL_ERROR_ASYNC)` (§4.7). That pairing is itself the finding — both blocks
are emitted only when the audio processor is the thing that died, so their presence in a dump
is a positive indicator of an APR fault.

They corroborate each other: **both reference the same 64-bit address, `0x2_3d943cf8`**, which
is what ties the failing command buffer to the error record.

#### `APR_ERROR_INFO` — 7 records × 0x2c, five of them empty slots

Header: `struct_version` 9, +0x14 = 1 (process-scoped), `count_or_size` = **0x2c, the record
size**. Body is 0x134 = 7 × 44 exactly. Each record ends with a `u32` equal to its own size
(0x2c), except the last, which is 0 — a terminator.

| offset | size | field | evidence |
|--------|------|-------|----------|
| +0x00 | 2 | slot kind | 0x0038 in the two populated records, 0 in the five empty ones |
| +0x02 | 2 | slot index | **6, 5, 4, 3, 2 descending** in the empty records; 1 in both populated ones |
| +0x04 | 4 | error/opcode tag | `0x00c00664` in record 0; 0 elsewhere. The low half `0x0664` recurs in `APR_CMDBUF_INFO` |
| +0x0c | 4 | UNKNOWN | `0x81912038` in record 0 only |
| +0x10 | 4 | UNKNOWN | `0x7fffffff` in record 0, `1` in record 6 |
| +0x18 | 8 | command-buffer address | **`0x2_3d943cf8` in both populated records** — the same address `APR_CMDBUF_INFO` lists first |
| +0x20 | 4 | UNKNOWN | 0x28 in record 0, 0 in record 6 |
| +0x28 | 4 | record size | 0x2c in records 0–5, **0 in record 6** (terminator) |

Only records 0 and 6 carry data; records 1–5 are pre-zeroed slots that retain nothing but a
descending index. So the block is a **fixed 7-slot error ring** with two entries used.

#### `APR_CMDBUF_INFO` — four command buffers, 1 MB apart

Header: `struct_version` 6, +0x14 = 1, `count_or_size` = 0x74 = the body length. The body
lists four entries whose addresses are evenly spaced by exactly 0x100000 (1 MB):

| address | tag | size field |
|---------|-----|-----------|
| `0x2_3d943cf8` | `0x00c00664` | 0x94 |
| `0x2_3da43cf8` | `0x00900664` | 0x1c |
| `0x2_3db43cf8` | `0x00800664` | 0x1c |
| `0x2_3dc43cf8` | `0x00300664` | 0x30 |

The tags share the low half `0x0664` and differ only in the high byte (0xc0/0x90/0x80/0x30).
The first entry is the buffer named by `APR_ERROR_INFO`, and it carries the largest size.

**UNKNOWN**: what `0x0664` denotes, the meaning of the high tag byte, and the fields at
`APR_ERROR_INFO` +0x0c/+0x10/+0x20. With a single dump carrying these blocks there is no way to
separate constants from coincidence — treat every value here as provisional until a second
APR-fault dump exists.

---

### 4.19 Blocks no dump contains — layouts from the writer

A block's layout does **not** require a dump that contains it. The writer's serialiser defines
the record structure; a dump only supplies values. Everything in §3.2's namespace is therefore
reachable by the same method used throughout §4: locate the emit site by its name reference,
walk back to the function prologue, define the function, and read the write sequence.

Worked example — `CPP_EXC_INFO` (`n_type` 0x502011, `struct_version` 0x10, descriptor index
0x13), emitted by `emit_CPP_EXC_INFO` at 0x1ad00. It fetches the exception state via
`FUN_00012a60`, serialises two strings into separate buffers, then writes:

| offset | width | note |
|--------|-------|------|
| +0x00 | u32 | total payload size — computed as **`0x18 + len(string1) + len(string2)`** |
| +0x04 | u32 | |
| +0x08 | u64 | |
| +0x10 | u64 | |
| +0x18 | string | first length-prefixed string |
| … | string | second length-prefixed string |

The `0x18` constant in the size expression is exactly the fixed head (4 + 4 + 8 + 8), which
confirms the framing: **a 0x18-byte fixed head followed by two variable-length strings**.

Two strings plus two 64-bit values is the natural shape for a C++ exception record — a type
name and a message, with the throw site and exception-object pointer — but the writer
does not label them, so this spec does not either. The *structure* is measured; the semantics
are a reading.

The same route is open for the remaining 30 unobserved types, including the `0x507xxx`
external-process family, `FILE_INFO`, and the `AMM_*` pair. What a dump would add is which
fields are populated in practice and what the values mean — not the layout.

---

## 5. Coverage and what is still unknown

**Coverage — three different questions, three different answers.** Be careful which one is
being claimed.

**1. Is every byte of the container accounted for?** **Yes.** Every byte of the decompressed
image belongs to the ELF header, the program-header table, or a segment payload. The only
slack is ≤8 bytes of zero alignment padding before the first note. There are no undescribed
regions and no trailer.

**2. Is every block located and sized?** **Yes.** All 30 block types are found, delimited, and
their record structure is cracked for 14 of them. `SUMMARY_INFO` independently confirms the
sizes (215/215 records match `PT_NOTE p_filesz`).

**3. Does every byte have a known meaning?** **No — and this is the honest measure.**
Counting only bytes covered by a *named field* (counting strings, raw log text and zero
padding generously as "named"):

| block | named bytes | total | named |
|-------|-------------|-------|-------|
| `SYSTEM_TTY_INFO` | 1,180,008 | 1,180,476 | **100.0%** |
| `TTY_INFO` | 987,084 | 987,084 | **100.0%** |
| `FREQUENCY_INFO` | 91,008 | 91,044 | **100.0%** |
| `SYNC_PRIM_INFO` | 228,756 | 306,444 | 74.6% |
| `VMEM_INFO` | 489,856 | 678,260 | 72.2% |
| `SUMMARY_INFO` | 20,128 | 34,052 | 59.1% |
| `THREAD_INFO` | 85,728 | 164,492 | 52.1% |
| `MODULE_INFO` | 100,468 | 211,924 | 47.4% |
| `SYSTEM_INFO` | 15,684 | 69,420 | 22.6% |
| `THREAD_REG_INFO` | 73,924 | 533,996 | **13.8%** |
| **total, these blocks** | **3,272,644** | **4,257,192** | **76.9%** |

> **Named bytes as a fraction of all note payload: 12.9%.**

`THREAD_REG_INFO`'s 13.8% is the most misleading number in this table. The 0x20 slot stride is
**uniform allocation, not vector width**, and the unnamed remainder is now measured rather than
assumed (§4.9): 48 of the 72 slots have their upper 24 bytes zero in every thread of every
dump, so that space is proven padding, not unexamined data. Only slots 31–54 ever exceed 8
bytes — the x87 stack (16 bytes each, empty in every thread) and `xmm0`–`xmm15`, whose upper
YMM halves are populated only for threads that ran AVX. Measured AVX usage per dump: 2/25,
2/25, 3/25, 2/25 (Title 1), 1/2, 1/2, 4/31 (Title 2 fv 0x11), **25/54** (Title 2
fv 0x17). The byte-count metric penalises the block for padding it does not control; by
*fields* rather than bytes, `THREAD_REG_INFO` is one of the better-understood blocks.

The other large holes inside "decoded" blocks: `MODULE_INFO`'s 68-byte record header outside
+0x0c/+0x10 (now mapped to its source offsets but still unnamed, §4.10) and `SYSTEM_INFO`'s
per-entry header words. `THREAD_INFO`'s record tail is **no longer among them** — it is
walked end to end in §4.1, and the 96 unnamed bytes at the end of its fixed middle are all
that remain.

Separately, the ~2.5–5.9% of `GPU_INFO` that is *not* zero — roughly 300–550 KB across the 9
dumps — is real captured state and is entirely undecoded.

**Fully or substantially decoded (18 block types)**: `PROCESS_INFO`, `THREAD_INFO`,
`THREAD_REG_INFO`, `MODULE_INFO`, `SYNC_PRIM_INFO`, `APP_INFO`, `FIBER_ULT_INFO`, `VMEM_INFO`,
`TTY_INFO`, `SYSTEM_TTY_INFO`, `SYSTEM_INFO`, `USER_INFO`, `FREQUENCY_INFO`, `SUMMARY_INFO`,
`GPU_INFO` (§4.13), `APR_ERROR_INFO` and `APR_CMDBUF_INFO` (§4.18), and `SYSTEM_INFO8`
(§4.17 — framing only; the payload is encrypted).

**Closed as empty (2 block types)**: `STORAGE_INFO` and `AMPR_CTR_INFO` are emitted with
all-zero bodies in all 9 dumps. They are not undecoded; there is nothing in them.

**Still unknown**, in rough order of remaining value:

| what | why it matters | status |
|------|----------------|--------|
| `SYSTEM_INFO8` (0x509005) payload | 305 KB of console state | **CLOSED as unreadable (§4.17).** Framing decoded; cipher is AES-CBC (confirmed by the writer's `AES_cbc_encrypt` import). The writer obtains the ciphertext **already sealed** via `sceDebugIpmiGetEncryptedInfoAllForCoredump` and never holds the key — with `RSA_*` imports indicating a key sealed to an off-console recipient. Not recoverable by static analysis; treat as opaque |
| `APR_ERROR_INFO` / `APR_CMDBUF_INFO` | the errors behind the one `APR_FATAL_ERROR_ASYNC` crash | **decoded (§4.18)**; provisional — only one dump carries them |
| `GPU_INFO` body (0x504001) | the ~2.5–5.9% that is filled | **decoded (§4.13)** from vendor parsers: slot table, protection-fault record, ring record, ME/PFP last command. What remains unknown is the *unpopulated* majority, which is zero fill |
| `CONTROLLER_INFO` large variant | 0x15e44 in the one dump that also captured crash video | **CLOSED (§4.16).** 2,037 fixed 0x2c records from +0x24: timestamp, button mask, four analog-axis bytes. The chain closes exactly on the declared count and a `u32 0`. Timestamp *unit* still unproven |
| `DEVICE_INFO` record contents | two 0x100-byte fields thought to be device name / serial | **CLOSED (§4.16) and the earlier reading REFUTED**: the records carry **raw USB descriptors**, not strings. Vendor/product ids decode and the CONFIGURATION chains close exactly on `wTotalLength` |
| `VIDEOOUT_INFO` (0x506002) | display mode; resolution fields not isolated | not decoded |
| `SYNC_PRIM_INFO` kind 4 and 0x80000001–0x80000007 | eight of the fourteen union arms | **serialiser layouts known (§4.4); never produced.** Kind 4 has a filler in fw4.03 but appears in no dump; for the high kinds a scan of all 33,705 instructions found no code path that emits them at all |
| `MODULE_INFO` head fields | four `u32`s and the 0x1c blob | **source offsets recovered, names not (§4.10).** `sceDebugGetModuleInfo` returns an opaque struct with no type information in the binary — this is where static analysis stops |
| `VMEM_INFO` source field names | which offset is start/size/prot | **fill path NOT located (§4.6)**; the callback is reached through an untyped pointer table and no import matches its struct shape. The dump-side names stand on dump-side evidence only |
| `THREAD_INFO` middle +0x60…+0xbf | 96 bytes per thread | `u64` ×6, `u32` ×4, `u64` ×4 with source offsets known (§4.1); three come from `sceDebugReadThreadRegisterForSDBGP` selectors 0x10012/0x10005/0x10004, which are unnamed in the binary |
| the small blocks | — | **CLOSED (§4.16).** `COREFILE_INFO` (dump-kind code + 8-way mapping), `DEVICE_INFO` (per-device records, 0x26 head + strings + padding), `CONTROLLER_INFO` (variable record stream, explains the 0x2c/0x15e44 split), `GPU_META_INFO` (fixed 0x68 write) and `VIDEOOUT_INFO` (fixed 0x100 write, six sub-structures) are all structurally decoded from the writer. What remains for each is only **field semantics** — what individual values mean — not framing |
| `SYSTEM_INFO10` | one dump only | structure measured (0x40-stride table); emit path not yet read |
| `STORAGE_INFO`, `AMPR_CTR_INFO` | — | **closed: emitted but never filled.** Both bodies are all-zero in all 9 dumps (§4.16); there is nothing to decode |
| per-block holes | — | **CLOSED.** All resolved from the writer's serialisers: `THREAD_INFO` record tail (§4.1), `MODULE_INFO` record header (§4.10), `VMEM_INFO` +0x14/+0x18 as one `u64` (§4.6), `SYNC_PRIM_INFO` state sub-record as a 14-way tagged union (§4.4), `SUMMARY_INFO` +0x14/+0x18/+0x1c as three more `u32`s (§4.8) |
| the `n_descsz` / write-length relationship | correctness of every size in this spec | **CLOSED (§3.1).** `n_descsz` is the caller's *declared* size, computed before the payload is written and unrelated to its length. `SUMMARY_INFO`'s `allocated` is that declared size (240/240) and `used` is what was written; ten block types over-declare by four bytes in every dump |
| `SYNC_PRIM_INFO` union kinds | which arm is a mutex, a condvar, a semaphore | **CLOSED (§4.4).** Six of the fourteen occur and all six are named, from the primitives' own names and corroborated by the writer's classifier; kinds 3 and 7 are additionally proven by NID |
| the `THREAD_INFO` counted `u64` array | was hoped to be a call stack or lock list | **CLOSED as a negative (§4.1).** Fixed 8 slots, built by eight unconditional `push_back`s, and all-zero in 286/286 records. Both readings refuted. The *useful* array is the wait descriptor earlier in the record |
| per-thread wait edges | deadlock triage | **NEW, decoded (§4.1).** Every blocked thread names what it is blocked on and why, cross-checked against the primitive list in its own record (221/221) |
| `MODULE_INFO` field order vs tools | — | **CLOSED — no conflict (§4.10).** Verified by walking real records: the 28-byte blob at +0x34 is self-sized, so the string fields do begin at +0x50 and the extractor is correct |
| `THREAD_REG_INFO` slots 23 and 61 | the only genuinely unexplained slots left: 23 is non-zero in 14/230 threads (0x20, 0x30); 61 is the constant 0xffff4ff0 in **all 230 threads of all 9 dumps**, so it is a fixed capability/mask value rather than thread state. Slots 29/30 are now named as the x87 status and tag words (§4.9); 36–38 are `ST5`–`ST7` | narrowed |
| block-header words +0x10 and +0x14 | **proven to be static per-type table columns** (§3.1): the writer copies them from a 0x18-byte descriptor entry, so they are constants by construction. Their *meaning* is still unproven, and the `scope` reading of +0x14 remains an interpretation. **Not recoverable from the reader binaries**: decompilations contain no descriptive strings, so there are no field labels to work back from. Naming these needs either raw binaries re-analysed with strings intact, or SDK headers | semantics open; mechanism closed |
| the block descriptor table | — | **CLOSED (§3.1)**: read in full, and **every row attributed to a named block** via the emit call sites, including all the `block_id`-0 rows. `struct_version` recovered for all 53 types and validated against the 21 measurable from dumps with zero mismatches |
| the block-type namespace | — | **CLOSED (§3.2)**: all 61 types enumerated *and named*, `n_type` → name, validated against all 26 independently measured from dumps. 32 of the 61 never appear in these dumps |
| `prosperocore-report.prosperostate` | 272 bytes | **framing decoded**: 16-byte cleartext header — magic `TPER` (LE `'REPT'`), `u32` version 1, `u32` 0x110 = the exact file size, `u32` reserved — then **256 bytes = exactly 16 cipher blocks**. Same descriptor-then-block-aligned-ciphertext shape as `SYSTEM_INFO8` (§4.17), suggesting one encryption scheme for both. Cipher, key and contents unknown |
| `-ampr.sm.prosperomemdmp` | — | **decompressed and structured (§4.16)**: 7 records × 0x14 + 8-byte tail, with a counter column stepping by exactly 0x20000. Field semantics unknown |

**Unseen block types are not a dead end.** Their *layouts* are recoverable from the writer's
serialisers without ever seeing one in a dump — demonstrated for `CPP_EXC_INFO` in §4.19. Only
the *values* and which fields are populated in practice require a dump that carries the block.

Now counted rather than estimated (§3.1): the writer's descriptor table
holds **55 entries on fw4.03 and 63 on fw10.01/12.00**, against the 30 block types these 9
dumps exhibit. **Eighteen `block_id`s in the registry appear in no dump at all** — 0x1006,
0x100d, 0x100e, 0x1011–0x1018, 0x101b–0x101f, 0x1021, 0x1027. One is named: `SYSTEM_INFO3`,
`n_type` 0x509002, `block_id` 0x1016. A parser must treat unknown `n_type`s as skippable, and
should expect roughly *twice* as many block types as any one dump reveals.

---

## 6. Practical Tooling Implications

Findings that bear on crash dump extractors and triage tools:

1. **Crash-report selection is load-bearing.** Three of nine dumps contain more than one
   `# A user thread receives a fatal signal` report, and the extra ones are earlier crashes of
   earlier runs of the same title, under different pids (§4.3). Selecting by pid is correct;
   "first match" or "last match" heuristics are not, and the pid must come from `PROCESS_INFO`
   or the filename.
2. **Read the fault code, don't scrape it.** `PROCESS_INFO+0x68` gives the fault code directly
   in all three struct revisions (§4.7). In the Title 2 `dump_2_4` dump the klog prints
   only "abort is called" while the field holds `0xa002000b` — the structured field is
   strictly better. Handle both forms: large values are system exception codes, small values are
   signal numbers.
3. **The klog ring does not need un-wrapping.** `SYSTEM_TTY_INFO` arrives oldest-first (§4.3),
   so linear scraping is sound. Only the first line is truncated.
4. **`TTY_INFO` is a better log source than the klog text** for anything process-specific: it
   carries pid, tid, process name and thread name per line (§4.2), and most of its content
   belongs to *other* processes. Filtering by pid is exact.
5. **Thread names are available** from `THREAD_INFO` (§4.1), tid-matched to `THREAD_REG_INFO`
   in 9/9 dumps. Reporting "thread 101821 (`ResourceManager`)" needs no guessing.
6. **Fiber-based titles break stack assumptions.** Where `FIBER_ULT_INFO` is present, a
   thread's `RSP` may lie outside its own declared stack (§2.3); anchor stack walks on `RSP`
   and the containing `PT_LOAD`, not on `THREAD_INFO` bounds.
7. **Parse the register file from its own geometry.** `THREAD_REG_INFO` records carry
   `slot_count` and `slot_stride` at +0x08/+0x0c (§4.9), so the 72×0x20 layout need not be
   hardcoded. Slots 16/17/19/20 are reserved-zero, not unknown; 39–54 are `xmm0`–`xmm15`.
8b. **A dump can be dated from its block revisions alone** (§3.3), independently of
    `SYSTEM_INFO`. The revisions are columns of the writer's descriptor table, so they are
    fixed by the producing firmware: `PROCESS_INFO` rev 5 ⇒ 4.03-era, rev 9 ⇒ 10.01-era,
    rev 10 ⇒ 12.00. `PROCESS_INFO` is the only one of the six revision-gated blocks that
    separates 10.01 from 12.00. This is a useful cross-check when a tester's reported firmware
    and the dump disagree.
8. **Firmware is readable.** `SYSTEM_INFO` gives the console firmware in BCD (§4.5) and
   `MODULE_INFO+0x0c` gives each module's SDK version including the eboot's (§4.10) — directly
   relevant to tooling targeting different firmware versions. Read the
   BCD as decimal digits; a binary reading turns 10.01 into "16.01".
9. **Convert timestamps with the dump's own `TSC Frequency`** (§4.5), not a constant.
10. **`SUMMARY_INFO` first.** It gives allocated vs used bytes per block and the total captured
    memory (§4.8), so a parser can report truncation and skip empty blocks without probing.
11. **The GPU blocks can be skipped**: ~19 MB of the decompressed image is zero fill (§4.13).
12. **Revision-aware parsing.** Six block types change layout with the container
    `formatVersion` (§3.3). Fields proven here sit at stable offsets across revisions 5/6/9,
    but anything past ~+0x130 in `PROCESS_INFO` moves.
13. **Sidecars carry data the core does not**: `coredump_info.json` has the `cause` code and
    `USER_INFO` has engine build metadata (§1.2, §4.14).
14. **A dump names what every blocked thread is waiting on** (§4.1). This enables clear deadlock triage:
    `THREAD_INFO`'s wait descriptor gives a reason and a primitive per blocked thread, and
    `SYNC_PRIM_INFO` gives that primitive a name and a type.
15. **Size a block from `n_descsz`, but do not trust its tail** (§3.1). The declared size can
    exceed what was written — ten block types over-declare by four bytes in every dump — and
    `SUMMARY_INFO`'s `used` is the only honest answer to "how much of this is real".
