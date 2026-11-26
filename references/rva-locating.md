# Locating an RVA on the current build

In an IL2CPP game the module is one large native binary, every offset is
build-specific, and a wrong RVA **fails silently**: the hook installs, the entry
byte changes, and no callback ever fires. This document is the discipline that
prevents that, independent of any particular title.

---

## 0. Two coordinate systems

```
RVA        = VA - ImageBase
RuntimeVA  = moduleBase + RVA
```

`ImageBase` for a typical IL2CPP module is `0x180000000`, but read it from the
optional header rather than assuming it. `moduleBase` changes on every launch
(ASLR) and must be re-read each session; the RVA is stable for as long as the
link is unchanged.

Everything below is about producing a trustworthy RVA. Converting it to a
runtime address is arithmetic.

---

## 1. Establish build identity before anything else

Skipping this step is the single most expensive mistake available, because the
failure mode is silence rather than an error.

**For the module:**

| Source | Where |
|---|---|
| `TimeDateStamp` | `e_lfanew + 8` |
| `SizeOfImage` | optional header `+56` |

Compare **those two**, not file size. Two copies of the same build routinely
differ in size after stripping, patching or repacking, and two different builds
can land on the same size.

**For the PDB:** compare the `RSDS` record in the debug directory against the
PDB's info-stream header — `GUID` **and** `Age`. A matching GUID with a
different `Age` is a different link, and its RVAs will be off.

**At runtime:** read `base + 0x3C` to get `e_lfanew`, then `+8` for the
timestamp and `+24+56` for `SizeOfImage`. If the running module's values do not
match the binary you analysed, stop: nothing downstream is valid.

---

## 2. Three ways to get a candidate RVA

### A. methodId immediate scan — preferred for RPC wrappers

A generated `*_RemoteCall*` wrapper embeds its own registration key as an
immediate on the way to the packet initialiser:

```asm
mov  edx, <methodId>        ; the key, inlined
...
call <Packet_Init>
```

The key derives from the method name, so it **survives build changes** even when
every offset moves. Scan the module for the little-endian immediate, then walk
backwards to the family prologue to recover the entry point.

This is the only method here that survives a rebuild without new input, which is
why it is the default for RPC work. `rpc_map.py` produces the key-to-wrapper
direction; the reverse direction is the same scan run from the key.

Limits, stated honestly:

* it needs a key set to start from — see `rpc_registry.py`;
* it needs the family prologue, which is per-class and must be confirmed once;
* a key inlined in more than one place yields more than one candidate, and the
  candidates must be separated by entry bytes or by call-graph position.

### B. Symbol table grep — offline, milliseconds

Export the symbol table once (`export_symbols.py`), then query it instead of
the database. `rva_query.py` does address-to-owner; grep does name-to-RVA.

Two things break this quietly:

* exported names carry a `_m<HASH>` suffix, so **substring matching is
  required** — an exact match returns nothing;
* the table is only valid for the PDB it came from, so step 1 applies here too.

### C. IDA — by address only

`lookup_funcs`, `decompile`, `disasm`, `xrefs_to` are all fine and are the right
tool for reading one function.

**Do not enumerate.** On a database with several hundred thousand functions,
`list_funcs` and `func_query` run on IDA's main thread and freeze the bridge for
minutes. That single constraint is why the index tooling in this repository
exists at all.

---

## 3. A source that must be disqualified: name reverse lookup

A runtime name reverse lookup (`GetRVAName`, `GetFunctionOffset` and friends)
against a mismatched PDB returns **confidently wrong names** — no error, no
warning, a plausible symbol.

Observed first-hand: a lookup reported a given address as the constructor of one
class while the address was in fact a different method on the same class. The
RVAs from that path were all self-consistent, which is exactly what makes it
dangerous.

Treat name reverse lookup as a **hint for orientation**. It is not evidence.
The only two acceptable sources of RVA truth are:

1. the entry bytes on disk, and
2. the observed behaviour when the code path actually runs.

---

## 4. Two proofs before you hook

**Proof 1 — entry bytes.** Read the first bytes at `base + RVA` and compare with
the on-disk image. `check_entry.py` does this and classifies the outcome:

| First byte | Meaning |
|---|---|
| matches disk prologue | plausible |
| `E9` | a trampoline is already installed — remove it first |
| `CC` | padding — this is not a function |
| `00` | wrong RVA, or the module base is wrong |

**Proof 2 — a real trigger.** Perform the legitimate action once in-game. The
hook must fire, and the argument shape must match what the disassembly predicts
(same `this`, same constant argument, plausible pointer class).

Neither proof is sufficient alone:

* correct prologue, wrong function — after a rebuild a stale RVA can land on a
  valid instruction boundary and still be the wrong function;
* installs cleanly, never fires — the classic symptom of build drift, and also
  of an orphaned trampoline left by restarting the instrumentation host while
  the target process kept running.

---

## 5. The pre-hook table

For every target, compute and record these five fields before arming anything:

| Field | Why |
|---|---|
| RVA | the thing itself |
| first 5 bytes | the restore baseline |
| instruction boundary `N` (≥ 5) | a 5-byte `E9` may only overwrite whole instructions |
| can a 5-byte `E9` be written safely | if `N` crosses into another function, no |
| sibling hook points within 64 bytes | hooks sharing a slot window corrupt each other |

The last row is easy to forget and produces confusing cross-talk: two hooks that
appear independent start reporting each other's hits.

---

## 6. Failure modes and what they look like

| Symptom | Likely cause | Action |
|---|---|---|
| Install succeeds, entry shows `E9`, zero hits | build drift, or orphaned trampoline | re-run step 1; if the mismatch is real, restart the target and re-resolve |
| Setting hook content fails while the hook is running | state, not payload | stop the hook, set content, start again |
| Entry bytes look right but reads return plausible nonsense | wrong module base | re-read the base, do not reuse the previous session's |
| Two nearby hooks report each other's arguments | shared 64-byte slot | separate the targets or arm one at a time |
| Symbol lookup returns a name that contradicts the call graph | stale PDB | fall back to proof 1 and 2 |

---

## 7. Checklist

- [ ] `TimeDateStamp` + `SizeOfImage` match between runtime, disk and analysis copy
- [ ] PDB `GUID` **and** `Age` match the module
- [ ] candidate RVA came from method, symbol table, or address query — not from a name reverse lookup alone
- [ ] entry bytes match the on-disk prologue
- [ ] instruction boundary `N >= 5`
- [ ] no sibling hook point within 64 bytes
- [ ] a real in-game action fired the hook with the expected argument shape
- [ ] runtime VA recomputed from the current module base, not reused

---

Scope reminder: this is static reasoning about a local binary plus controlled
observation in an authorized environment. It does not attach to, or send traffic
to, anything you do not own or have written permission to assess.
