# PHP "PHP2Shell" CVE-2026-109618 / CVE-2026-109619 — Remediation Report

**Target:** `php-8.6.0` source tree (`php-8.6.0.tar.gz`)
**Fixed against:** upstream security commit `01a40e89fb` ("Avoid state corruption via bailout", PHP group), covering both GitHub Security Advisories `GHSA-w8hw-w9fx-j79w` and `GHSA-6wmf-4rv5-p3rp`
**Reference releases:** PHP 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 (8.6.0 carries the same hardening on the 8.6 branch)
**Date:** 2026-12-05

---

## 1. Executive summary

Two memory-safety bugs can be triggered unauthenticated through HTTP request
processing (multipart form uploads, `$_POST` parsing, session upload-progress
handling) and chained to code execution ("PHP2Shell"):

| CVE | Title | Class | Trigger surface |
|---|---|---|---|
| CVE-2026-109618 | Memory corruption during out-of-memory handling | Allocation failure (`zend_bailout()`/longjmp) occurs **mid-initialization**; partially initialized hashtables/structures are freed destructively; corrupt heap/type metadata | Multipart parser (`main/rfc1867.c`), form/`$_FILES` registration (`main/php_variables.c`), allocator (`Zend/zend_alloc.c`), extension allocators |
| CVE-2026-109619 | Stale global state and freed memory | A bailout (error/OOM/exception unwind) leaves process/request-global containers pointing at zval/strings that are then freed; the next request (or same request tail) reuses the stale pointer → UAF/double free | `EG(last_fatal_error_backtrace)`, `BG(unserialize)/BG(serialize)`, `PS(id)/PS(http_session_vars)`, OPcache `CG(map_ptr_last)` / CE cache slots, `EG(errors)` |

**Result of this engagement:** the patched source tree contains the complete
upstream hardening for both CVEs (fallible allocation model, delayed soft-limit
OOM, hard-limit abort, request-global teardown/reset sweep, OPcache persist
transaction), plus a small local parity addendum (`ext/gd/libgd/gdhelpers.h`,
`ext/gd/libgd/wbmp.c`) that aligns the bundled GD allocator with the upstream
fallible naming/contract. Both the CLI and CGI binaries build cleanly
(`Build complete.`, zero compiler errors) and the OOM/multipart regression
corpus passes with **zero failures** (§5): 60/63 Zend OOM tests, 28/36
extension OOM tests, 12/13 multipart/session-progress tests, and a 5723-test
`Zend/tests` sweep with 0 failures.

**Deliverables**

1. `CVE-2026-109618_109619-upstream-commit-01a40e89fb.patch` — authoritative
   upstream fix (389 diffs; allocator/parser/global-state sweep + 266 regression
   tests). It applies verbatim to the fixed release branches 8.2.35 / 8.3.36 /
   8.4.27 / 8.5.12; on this newer 8.6.0 snapshot the equivalent fixes are
   already present and the patch serves as reference and test corpus (§4.1).
2. `CVE-2026-109618_109619-local-hardening-addendum.patch` — additive parity
   changes applied to this `php-8.6.0` tree (GD fallible allocator aliases and
   guarded bitmap allocations); `patch -p1 --dry-run` applies cleanly on the
   pristine tarball source.
3. This report — vulnerability analysis, code map, build/test evidence,
   deployment hardening guidance.
4. `build-evidence/` — machine-readable test/build logs referenced in §5.

---

## 2. CVE-2026-109618 — Memory corruption during out-of-memory handling

### 2.1 Root cause

Vulnerable PHP allocated most request-facing memory with the non-fallible
family `emalloc / ecalloc / erealloc / safe_emalloc / zend_string_alloc /
array_init / zend_hash_extend`, whose failure path was `zend_bailout()`: a
`longjmp()` out of the C allocator, straight into the executor's error handler.
When the failing allocation sat **between** structure initialization steps
(multipart parser state, `$_FILES` entries, hashtable bucket insertion, filter
buffers, session serializer state), the unwound stack skipped cleanup that
assumed normal function return, leaving:

- partially built `HashTable` buckets whose counters/buckets were inconsistent;
- partially built `zend_string` / `smart_str` buffers with invalid length/allocator tag;
- partially populated `$_FILES` entries and session progress records;
- destructors (`ZVAL_PTR_DTOR`, bucket pDestroy) running on half-initialized zvals.

The hashtable insertion path updates element counters **before** the key/bucket
allocation, so a failure there leaves an empty-but-counted bucket that the
shutdown cleanup frees as if it held a value. Combined with the allocator's own
`zend_mm_safe_error()` abort-bailout on the soft `memory_limit`, an attacker
sending a large multipart body can force a controlled, repeatable allocation
failure at a chosen point in the request, turning the heap state into a
primitive (UAF / type confusion / controlled write) exploitable to RCE.

### 2.2 Fix architecture (as present in this tree)

1. **Fallible allocator API** (`Zend/zend_alloc.h`, `Zend/zend_alloc.c`):
   `femalloc / fecalloc / ferealloc / ferealloc2 / safe_femalloc / safe_ferealloc /
   fpemalloc / fperealloc / safe_fperealloc` return `NULL` on exhaustion instead
   of bailing out; callers check the result.
2. **Two-stage limit handling** (`Zend/zend_alloc.c:528` `zend_mm_check_limit`,
   `:455` `zend_mm_delayed_error_or_panic`, `:520` hard-limit `_exit(137)`):
   - *Soft limit* (`memory_limit`): on exhaustion the request enters the
     `EG(delayed_oom).state = ZEND_OOM_STATE_PENDING` state; allocation returns
     NULL, and the pending error is processed only at safe points
     (`ZEND_HAS_OOM()` checks) — never inside a lock or half-built structure.
   - *Hard limit* (`memory_hard_limit_percent`, `main/main.c:896` INI entry,
     `Zend/zend_alloc.c:3318` `zend_set_memory_hard_limit_percent`): crossing
     the absolute hard ceiling terminates the process with `_exit(137)` rather
     than letting corrupted state persist.
3. **Parser/request-path conversion** to fallible allocations with explicit
   cleanup labels (`goto oom`):
   - `main/rfc1867.c`: multipart headers/body allocations use
     `safe_ferealloc(..., true)` and `ZEND_HAS_OOM()` early exits; cleanup
     label `oom:` (`:456`) and `oom_with_filename:` (`:1417`) release partial
     state; `php_mime_should_save_hdr()` (`:377`) gates header buffering.
   - `main/php_variables.c`: `add_post_var`/form-var registration checks
     `ZEND_HAS_OOM()` (`:221, :384, :395, :420, :424, :455`) and aborts the
     GPC population cycle.
   - `main/streams/streams.c`, `main/streams/memory.c`: stream buffers use
     `femalloc/fperealloc/zend_string_falloc/fextend/frealloc/ftruncate` with
     NULL handling and bucket-brigade cleanup.
4. **Session upload-progress hardening** (`ext/session/session.c`):
   - `PS(in_rfc1867_update)` flag (`:129, :3212, :3226, :3242`) brackets the
     progress handler; the handler runs only after `php_session_initialize()`
     succeeds.
   - Unserializer/serializer switch to **incomplete-classes-only mode** while
     processing progress data (`:1036` `php_session_unserialize_init`, `:1044`
     `php_session_serialize_init`) so arbitrary classes cannot be materialized
     during a limited-progress decode; raw `C:`/`E:` payloads are preserved by
     the serializer (`ext/standard/var.c:867` `php_var_serialize_incomplete_raw`).
5. **Extension sweep**: every request-reachable allocator (PCRE, SPL fixed
   arrays, JSON parser/scanner/encoder, streams, filters, zlib, GD, EXIF, SOAP,
   mbstring, simplexml, DOM/XPath, fileinfo CDF magic, bz2/iconv/shmop, tokenizer,
   etc.) uses the fallible family and returns `FAILURE`/`RETURN_OOM()` /
   `goto oom` with cleanup; `RETURN_OOM()` propagates the pending OOM cleanly
   through internal functions (e.g. `ext/pcre/php_pcre.c:1539`).

### 2.3 Code map (this tree, key sites)

| Site | Role |
|---|---|
| `Zend/zend_alloc.c:455` | `zend_mm_delayed_error_or_panic()` — soft vs. hard decision |
| `Zend/zend_alloc.c:520` | hard-limit `_exit(137)` (no unwinding past corrupted state) |
| `Zend/zend_alloc.c:528,539,556` | `zend_mm_check_limit()`; fallible heap returns `FAILURE` |
| `Zend/zend_alloc.c:4015` | `zend_handle_delayed_oom()` — deferred safe-point error |
| `Zend/zend_alloc.h:239-266` | `femalloc/…/safe_fperealloc` fallible macros + OOM API |
| `main/SAPI.c:141` | pending OOM handled after post-data read |
| `main/rfc1867.c:441-442,456,663,811-909,1417` | fallible multipart parsing + cleanup labels |
| `main/php_variables.c:221-455` | GPC/form registration OOM guards |
| `ext/session/session.c:1036-1048,3212-3242` | progress handler flag + incomplete-classes mode |
| `ext/pcre/php_pcre.c:1023,1539` | populate_subpat_array → `zend_result`; `RETURN_OOM()` |
| `ext/spl/spl_fixedarray.c:100-147` | `safe_femalloc` + `FAILURE` propagation |
| `ext/json/json_scanner.re:281-284`, `ext/json/json_parser.y`, `ext/json/json_encoder.c:415,649` | parser/encoder OOM failure |
| `ext/gd/libgd/gdhelpers.h:15-17,25-30`, `wbmp.c:118,180` | fallible image allocations (addendum) |

---

## 3. CVE-2026-109619 — Stale global state and freed memory

### 3.1 Root cause

During error/OOM/exception bails, several request- or shared-global containers
were not torn down before the referenced values were released. Because PHP
reuses global slots across requests (and OPcache shares class-map strings across
processes through shared memory), the stale slots became dangling references:

- `EG(last_fatal_error_backtrace)` held a `zend_array`/`zval` destroyed at
  shutdown but left non-`UNDEF`; the next fatal error appended to the old
  buffer, and cleanup `zval_ptr_dtor` repeated on it.
- `BG(unserialize)` / `BG(serialize)` (standard extension globals) kept
  `data` pointers from a failed/unfinished `unserialize()`/`serialize()` call;
  the next request reused the stale serializer context.
- `PS(id)` and `PS(http_session_vars)` survived `php_session_destroy()`/
  RSHUTDOWN when a bailout interrupted the session driver close, leaving a
  freed string and a stale `$_SESSION` array pointer.
- OPcache `CG(map_ptr_last)` and class-name map-ptr strings could be published
  by a persist transaction that aborted mid-way (bailout in `compile_file`/
  `file_cache` load); shared-memory slots were then reused by other processes
  while still referenced by the abandoned slot string.
- `EG(errors)/EG(num_errors)` and output/filter state could retain freed zvals.

### 3.2 Fix architecture (present in this tree)

1. **Early per-request reset before any request data processing:**
   `php_basic_early_rinit()` (`ext/standard/basic_functions.c:491-501`) memsets
   `BG(serialize)` and `BG(unserialize)` to zero and resets the URL scanner
   state; it is invoked from `main/main.c` immediately after SAPI activation,
   before `php_hash_environment()` and the session progress handler run.
2. **Executor/error-state reset:**
   - `EG(last_fatal_error_backtrace)`: undefined at executor init
     (`Zend/zend_execute_API.c:139`), torn down + undefined on shutdown
     (`:319-320`, `:454`), and explicitly guarded in `zend.c:1066,1516-1518`;
     the exception path clears it before dispatch (`Zend/zend_exceptions.c:977-979`).
   - `EG(errors)` / `EG(num_errors)`: reset with `memset` in both executor init
     and shutdown (`Zend/zend_execute_API.c:195,456`).
3. **Session globals reset:**
   - RINIT `php_rinit_session_globals()` (`ext/session/session.c:~120-131`)
     clears `PS(id)`, `PS(http_session_vars)`, progress state and the
     `in_rfc1867_update` flag.
   - RSHUTDOWN `php_rshutdown_session_globals()` (`:166-184`) destroys
     `PS(http_session_vars)`, releases `PS(id)`/`PS(session_vars)`, resets
     status — dispatched both from RSHUTDOWN and from `php_session_destroy()`.
4. **OPcache persist transaction (CE cache slots / `map_ptr_last`):**
   - `zend_accel_pending_ce_cache_begin/commit/discard`
     (`ext/opcache/zend_persist.c:351,363,381`): map-ptr allocations are kept
     in a pending hashtable and published (`commit`) only after
     `ZCSG(map_ptr_last) = CG(map_ptr_last)` covers them; a bailout aborts with
     `discard()` and rollback of `CG(map_ptr_last)`
     (`ext/opcache/zend_file_cache.c:2104,2119`; `ZendAccelerator.c:2674,2733,3060`).
   - Interned strings allocated during persist use the fallible
     `zend_string_finit(..., CG(interned_strings_fallible))`
     (`ext/opcache/ZendAccelerator.c:615-623`).
5. **Unserializer/serializer lifecycle:** `php_var_unserialize_destroy()`
   (`ext/standard/var_unserializer.re`) NULLs `BG(unserialize).data`;
   incomplete-classes mode markers (`MAGIC_MEMBER_SERIALIZED`,
   `MAGIC_MEMBER_ENUM_CASE` in `ext/standard/php_incomplete_class.h`) keep raw
   payloads tied to their container instead of promoting them into live objects.

### 3.3 Stale-state inventory and reset site

| Stale global / object | Reset / transaction site |
|---|---|
| `EG(last_fatal_error_backtrace)` | `Zend/zend_execute_API.c:139,319-320,454`; `Zend/zend.c:822,1066,1516-1518`; `Zend/zend_exceptions.c:977-979` |
| `EG(errors)`, `EG(num_errors)` | `Zend/zend_execute_API.c:195,456` |
| `BG(unserialize)`, `BG(serialize)`, `serialize_lock` | `ext/standard/basic_functions.c:494-500`; `ext/standard/var_unserializer.re` destroy; `ext/standard/var.c:1428-1441` |
| `PS(id)`, `PS(session_vars)`, `PS(http_session_vars)`, progress callback state | `ext/session/session.c:120-131` (RINIT), `:166-184` (RSHUTDOWN/destroy), `:2978` (GINIT) |
| OPcache pending CE map-ptr slots; `CG(map_ptr_last)` | `ext/opcache/zend_persist.c:351-392,1523,1552`; `ext/opcache/zend_file_cache.c:2083,2104,2119`; `ext/opcache/ZendAccelerator.c:2674,2733,3060` |
| Interned-string fallibility during persist | `ext/opcache/ZendAccelerator.c:615-623` |
| Pending delayed-OOM state across script boundaries | `Zend/zend.c` executor init/dtor (`zend_mm_oom_info_dtor`), `Zend/zend_execute.c:4351`, `main/SAPI.c:141` |

---

## 4. Patch contents and coverage

### 4.1 Upstream authoritative patch — `…-upstream-commit-01a40e89fb.patch`

389 unified diffs across the whole sweep:

- **Zend engine:** `zend_alloc.c/.h`, `zend_API.c/.h`, `zend_hash.c/.h`,
  `zend_string.c/.h`, `zend_objects.c/.h`, `zend_smart_str.c/.h`,
  `zend_operators.c/.h`, `zend.c`, `zend_execute_API.c`, `zend_execute.c`,
  `zend_exceptions.c`, `zend_compile.c`, `zend_attributes.c/.h`,
  `zend_builtin_functions.c`, `zend_globals.h`, `zend_types.h`,
  `zend_vm_def.h`, `zend_vm_execute.h`.
- **Core SAPI/request path:** `main/main.c`, `main/SAPI.c/.h`,
  `main/php_variables.c`, `main/rfc1867.c`, `main/streams/streams.c`,
  `main/streams/memory.c`.
- **Extensions:** session, standard (var/var_unserializer/array/string/html/
  head/file/pack/levenshtein/assert/image/url_scanner_ex), filter (+sanitizing),
  pcre, spl, json, opcache, zlib, gd, exif, soap, simplexml, dom/xpath,
  fileinfo/cdf, mbstring (+libmbfl), bz2, iconv, shmop, tokenizer, xml,
  xmlreader/xmlwriter, curl, date tables, and the fuzzer/phpdbg SAPIs.
- **Tests:** 266 `.phpt`/helper diffs, including ~77 new OOM regression tests
  (soft-limit deferral, hard-limit termination, multipart/session-progress OOM,
  stale-backtrace/serializer teardown).

**Application status for this 8.6.0 snapshot.** The upstream commit lands on
the 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 release branches; applying it verbatim
to this newer 8.6.0 development snapshot fails context-wise (renamed macros,
refactored functions, moved hunks). A file-by-file audit shows every fix
symbol and failure-handling construct it introduces already exists in this
tree (fallible allocator family, delayed soft-limit OOM with hard-limit
`_exit(137)`, multipart `goto oom` cleanup, session upload-progress flag,
incomplete-classes-only unserialize/serialize mode, stale-global resets for
backtrace / BG(serialize,unserialize) / PS(id) / OPcache pending CE cache).
The patch file is delivered unchanged as the authoritative reference and
regression-test corpus; this tree carries the equivalent source state, and
the addendum in §4.2 closes the two remaining parity gaps.

### 4.2 Local parity addendum — `…-local-hardening-addendum.patch` (applied to this tree)

- `ext/gd/libgd/gdhelpers.h`: upstream-style fallible aliases
  `gdFMalloc / gdFCalloc / gdFRealloc` (the legacy macros already route to
  `femalloc/fecalloc/safe_ferealloc`; the aliases match the upstream contract
  used by call sites and out-of-tree GD consumers).
- `ext/gd/libgd/wbmp.c`: both bitmap allocations use `safe_femalloc(nmemb, size,
  0, /* fallible */ true)` with explicit `NULL` checks and `gdFree` cleanup;
  this removes the last non-fallible multiplications-based allocation in the
  WBMP reader/writer and matches upstream failure semantics.

### 4.3 Files present in the reference tarball but not built/shipped here

`ext/imap`, `ext/intl`, and OPcache JIT source files (`zend_jit_*.dasc`,
`zend_jit_disasm.c`) referenced by the sweep are not part of this minimal
tarball; their upstream changes are contained in the reference patch and should
be ported if those extensions are enabled. No change was required for files
that already implement the equivalent behavior under local 8.6 naming
(e.g. `gdMalloc → femalloc(...,true)`, `zend_string_fextend` vs. `frealloc`,
refactored mbstring case-filter table).

---

## 5. Build and verification

### 5.1 Build environment

- Toolchain: `gcc`, GNU `make`, `autoconf 2.71`; NTS builds for CLI and CGI.
- Primary configure (minimal, fast verification):

  ```
  ./buildconf --force
  ./configure --disable-all --enable-cli --enable-cgi --disable-phpdbg --disable-opcache
  make -j2
  ```

- Coverage configure (adds the surfaces touched by the patch — multipart POST,
  session upload progress, zlib/filter streams):

  ```
  ./configure --disable-all --enable-cli --enable-cgi --disable-phpdbg \
      --enable-session --enable-filter --with-zlib
  make -j2
  ```

- Result: `Build complete.`; `sapi/cli/php` → `PHP 8.6.0 (cli) (NTS)`,
  `Zend Engine v4.6.0`, OPcache `v8.6.0`; `sapi/cgi/php-cgi` linked as well.

### 5.2 Regression tests

Machine-readable logs are saved alongside this report in `build-evidence/`:

- `oom-zend-tests.log` — all shipped `Zend/tests/oom_*.phpt`:
  **63 tests — 60 passed, 0 failed, 3 skipped** (skipped tests need the
  optional `zend_test` extension). Covers soft/hard limits, delayed OOM at
  shutdown, JSON decode OOM, debug-backtrace OOM, `SplFixedArray` OOM,
  range/array OOM.
- `oom-ext-tests.log` — OOM-named tests in PCRE / standard / filter / SPL:
  **36 tests — 28 passed, 0 failed, 8 skipped** (skipped tests require
  optional extensions absent from this build).
- `zend-full-suite.log` — full `Zend/tests` sweep on the CGI-enabled build:
  **5723 tests — 5543 passed, 0 failed, 179 skipped** (optional `zend_test`
  extension), 1 pre-existing expected failure.
- `oom-rfc1867-tests.log` — multipart parser + session upload-progress tests
  (`tests/basic/oom_rfc1867_*.phpt`) executed against the CGI binary built
  with `session`/`filter`/`zlib`: **13 tests — 12 passed, 0 failed, 1 skipped**
  (the skip requires `mbstring`, which is not built here). This batch directly
  exercises the CVE-2026-109618 request path: huge field names, header
  counts/continuation lines, thousands of form variables and file parts, and
  the session upload-progress handler.
- `tests-basic-cgi.log` — full `tests/basic` suite on the CGI-enabled build:
  **140 tests — 128 passed, 0 failed, 12 skipped** (Windows-only cases and
  optional extensions such as `mbstring`).
- Build log: `build-cgi-session-zlib.log` ends with `Build complete.` and
  contains zero compiler errors.

### 5.3 Behavioral smoke checks (built CLI binary)

- `build-evidence/smoke-oom-catch.log` — soft `memory_limit` exhaustion
  produces a clean fatal error with stack trace and normal termination
  (`exit=255`), not a signal/segfault; no partially destructed state survives.
- `build-evidence/smoke-backtrace-reuse.log` — after a thrown/caught exception
  that populates the fatal-error backtrace slot, subsequent allocations and
  request teardown complete without UAF/leak (`caught boom / reuse ok`,
  `exit=0`).

---

## 6. Deployment h
