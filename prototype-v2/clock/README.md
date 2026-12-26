# SECRET-IVY-002 — checked local host time, separate lab clock

**Assignment:** SECRET-IVY-002, architecture main `155ee5918dcbaf4841bb578e743608e113a7e09a`; reviewed implementation base PR1 `eefb4d84dab8d7547663de519887cadc917b8cfa`. This is an additive package for the isolated prototype; it changes no original PR1 file. Package `secret_clock`, namespace `secret.clock`, Blood 0.0.22. Native Linux host only for actual runtime observations, without networking, external time servers, credentials or funds.

## Boundary

Linux `clock_gettime(CLOCK_REALTIME)` is the wall timestamp, sampled between two `CLOCK_BOOTTIME` observations (which include suspended time). `posix_clock.c` is a thin libc ABI bridge, not a separate timing protocol or application implementation. It reads the local kernel boot UUID from a fixed read-only procfs path, validates exact UUID formatting, checked integer conversion and buffer size, and never adjusts clocks or accepts a caller-supplied host time. Blood performs all shape, bounds, same-boot, skew, rollback, serialization and expiry checks. The private persisted tag is SHA-256 of a fixed domain and the raw boot ID; this is a boot discriminator, not an authentication secret. Never export the raw boot UUID, the tag, anchor bytes or per-host times in public reports or network payloads.

References (maintainer documentation):
- [Linux clock_gettime(3)](https://man7.org/linux/man-pages/man3/clock_gettime.3.html) — CLOCK_REALTIME can jump or be adjusted; CLOCK_BOOTTIME is suspend-aware.
- [Linux kernel random sysctls](https://docs.kernel.org/admin-guide/sysctl/kernel.html#random) — kernel boot UUID is stable for the boot.

A trusted local process/OS and trustworthy persisted state are assumptions, not outputs. There is no cryptographically authenticated absolute time, hardware attestation, malicious administrator/VM snapshot defense, or key custody in this package. The native FFI service is privileged host ABI infrastructure; use only the checked Blood path for application decisions. Blood 0.0.22 is pre-alpha. VM native provider invocation is explicitly refused; no fake clock fallback. Non-Linux provider is not implemented.

## Public integration API

| Native runtime (opaque) | Deterministic lab (opaque, never runtime) |
|---|---|
| `read_runtime()->Result<RuntimeNow,ClockError> needs{ClockSource}` | `lab_now(seconds:u64)->Result<LabNow,ClockError>` |
| `runtime_seconds(now)->u64` (observation only) | `lab_seconds(now)->u64` |
| `start_runtime(now)->RuntimeAnchor` (fresh initialization only) | `start_lab(now)->LabAnchor` |
| `advance_runtime(now,prior)->Result<RuntimeTick,ClockError>` | `advance_lab(now,prior)->Result<LabTick,ClockError>` |
| `runtime_tick_anchor(tick)->RuntimeAnchor` | `lab_tick_anchor(tick)->LabAnchor` |
| `runtime_tick_seconds(tick)->u64` | `lab_tick_seconds(tick)->u64` |
| `runtime_anchor_bytes(anchor)->Vec<u8>` | `lab_anchor_bytes(anchor)->Vec<u8>` |
| `parse_runtime_anchor(raw:[u8])->Result<RuntimeAnchor,ClockError>` | `parse_lab_anchor(raw:[u8])->Result<LabAnchor,ClockError>` |
| `check_expiry_runtime(tick,expiry)->Result<(),ClockError>` | `check_expiry_lab(tick,expiry)->Result<(),ClockError>` |
| `check_issued_runtime(tick,issued,expiry)->Result<(),ClockError>` | `check_issued_lab(tick,issued,expiry)->Result<(),ClockError>` |

Add workspace member and dependent package only with `Dep{name:"secret_clock",allow_ffi:true}`. Native caller uses `provide {secret.clock.ClockSource}`. Opaque structs have private fields, no public synthetic runtime constructor. An external package can use both legitimate public consumers but cannot construct RuntimeTick, call the private wire decoder, use a raw sample or parsed anchor as a RuntimeTick, or pass LabTick to runtime expiry.

**Runtime orchestration:** initialization only on a genuinely nonexistent, guarded role journal. Store `start_runtime(read_runtime()?)` anchor as part of its creation; no checked tick is minted at creation. For every runtime event, under the same exclusive durable-operation guard: parse the actual prior record; sample again; advance; immediately use the checked tick for authorization and expiry; persist `runtime_tick_anchor(tick)` with the corresponding state transition before acknowledging. Do not cache a tick for future decisions, reinitialize a preexisting journal, accept caller timestamps, weaken errors, or expose a lab clock as runtime. The tick represents one checked observation, not an indefinitely fresh guarantee. This package does not enforce exclusive journal access or atomic writes; the coordinated journal/runtime layer must do those. Parsed anchor bytes alone are not authenticated and do not grant authority, and rollback of valid old local state by a privileged attacker remains outside this lab.

### Exact local anchor format

- Runtime `SECRTM02`: 88 bytes = ASCII magic8, boot tag32, immutable origin sample24, latest sample24. Each sample is 3 little-endian u64: wall ns, BOOTTIME-before ns, BOOTTIME-after ns.
- Lab `SECLAB02`: 16 bytes = ASCII magic8, deterministic last second u64 LE.
- All parsing is exact length/version and validates bounded samples plus the origin→last relationship. There is no compatibility or conversion between modes.

### Policy

- Wall seconds: 2020-01-01 inclusive through 2100-01-01 exclusive; lab values 1 through the same exclusive max. Integer arithmetic checked by bounded inputs.
- Each realtime observation must fit within a BOOTTIME bracket ≤100ms; larger scheduling delays refuse.
- Boot change, backward observed wall time (including one ns), non-advancing/overlapping BOOTTIME observations and invalid persisted scope refuse. Actual host reboot has not been triggered in testing; modeled different boot tags exercise the refusal.
- For a new sample after a prior sample, expected wall delta is bracketed by BOOTTIME deltas, with fixed 2 seconds of maximum slack. Enforce both previous observation and immutable initialization reference, so repeated tolerated changes cannot accumulate unlimited skew. Legitimate NTP steps, leap correction, time namespace change or OS administrative changes may trigger refusal, and a reboot requires separately designed human-reviewed recovery. No automatic re-anchor or override.
- Expiry uses whole seconds, exclusive (`now >= expiry` rejects), bound to at most 86,400 seconds remaining; known local issuance must not be in the future and `expiry - issued <= 86,400`. The PR1 envelope does not authenticate an issuance timestamp; receiver expiry checks therefore bound the **remaining** window, not the unverifiable original lifetime. Replay protection and lifecycle remain separate.

## Reproduce

From this package directory, use pinned Blood 0.0.22 and compatible Linux Clang/C compiler:

```
blood check .
blood lint .
BLOOD_NO_VERDICT_CACHE=1 blood test --engine vm -k model
BLOOD_NO_VERDICT_CACHE=1 blood test --engine vm -k lab
BLOOD_NO_VERDICT_CACHE=1 blood test --engine vm -k native-host  # explicit host-effect refusal
BLOOD_NO_VERDICT_CACHE=1 blood test --engine native
python3 verify_boundary.py
```

Actual: eleven deterministic model/lab VM tests passed; twelve native tests passed (eleven same pure tests plus one actual repeated native host read/cold anchor/expiry test). Native OS adapter independently compiled with warnings as errors, 64 actual clock bracket/boot comparisons succeeded against Python's native clocks and the kernel UUID in memory, six invalid C ABI requests refused, two public cross-package consumers compiled, six authority/type boundary violations refused. No host time or boot tag is recorded in the receipt. Pure private-model samples provably are not externally constructible runtime evidence. No real clock adjustment, reboot, remote service, credentials, funds, or production acceptance claim.
