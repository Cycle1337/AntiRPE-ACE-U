# AntiRPE-ACE-U

[![Build LKM Matrix (5.10 - 6.18)](https://github.com/Cycle1337/AntiRPE-ACE-U/actions/workflows/build-lkm.yml/badge.svg)](https://github.com/Cycle1337/AntiRPE-ACE-U/actions/workflows/build-lkm.yml)

**Stealth, deception-based defensive LKM for Android GKI 5.10 – 6.18 (ARM64).**

[中文文档](README.md)

`AntiRPE-ACE-U` mitigates aggressive userspace probing, DRM framebuffer theft, graphics daemon memory patching, `/proc/pmicwd` (ktool) abuse, raw block-device remounting (`mountdata`), and APatch/KernelSU SuperCall oracle checks while keeping exposed interfaces apparently intact to untrusted callers.

## Key Capabilities

- **DRM Framebuffer Theft Cloaking (`drm_guard`)**: Intercepts `pidfd_getfd` targeting `surfaceflinger` / Qualcomm `composer-service` and installs a shadowed `struct file` backed by the authentic `/dev/dri/card*` dentry (matching `readlink`, `fstat`, `st_rdev`, `st_ino`, and `kcmp(KCMP_FILE)`). `GETFB`/`GETFB2` retain plausible geometry while `MAP_DUMB`, `mmap`, and `PRIME_HANDLE_TO_FD` serve a non-zero neutral gradient decoy frame with per-frame dither entropy.
- **CoW Shadow Memory Sink (`mem_guard`)**: Absorbs `process_vm_writev`, `/proc/<pid>/mem` writes, and `ptrace(PTRACE_POKETEXT/POKEDATA)` targeting protected graphics daemons into a bounded per-`(caller_tgid, target_tgid)` 4KB-chunk LRU cache. Read-backs from the same caller overlay the written bytes while target process memory remains untouched.
- **LPE / Raw Memory / Module Guard (`lpe_guard`)**: Neutralizes `/proc/pmicwd` writes/ioctls (optional opt-in honeypot via `pmicwd_honeypot=1`), scrubs `/dev/mem`, `/dev/kmem`, and ELF64-aware `/proc/kcore` with constant-work masked routines (restoring original `sys_call_table` pointers and zeroing module/configured physical pages), and rejects untrusted `init_module`/`finit_module` with `-ENOEXEC`.
- **`mountdata` Mitigation (`mount_guard`)**: Intercepts `mount`/`move_mount` of raw block devices into app-private directories. Default mode (`2`) performs a read-only bind-mount of the corresponding sanitized Android mountpoint (preserving `ext4`/`f2fs` filesystem identity), falling back to `-EBUSY`.
- **SuperCall Cloaking (`supercall_guard`)**: Routes untrusted APatch SuperKey (`__NR_truncate` / 45) and `prctl` magic probes down the real stock kernel slow path so errno and VFS/LSM latency match an unmodified kernel.
- **KernelSU-Parity Stealth & Module Blacklist (`stealth`, `block_modules`)**: Release builds default to `stealth=1`, removing `/sys/module/<name>` via `kobject_del(&THIS_MODULE->mkobj.kobj)` (matching KernelSU) and wiping `THIS_MODULE->args` plus raw config strings in place. `stealth=2` adds a `stop_machine()`-synchronized `list_del_init(&THIS_MODULE->list)`. `block_modules` merges comma-separated names into the kernel's native `module_blacklist` using release-publish + `kick_all_cpus_sync()`.
- **Anti-Side-Channel Design (`sc_guard`)**: Zero persistent kprobes, zero inline `.text` hooks, per-`struct file` cloned `f_op` (global `.rodata` fops untouched), silent production builds, redacted `/proc/modules`, `/proc/kallsyms`, `kprobes/list`, `/dev/kmsg`, `syslog(2)`, and `mountinfo`, plus optional boot-state normalization in `/proc/cmdline` and `/proc/bootconfig`.

## Build Matrix (GitHub Actions + Ylarod DDK)

Builds across `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18-kg5`, and `android17-6.18-kg6` using `ghcr.io/ylarod/ddk-min`, validated by `kernel/tools/check_symbol.c`.

## Limitations

No EL1 LKM can unconditionally isolate itself against a kernel 0-day/n-day that achieves arbitrary direct memory read/write bypassing VFS and syscall boundaries prior to mitigation. This module hardens reachable syscall/VFS/DRM/proc interfaces and reduces side-channel observability.

## License

GPL-2.0-only. See [LICENSE](LICENSE).
