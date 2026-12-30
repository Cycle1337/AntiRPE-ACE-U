# AntiRPE-ACE-U

[![Build LKM Matrix (5.10 - 6.18)](https://github.com/Cycle1337/AntiRPE-ACE-U/actions/workflows/build-lkm.yml/badge.svg)](https://github.com/Cycle1337/AntiRPE-ACE-U/actions/workflows/build-lkm.yml)

**Android GKI 5.10 ~ 6.18 (ARM64) 隐蔽型内核防御与虚拟化欺骗模块（LKM）**

[English README](README_EN.md)

`AntiRPE-ACE-U` 面向高侵入性用户态探测、图形帧缓冲窃取与内核接口滥用行为，采用**欺骗式虚拟化（Deceptive Virtualization）**设计：目标接口在行为、返回码、`fstat`/`d_path` 元数据与时间开销上**保持与未修复环境一致**，但所有敏感数据读取、内存写入、分区重挂与探测原语均被透明重定向到隔离的影子层，避免暴露防御模块本身的存在。

---

## 总体架构

模块保持**零驻留 kprobe、零内核 `.text` 内联补丁、零全局 `.rodata` `file_operations` 篡改**，仅通过 `fixmap` 原子重定向少量 `sys_call_table` 槽位，并在打开文件后按单个 `struct file` 实例克隆替换 `f_op`：

```mermaid
flowchart TD
    U["用户态调用方"] --> SCT["sys_call_table 轻量分流 (零 .text 补丁)"]
    SCT --> C{"可信系统进程 / 白名单?"}
    C -- "是" --> REAL["原生内核路径 (零行为改变)"]
    C -- "否" --> SW["按威胁面透明路由"]

    SW --> DRM["pidfd_getfd / kcmp / DRM card* — 真实 dentry 影子 fd + 渐变诱饵帧缓冲"]
    SW --> MEM["process_vm_* / ptrace / /proc/pid/mem — CoW 影子写入层 (回读自洽)"]
    SW --> LPE["/proc/pmicwd / /dev/mem / /proc/kcore — 命令吸收 + 等开销掩码擦除"]
    SW --> MNT["mount / move_mount — 只读 bind 已净化挂载点 / -EBUSY"]
    SW --> SC["__NR_truncate(45) / prctl — 清零魔数并走原生慢路径 (同耗时)"]
    SW --> FLT["modules / kallsyms / kprobes / kmsg / cmdline — 单 file 克隆 f_op 脱敏"]

    INIT["module_init"] --> ST["KernelSU 同款隐藏模块 (stealth=1/2) — kobject_del + 参数清零 + 可选链表摘除 + module_blacklist"]
```

---

## 核心防御矩阵

| 威胁类别 | 覆盖行为 | 传统防御（易暴露） | AntiRPE-ACE-U 欺骗式防御 |
| --- | --- | --- | --- |
| **DRM 硬件帧缓冲窃取** | `kscreencap` / `screencapex` 从 `surfaceflinger` / 高通 `composer-service` 偷取 `/dev/dri/card0` fd 并读取硬件扫描输出 | 直接返回 `-EPERM`（立即暴露拦截） | 拦截 `pidfd_getfd` 后基于真实 `dentry` 创建独立影子 `struct file`（`/proc/self/fd/N`、`fstat`、`st_rdev`、`st_ino` 均真实有效），拦截 `kcmp(KCMP_FILE)` 保持一致性；`GETFB`/`GETFB2` 保留真实分辨率元数据但将 `MAP_DUMB`/`mmap`/`PRIME_HANDLE_TO_FD` 重定向至带自然亮度渐变与逐帧抖动的诱饵帧缓冲（非全黑零页） |
| **图形合成进程内存补丁** | 通过 `process_vm_writev`、`/proc/<pid>/mem`、`ptrace` 直接 patch `surfaceflinger` / `composer-service` | 返回 `-EPERM`/`-EIO` 或静默丢弃（回读校验立即失败） | 维护有界 LRU、按 `(caller_tgid, target_tgid)` 隔离的 **CoW 影子写入层**（固定 4KB 块，兼容 4K/16K/64K 页大小）：写入返回完整字节数但绝不触碰目标真实页，**同一调用者后续回读时自动叠加影子字节**，并通过 `ptrace` 拦截阻断寄存器劫持与单步注入 |
| **`/proc/pmicwd` / ktool 驱动接口** | 利用 `/proc/pmicwd` 执行内核/物理内存读写命令与驱动探测 | 删除节点或返回 `-EACCES` | 默认**不主动创建**不存在的 `/proc/pmicwd`（避免诱饵指纹）；若节点存在则按单 `struct file` 包装 `f_op`，放行可信系统进程的 1 字节看门狗状态命令，将可疑写操作与 `ioctl` 透明吸收并返回正常成功语义；可选 `pmicwd_honeypot=1` 显式启用仿真节点 |
| **物理/内核内存与模块加载** | `physread`/`kread`/`kdumptext` 读取 `/dev/mem`、`/dev/kmem`、`/proc/kcore`；非授权 `init_module`/`finit_module` | 拒绝打开或留下明显延迟差异 | 对 `/dev/mem`、`/dev/kmem` 写操作静默吸收；对 `/dev/mem`、`/dev/kmem`、`/proc/kcore`（含 ELF64 `PT_LOAD` 偏移→VA 映射解析）使用**等开销掩码擦除**，还原被挂接的 `sys_call_table` 原始槽位并擦除本模块自身页面与配置的物理页区间；非可信调用者的 `init_module`/`finit_module` 返回 `-ENOEXEC`（模拟 GKI 版本/格式不匹配） |
| **`mountdata` 原始分区重挂** | 将 `/dev/block/*`、`dm-*`、`loop*`、`sd*` 重新挂载到游戏私有目录绕过 VFS / KernelSU / SUSFS | 返回 `-EPERM` 或挂载 `tmpfs`（`statfs`/`mountinfo` 文件系统类型立即露馅） | 拦截 `mount` 与 `move_mount`，默认（`mountdata_mode=2`）对现有已净化挂载点（`/data`、`/vendor`、`/product`、`/system_ext`、`/`）执行**只读 bind-mount**，保持真实 `ext4`/`f2fs` 类型与 `s_magic` 不变；无匹配挂载点时退回 `-EBUSY`（符合 Linux 块设备互斥语义） |
| **APatch SuperKey / KSU 探测** | `ap <key>` 探测 `__NR_truncate`（ARM64 45 号调用）及 `prctl(0xDEADBEEF, ...)` | 快速返回 `-ENOENT`/`-EINVAL`（耗时仅百纳秒，易被时序侧信道识别） | 对非白名单调用者的特征探测请求清零扩展参数并**转发至内核真实 `sys_truncate` / `sys_prctl` 慢路径**，使错误码与真实 VFS/LSM 耗时与未修改内核完全一致 |
| **反探测与抗侧信道** | `klsmod`、`kprobes`、`kdmesg`、`kallsyms`、BL 解锁态检查 | 驻留 kprobe、内联 `.text` hook、控制台打印特征日志 | 零驻留 kprobe（`init` 中一次性探针获取 `kallsyms_lookup_name` 后立即注销）；零内核 `.text` 内联补丁（仅通过 `fixmap` 原子修改少量 `sys_call_table` 槽位，并对 `/proc/kcore`、`/dev/mem` 还原原始指针）；**绝不修改全局 `.rodata` 的 `file_operations`**，仅按单个 `struct file` 克隆替换 `f_op`；默认关闭所有内核日志输出；按行脱敏 `/proc/modules`、`/proc/kallsyms`、`/sys/kernel/debug/kprobes/list`、`/dev/kmsg`、`syslog(2)`、`mountinfo` 并可选伪装 `/proc/cmdline` 与 `/proc/bootconfig` 的 Bootloader 状态 |

---

## 抗侧信道与架构约束说明

1. **零内联 `.text` 修改**：不安装常驻 `kprobe`/`kretprobe` 或 `ftrace` 跳转桩，内核 `_stext.._etext` 保持与原生 GKI 一致，规避 `kdumptext` 与 `kprobes` 枚举检测。
2. **数据面与控制面分离**：`file_operations` 仅在打开后的堆上 `struct file` 实例上克隆替换，并保留真实 `file->f_path`、`file->f_inode` 与 `file->private_data`；通过 `openat`/`openat2` 之后的 inode/superblock/`d_path` 分类匹配，不受相对路径、符号链接与 bind-mount 别名绕过影响。
3. **自洽性验证**：
   - 阴影内存写入支持同一调用者回读一致；
   - 影子 DRM fd 同步拦截 `kcmp(KCMP_FILE)`；
   - 诱饵帧缓冲填充非零中性渐变与随机抖动像素，避免全零黑屏特征；
   - 内存擦除使用定步长掩码循环，缩小命中与未命中路径的时序差异。
4. **已知安全边界（诚实声明）**：
   - 若攻击者在模块加载前或通过未修补的 EL1 内核漏洞（例如全新 0day/n-day）**直接获得绕过 VFS 与系统调用层的任意内核物理/虚拟读写权限**，任何运行在同一 EL1 特权级的 LKM 都无法在理论上实现绝对隔离。本模块旨在封堵/虚拟化用户态探测面、`kscreencap`、`/proc/pmicwd`、`mountdata`、`SuperCall` 及常见提权辅助路径，并尽可能提高逆向与侧信道识别成本。
   - 对 `sys_call_table` 的修改通过 `/proc/kcore` 与 `/dev/mem` 读取器进行基线还原，但若外部组件拥有绕过 VFS 的独立物理页读取通道（例如硬件调试接口或未知内核漏洞），仍可能直接观测到槽位指针差异。

---

## 兼容性与 CI 构建（参考 KernelSU + Ylarod/DDK）

仓库使用 GitHub Actions + `ghcr.io/ylarod/ddk-min:<kmi>-<release>` 自动构建以下全部 9 个 Android GKI KMI 版本（ARM64），并在构建后使用 `kernel/tools/check_symbol.c` 校验所有未定义符号均存在于 `vmlinux` 且 `__versions` 段大小为 `0`：

- `android12-5.10`
- `android13-5.10`
- `android13-5.15`
- `android14-5.15`
- `android14-6.1`
- `android15-6.6`
- `android16-6.12`
- `android17-6.18-kg5`
- `android17-6.18-kg6`

关键内核版本适配点：
- `android12-5.10`：`__flush_dcache_area` 自动探测 + `NEED_OWN_STACKPROTECTOR` 兼容保护
- `6.1+`：Clang kCFI 与 `kallsyms_on_each_match_symbol`
- `6.3+`：`vm_flags_set()`
- `6.4+`：`struct module::mem[]` 与 `iter_iov()`
- `6.6+`：`kallsyms_on_each_symbol` 回调签名变更
- `6.13+`：字符串字面量形式 `MODULE_IMPORT_NS("...")` 与 `M=$(MDIR) MO=$(ODIR)` / `srcroot`

### 触发构建

1. 推送代码到 `main` 分支（改动 `kernel/**` 或 `.github/workflows/**`）即可自动触发矩阵构建；
2. 也可在 Actions 页面手动触发 `Build LKM Matrix (5.10 - 6.18)`，并可选开启 `debug_build` 或覆盖 `ddk_release`；
3. 推送 `v*` 标签将自动打包全部 `.ko` 与 `SHA256SUMS.txt` 并发布 Release。

### 本地 DDK 构建示例

```bash
ddk build --target android15-6.6 -- -C kernel CONFIG_ANTIRPE_ACE_U=m
```

---

## 加载参数

所有参数权限均设为 `0`（不在 `/sys/module/` 中暴露参数值，降低指纹风险）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `drm_guard` | `1` | 启用 DRM `card*` 影子 fd 与诱饵帧缓冲 |
| `mem_guard` | `1` | 启用图形合成进程 CoW 影子内存写入层 |
| `lpe_guard` | `1` | 启用 `/proc/pmicwd`、`/dev/mem`、`/proc/kcore` 与模块加载拦截 |
| `mount_guard` | `1` | 启用 `mountdata` 拦截 |
| `mountdata_mode` | `2` | `0`=仅审计，`1`=返回 `-EBUSY`，`2`=只读 bind 已净化挂载点 |
| `supercall_guard` | `1` | 启用 APatch SuperKey (`truncate`/45) 与 `prctl` 魔数伪装 |
| `sc_guard` | `1` | 启用 `modules`/`kallsyms`/`kprobes`/`kmsg`/`syslog` 抗侧信道过滤 |
| `spoof_bootstate` | `1` | 对非可信读取方在 `/proc/cmdline` 和 `/proc/bootconfig` 中报告锁定/green 状态 |
| `pmicwd_honeypot` | `0` | 若节点不存在，是否显式创建良性仿真 `/proc/pmicwd` |
| `protect_root_probes` | `1` | 对非白名单 UID 0 进程同样启用防探测过滤 |
| `min_app_uid` | `10000` | 判定为普通应用（非可信）的最小 UID |
| `stealth` | `1`（Debug 构建为 `0`） | `0`=对可信 root 可见（非可信调用者仍被过滤），`1`=与 KernelSU 一致的 `kobject_del(/sys/module/<name>)` + 原地清零模块参数（release 默认），`2`=深度隐藏（在 `1` 基础上通过 `stop_machine()` 摘除 `THIS_MODULE->list`，彻底隐身于 `/proc/modules`/`/proc/kallsyms`/`lsmod`，不可 `rmmod`） |
| `block_modules` | `""` | 与 KernelSU `module_blacklist` 一致，逗号分隔的模块名（下划线格式，如 `ktool_drv,foo_mod`），直接并入内核原生黑名单提前阻止加载 |
| `target_comms` | `""` | 逗号分隔的额外重点监控进程名片段 |
| `allow_comms` | `""` | 逗号分隔的受信任进程名片段（如管理器进程） |
| `protected_mods` | `""` | 逗号分隔的额外隐藏模块名 |
| `protected_keywords` | `""` | 逗号分隔的额外 `kmsg`/`syslog` 过滤关键词 |
| `protected_phys` | `""` | 物理页保护区间，格式 `0xSTART:0xEND,0xS2:0xE2` |

### 加载示例

```bash
# 默认模式（KernelSU 同款隐藏 /sys/module 并清零参数缓冲区）
insmod android15-6.6_antirpe_ace_u.ko

# 深度隐身模式（额外摘除 modules 链表，并并入内核原生 module_blacklist）
insmod android15-6.6_antirpe_ace_u.ko \
  stealth=2 \
  block_modules=example_ktool \
  mountdata_mode=2 \
  allow_comms=my_mgr \
  protected_mods=example_mod \
  protected_phys=0x80000000:0x80004000
```

---

## 目录结构

```text
AntiRPE-ACE-U/
├── .github/workflows/
│   ├── build-lkm.yml          # 9 个 Android GKI KMI 矩阵构建入口
│   ├── ddk-lkm.yml            # 基于 ghcr.io/ylarod/ddk-min 的复用编译流程
│   └── release.yml            # tag 触发 Release 打包与 SHA256SUMS 生成
└── kernel/
    ├── Kbuild / Makefile / Kconfig
    ├── tools/check_symbol.c   # 校验 vmlinux 未解析符号与 __versions == 0
    ├── include/               # 跨版本兼容层与各子系统接口定义
    └── src/
        ├── core.c             # init/exit、参数注册、A12-5.10 stackprotector 兼容
        ├── policy.c           # 目标分类、白名单、物理区间解析、诱饵帧生成
        ├── symbols.c          # 一次性 kprobe 引导与批量 kallsyms 解析
        ├── patch_arm64.c      # init_mm 页表遍历 + fixmap 原子写 .rodata
        ├── syscall_hook.c     # sys_call_table 挂接与基线还原表
        ├── fops_wrap.c        # 按单个 struct file 克隆替换 f_op
        ├── sidechannel.c      # 等开销掩码擦除、proc/kmsg/syslog 脱敏
        ├── drm_guard.c        # DRM card* 影子 fd、kcmp 一致性、诱饵 mmap
        ├── mem_guard.c        # CoW 影子写入层与 ptrace 注入阻断
        ├── lpe_guard.c        # /proc/pmicwd、/dev/mem、/proc/kcore、模块加载限制
        ├── mount_guard.c      # mountdata 净化 bind-mount / -EBUSY
        ├── supercall_guard.c  # APatch SuperKey 与 prctl 魔数慢路径伪装
        └── stealth.c          # KernelSU 同款隐藏模块与原生 module_blacklist 注入
```

---

## 验收自检清单

1. 先用 `stealth=0` 在测试机加载，确认显示输出正常、`rmmod antirpe_ace_u` 可干净卸载且无 `dmesg` 报错。
2. 验证非可信进程：
   - 对 `surfaceflinger` 的 `pidfd_getfd` 返回的 `/proc/self/fd/N` 仍指向真实 `/dev/dri/card*`，`mmap` 返回中性渐变诱饵帧；
   - 对 `surfaceflinger` 写入后同一进程回读结果一致，目标进程自身未受影响；
   - `syscall(45, "badkey", 0x1000, ...)` 返回 `-ENOENT` / `-EFAULT`，与原生内核语义一致；
   - `/proc/modules`、`/proc/kallsyms`、`/dev/kmsg` 不包含受保护模块名与关键词。
3. 切换默认 `stealth=1` 或 `stealth=2` 后确认 `/sys/module/antirpe_ace_u` 已消失（`stealth=2` 下 `/proc/modules` 亦不再列出）。

---

## 许可证

本项目采用 **GPL-2.0-only** 许可证发布，详见 [LICENSE](LICENSE)。仅用于授权研究、内核加固与兼容性测试环境。
