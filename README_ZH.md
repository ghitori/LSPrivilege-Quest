# LSPrivilege

[English](README.md)

LSPrivilege 是一款面向 Android 的模块化内核临时提权工具，用于在支持的内核上获取临时 root 并交接给 KernelSU、APatch 等 root 管理器。所有与内核相关的地址、偏移、slab 几何、trace 事件 ID、XFRM 参数和重试/触发时序都在运行时从 HOCON 配置解析为 PRIV1 v2 二进制段加载，原生程序中不包含编译期目标地址。

## Issue 维护规则

- **不接受单独的设备支持请求。** 请求新增设备、内核或配置，询问支持时间线，或使用当前漏洞已修复的内核的问题可能直接关闭为 not planned。
- 设备失败报告需要提供目标内核，以及从该设备 OTA/镜像解析出的配置。请附设备型号、系统版本、完整 `uname -r`、解析结果和相关失败日志。
- 提交前请搜索 [open/closed issues](https://github.com/LSPosed/LSPrivilege/issues?q=is%3Aissue)。

## 漏洞后端

| 后端 | 漏洞 | 匹配方式 | 说明 |
|---|---|---|---|
| `dirty_frag` | CVE-2026-43284 | `kernel_version = "5.10.240"` 匹配；exploit 本体按内核版本系列匹配 | 篡改 page cache，触发厂商模块加载，再通过与内核大版本号绑定的内置 `ksud late-load --kmi <kmi>` 交接。需要由 App UID 创建 XFRM ESP-in-UDP transform。 |
| `cve_2026_143466` | CVE-2026-143466 | `uname_exact`，id 含完整 hash；exploit 本体按内核版本系列匹配 | 基于 tracefs 与 socket 回收的 UAR 链；需要 shell UID（uid 2000）的 tracefs 访问权限（Shizuku 或等价 shell 会话），并在取得 root 后使用与方案/内核大版本号绑定的 `ksud` 完成 handoff。 |

两个后端分别在独立的 PRIV1 v2 route 段携带完整内核配置（`route.dirty_frag`、`route.cve_2026_143466`）。内置资源按“方案 + 内核大版本号”绑定，例如 `assets/dirty_frag/5.10/`、`assets/uar143466/5.10/`，同一 5.10 内核共用同一套模块与 `ksud`。当前 Dirty Frag 配置使用 `match { kernel_version = "5.10.240" }`，因此同一内核号但 `-g...` 后缀不同也能匹配；UAR 配置使用严格的 `match { uname_exact = "5.10.240-g55be3759aea4" }`，且 id/文件名包含完整 hash（`uar143466-quest3-5.10.240-g55be3759aea4`），因为其偏移参数与具体构建绑定。exploit 本体资源（`ksud`、`dirty_frag.ko`、`root_payload` 等）按内核版本系列（如 `5.10`）放在 `assets/<方案>/<版本>/` 下选择。

## 使用方式

1. 安装 root 管理器 APK，例如 [KernelSU](https://github.com/tiann/KernelSU)、[SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra)、[BakaSU/ReSukiSU](https://github.com/Baka-SU/BakaSU)、[KowSU](https://github.com/KOWX712/KernelSU) 或 [APatch](https://github.com/bmax121/APatch)。
2. 安装并打开 LSPrivilege APK。
3. 选择利用方案（或保持自动），点击 **执行**。

Dirty Frag 从 App UID 运行，不需要 Shizuku。CVE-2026-143466 需要具备 tracefs 访问权限的 shell UID 进程；请启用 Shizuku，通过 ADB 启动并在 LSPrivilege 状态卡片中授权。

## 添加内核配置

内置配置位于 `app/src/main/assets/kernel_profiles/`，并在 `index.conf` 注册。schema v2 策略声明 `pipeline`、`match`、`strategy` 以及后端专属的 `route.<token>` 配置，支持十六进制和十进制无符号 64 位值。

```sh
python3 build.py profiles     # 导出 HOCON -> PRIV1 .bin 到 build/kernel-profiles/
```

App 在 profile-core 中解析同一份 HOCON 并以 PRIV1 v2 传给原生进程。移植其他内核时请从该内核推导符号、偏移、slab 参数并新增配置，不要在原生漏洞代码中硬编码目标常量。

## 命令行工具

<details>
<summary>使用导出的配置运行原生程序</summary>

需要 Android NDK、`make`、Gradle 和 ADB。UAR 后端还需要把 `root_payload`、`ksud`、`ksu_kmi` 推入同一工作目录下的 `uar143466/`；Dirty Frag 建议直接通过 App 运行（由 App 创建 XFRM transform 并准备资源）。

```sh
python3 build.py userspace
python3 build.py profiles
adb push build/jniLibs/arm64-v8a/liblsprivilege.so /data/local/tmp/lsprivilege/liblsprivilege.so
adb push build/kernel-profiles/<id>.bin /data/local/tmp/profile.bin
adb shell chmod 755 /data/local/tmp/lsprivilege/liblsprivilege.so
adb shell 'cd /data/local/tmp/lsprivilege && LSPRIVILEGE_HOME=$PWD ./liblsprivilege.so --load-prebuilt-profile /data/local/tmp/profile.bin'
```

</details>

<details>
<summary>构建并运行 offset extractor</summary>

需要 Rust，支持 boot 镜像、完整 OTA ZIP 或 HTTP(S) URL。

```sh
python3 build.py extract
build/extract/release/lsprivilege-extract boot.img --xbl-config xbl_config.img --format conf --out profile.conf
```

</details>

## 参考

- [原生核心说明](userspace/core/README.md) 与 [添加组件](docs/development/adding-a-component.md)

## 致谢与许可

- [`kernel/`](kernel/README.md) 下文件采用 [GPL-2.0-only](kernel/LICENSE)。
- 其余仓库代码采用 [GPL-3.0-or-later](LICENSE)。
- Dirty Frag（CVE-2026-43284）基于 diabl0w/DFRoot；集成 `ksud` 来自 ghitori/quest3su_kernel_module；UAR 漏洞利用移植自 CVE-2026-143466 参考研究与 RebirthRoot。
