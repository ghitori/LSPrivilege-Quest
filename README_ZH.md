# LSPrivilege-Quest

[English](README.md)

LSPrivilege-Quest 是一款面向 Quest 3 / Quest 3S（未经测试）的内核临时提权工具，用于获取临时 root 并交接给 KernelSU。内核相关配置在运行时从 HOCON 配置加载。

## 漏洞后端

| 后端 | 漏洞 | 匹配方式 | 说明 |
|---|---|---|---|
| `dirty_frag` | CVE-2026-43284 | `kernel_version = "5.10.240"` | Dirty Frag 提权链；不需要 Shizuku。 |
| `cve_2026_143466` | CVE-2026-143466 | `build_id` + `uname_exact` | UAR 提权链；需要 Shizuku（shell UID）访问 tracefs。 |

## 使用方式

1. 安装 [KernelSU](https://github.com/tiann/KernelSU)（目前仅支持 KernelSU）。
2. 安装并打开 LSPrivilege-Quest。
3. 选择利用方案（或保持自动），点击 **执行**。

若当前开机周期内 KernelSU 已获得 root，应用会显示 root 状态并跳过提权。

## 构建

需要 Android NDK、Rust、Gradle 和 Python 3。构建时会自动下载 `ksud`。

```sh
python3 build.py apk --release
python3 build.py test --native --dataflow --kotlin
python3 build.py profiles
```

内核配置位于 `app/src/main/assets/kernel_profiles/`。开发细节见[交接说明](docs/development/HANDOVER.md)和[原生核心说明](userspace/core/README.md)。

## 致谢与许可

- [`kernel/`](kernel/README.md) 采用 [GPL-2.0-only](kernel/LICENSE)。
- 其余部分采用 [GPL-3.0-or-later](LICENSE)。
- 本项目基于 [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege) 修改。
- KernelSU 集成依赖 [tiann/KernelSU](https://github.com/tiann/KernelSU)。
- Dirty Frag（CVE-2026-43284）基于 [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot)。
- UAR（CVE-2026-143466）基于 [RebirthRoot](https://github.com/xplicit-dev/RebirthRoot)。
