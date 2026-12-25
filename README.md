# ClearSpace

**100% 离线、零联网、零遥测的开源跨平台磁盘清理软件**（Windows + macOS，技术栈：**Rust + Tauri 2 + React/TypeScript**）。

> [English README](./README.en.md) · [更新日志](./CHANGELOG.md) · [开发路线图](./ROADMAP.md) · [架构设计](./docs/ARCHITECTURE.md) · [五层安全模型](./docs/SAFETY_MODEL.md) · [交互流程](./docs/UX_FLOW.md) · [M4 实机验收](./docs/QA_CHECKLIST.md)

## 核心特性亮点

- **125 ms 级极速扫描**：Rust 原生多线程 work-stealing 并行引擎，Windows 实机 Release 基准测试快速智能扫描仅 **125 ms**（全量含残留扫描 **286 ms**）。
- **33 MB 超低内存**：峰值工作集内存仅 **32.9 MB**，基于系统 WebView 的轻量桌面应用，零外部运行库依赖。
- **五层独立安全防线**：
  1. 抽象路径令牌（运行时按目标账户动态解析，绝不硬编码盘符或用户名）；
  2. 根与子路径双重禁穿透符号链接 / NTFS Junction / 重解析点；
  3. 硬编码内核禁删表（系统目录、微信 / `xwechat_files`、QQ、Telegram、WhatsApp、钥匙串、浏览器凭证等不可被任何规则绕过）；
  4. 200 文件内容感知采样守卫（命中文档、媒体、压缩包、数据库、密钥、虚拟机磁盘或游戏存档时自动降级为红色警示卡）；
  5. 回收站 / 废纸篓 + `.reg` / `.xml` 备份撤销账本（残留失败即跳过，绝不静默永久删除）。
- **100% 离线 · 零遥测**：二进制不包含任何网络请求库、埋点分析、崩溃上报或远程更新检查；内置严格离线 CSP 与最小权限策略，全部 JSON 规则库公开可审计。
- **零干扰向导式体验**：打开只需点击 **「一键智能清理」**——零风险缓存汇总直清，低价值噪音自动隐藏，仅对高价值或存在风险的项目弹出简洁决策卡片讲清路径、大小、影响与可撤销性；支持 Dry-Run 模拟预览与撤销中心一键还原。

## 下载与使用（GitHub Releases）

前往本仓库 [GitHub Releases](https://github.com/namelessmemory/clearspace/releases) 下载对应平台产物（当前最新版本 **`v1.0.0`**）：

| 平台 | 文件名 | 说明 |
| :--- | :--- | :--- |
| Windows x64（便携版） | `ClearSpace-v1.0.0-windows-x64-portable.zip` | 解压即用，内含免安装 `ClearSpace.exe`、`LICENSE` 与 `README-PORTABLE.txt` |
| Windows x64（安装包） | `ClearSpace-v1.0.0-windows-x64-setup.exe` | 可选 NSIS 安装程序 |
| macOS（通用镜像） | `ClearSpace-v1.0.0-macos-universal.dmg` | 同时支持 Apple Silicon（`arm64`）与 Intel（`x86_64`） |
| 校验清单 | `SHA256SUMS.txt` | 全部发布产物的 SHA-256 校验值 |

### 快速使用步骤

1. **Windows**：
   - 下载并解压 `ClearSpace-v1.0.0-windows-x64-portable.zip`（或运行 `setup.exe` 安装）；
   - 双击 `ClearSpace.exe` 启动，点击 **「一键智能清理」**；
   - 如需清理系统级项目（WinSxS、Windows Update 等），点击页面横幅中的 **「以管理员身份重启」**。
2. **macOS**：
   - 打开 `ClearSpace-v1.0.0-macos-universal.dmg`，将 `ClearSpace.app` 拖入「应用程序（Applications）」；
   - 如需扫描受保护缓存（如 Safari），在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中勾选 ClearSpace 并重启。

### 未商业签名首次运行说明

为了保持 100% 开源透明，当前 `v1.0.0` 尚未购买商业代码签名证书（Windows Authenticode / Apple Developer ID）。请在**核对 `SHA256SUMS.txt` 无误后**按如下方式放行：

- **Windows SmartScreen**：
  双击时若出现「Windows 已保护你的电脑」，点击 **「更多信息 → 仍要运行」**。
- **macOS Gatekeeper**：
  若提示「无法验证开发者」或「已损坏，无法打开」，请先将应用拖入 `/Applications`，再在终端执行：
  ```bash
  xattr -d com.apple.quarantine /Applications/ClearSpace.app
  # 如果嵌套组件仍触发隔离提示，可改用递归清除：
  xattr -dr com.apple.quarantine /Applications/ClearSpace.app
  ```

### SHA-256 完整性校验

请将下载的文件与 `SHA256SUMS.txt` 中的哈希值逐位比对：

- **Windows（PowerShell）**：
  ```powershell
  Get-FileHash .\ClearSpace-v1.0.0-windows-x64-portable.zip -Algorithm SHA256
  ```
- **macOS（终端）**：
  ```bash
  shasum -a 256 ClearSpace-v1.0.0-macos-universal.dmg
  ```

## 本地构建与开发

前置工具：
- Windows：Visual Studio 2022（含 MSVC C++ 构建工具）
- macOS：Xcode Command Line Tools
- Node.js 22+
- Rust 工具链（`stable`）

常用命令：

```bash
npm ci
npm run validate            # 校验 JSON 规则、i18n 键一致性与版本号一致性
npm run build               # 构建前端（TypeScript + Vite）
cargo test --workspace      # 运行全工作区单元测试
npx tauri build             # 打包当前平台 Release 版本
```

本项目的前期 PowerShell 验证原型保留在 `namelessmemory/win-disk-cleaner`（已通过 235 项测试）。

## 开源协议

[MIT License](./LICENSE)
