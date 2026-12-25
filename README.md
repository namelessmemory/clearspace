# ClearSpace

**100% 离线、零联网、零遥测的开源跨平台磁盘清理软件**（Windows + macOS，技术栈：**Rust + Tauri 2 + React/TypeScript**）。

> [English README](./README.en.md) · [开发路线图](./ROADMAP.md) · [架构设计](./docs/ARCHITECTURE.md) · [五层安全模型](./docs/SAFETY_MODEL.md) · [交互流程](./docs/UX_FLOW.md)

## 设计目标

- **更快**：Rust 原生多线程并发扫描，安装包仅约 6–12 MB，零运行库依赖。
- **更安全**：五层防误删内核（抽象令牌、根与子路径双重禁穿透软链/联接、硬编码禁删表、200 文件内容感知采样守卫、回收站/废纸篓 + `.reg`/`.xml` 撤销账本）。
- **更省心**：打开软件只需点一次 **「✨ 智能一键清理」**——零风险缓存汇总直清，蚊子肉小项自动隐藏，只对真正有影响的大项弹窗卡片讲清后果与可撤销性。
- **更值得信赖**：完全离线开源、规则库全透明 JSON、GitHub Actions 双端自动构建并附 `SHA256SUMS.txt`。

## 快速上手（开发态）

前置工具：
- Visual Studio 2022（含 MSVC C++ 构建工具）
- Node.js 20+
- Rust 工具链：`winget install Rustlang.Rustup`（安装后重开终端即可执行 `cargo test --workspace`）

本项目的前期 PowerShell 验证原型保留在 `namelessmemory/win-disk-cleaner`（已通过 235 项测试）。

## 开源协议

[MIT License](./LICENSE)
