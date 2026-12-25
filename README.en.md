# ClearSpace

**A 100% offline, zero-telemetry, open-source cross-platform disk cleaner** for **Windows and macOS**, built with **Rust + Tauri 2 + React/TypeScript**.

> [中文文档](./README.md) · [Roadmap](./ROADMAP.md) · [Architecture](./docs/ARCHITECTURE.md) · [Safety Model](./docs/SAFETY_MODEL.md) · [UX Flow](./docs/UX_FLOW.md)

## Why ClearSpace

- **Fast & Lightweight**: Native multi-threaded Rust engine with ~6–12 MB OS-WebView installers via Tauri 2.
- **Safety-First Kernel**: 5-layer protection (portable path tokens, root & child symlink/junction ban, unoverrideable denylist, 200-file content-aware sampling guard, and Recycle Bin/Trash + backup undo journal).
- **Zero-Hunting Guided UX**: One click to clean zero-risk junk; tiny low-confidence noise stays hidden; only high-impact items pop up clear Decision Cards explaining path, size, impact, warnings, and reversibility.
- **Trustworthy by Design**: Zero network requests, transparent JSON rules under `rules/`, and dual-OS GitHub Actions CI builds with SHA-256 checksums.

## Getting Started (Development)

Prerequisites:
- Windows: Visual Studio 2022 (MSVC C++ build tools)
- Node.js 20+
- Rust: `winget install Rustlang.Rustup` (then run `cargo test --workspace`)

## License

[MIT License](./LICENSE)
