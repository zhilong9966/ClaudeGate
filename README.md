# PureGate 净启 给这些又爱又狠的IDE一个安全的使用环境

> 原名 PureGate
> <img width="1386" height="1050" alt="image" src="https://github.com/user-attachments/assets/ca96b203-c3da-4e8a-a05b-cfe688a7f91d" />


AI 桌面应用安全启动器（Windows / macOS）。支持 **Claude**、**Codex**、**Antigravity**，每个应用一个独立标签页。

- **启动前检测**：应用出口 IP、信任分、住宅/机房、VPN/代理/Tor/滥用、可用性、服务状态、DNS 泄露、UDP(WebRTC) 泄露、时区语言一致性、自定义站点出口/入口。
- **硬性条件可配置**：每个应用独立设置，全部硬性条件通过后才出现「启动」按钮。
- **一键关闭**：按进程树结束应用及其拉起的所有子进程，多轮扫描确认无残留。
- **运行期守护**：应用运行时定时复检出口 IP，VPN 掉线或线路切换立即结束该应用。
- **不碰账号**：检测使用独立 HTTP 客户端，无 Cookie、不登录、不调用任何 AI 服务的接口。
- **支持中心**：商务联系、企业级网络优化方案、企业授权申请。

架构详见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

## 授权

**个人免费使用；企业、机构及任何商业用途需取得书面授权。** 详见 [LICENSE](LICENSE)。

商务合作 / 企业授权 / 企业级网络优化方案：**zhilongfeng66@gmail.com**

## 下载与安装

- **Windows**：使用发布的 `PureGate_x.y.z_x64-setup.exe` 安装包。
- **macOS**：官方不提供安装包，请按下面步骤在自己的 Mac 上打包（约 10 分钟，只需做一次）。

### macOS 自行打包

1. **安装 Xcode 命令行工具**（已装过会提示已安装，可跳过）：

   ```bash
   xcode-select --install
   ```

2. **安装 Node.js 20 或更新版本**：到 <https://nodejs.org> 下载 LTS 安装包，或用 Homebrew：`brew install node`。

3. **安装 Rust**，装完后关掉并重新打开终端：

   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```

4. **下载源码并打包**：

   ```bash
   git clone https://github.com/zhilong9966/ClaudeGate.git
   cd ClaudeGate
   npm install
   npm run tauri build
   ```

   首次编译要下载依赖，需要几分钟。如果网络慢，先在终端里设置代理，例如 `export https_proxy=http://127.0.0.1:7890`。

5. **安装**：打包结果在 `src-tauri/target/release/bundle/` 下。
   - `dmg/PureGate_x.y.z_*.dmg`：双击打开，把 PureGate 拖进「应用程序」。
   - 或直接把 `macos/PureGate.app` 拷到「应用程序」。

   自己机器上编出来的应用可以直接打开，不会被系统拦截。如果仍提示「无法验证开发者」，到「系统设置 → 隐私与安全性」里点「仍要打开」。

**更新到新版本**：在源码目录里执行下面的命令，然后重新安装：

```bash
git pull
npm install
npm run tauri build
```

**macOS 版的差异**：「防火墙断网保护」目前只支持 Windows，macOS 上这一项不生效。其余检测、启动、一键关闭和运行期守护与 Windows 相同。

## 开发

需要 Node 20+、Rust stable。

```bash
npm install
npm run tauri dev       # 开发运行
npm run tauri build     # 打包（Windows: NSIS 安装包 + exe；macOS: .app/.dmg）
```

macOS 包需要在 Mac 上构建（步骤见上文「macOS 自行打包」）。官方只发布 Windows 安装包。

检测管线的只读联网测试（不会启动/结束任何进程）：

```bash
cd src-tauri && cargo test --lib -- --ignored --nocapture
```
