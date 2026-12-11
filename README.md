# AI Upload Monitor

<p>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Platform-Windows_11-lightgrey?style=flat-square" alt="Platform: Windows 11">
  <img src="https://img.shields.io/badge/Collector-ETW_%2B_WFP-orange?style=flat-square" alt="ETW + WFP">
  <img src="https://img.shields.io/badge/Content_Audit-mitmproxy-blueviolet?style=flat-square" alt="mitmproxy">
</p>

在 Windows 上观察 AI 工具进程树的出网活动、敏感文件读取关联和网络防护改动，并按工具选择是否启用内容审计。

- **元数据监测**通过 ETW 统计收发字节和目标候选，结合文件、进程与配置事件生成告警。文件时序关联只说明读后有发送，内容未经核对。
- **内容审计**通过专用回环代理核对支持环境变量代理和进程级 CA 的工具请求。本地网页和日报用于查看告警与采集健康。
- **默认只告警**。网页阻断需要管理员显式启用并人工确认，主会话须配置进程保护，使用中转时还应指定受保护域名。

## 📖 快速导航

- [架构、规则与实测边界](docs/ARCHITECTURE.md)
- [AI 接入与运行手册](docs/AI_SETUP.md)
- [配置模板](config/)
- [受控验收脚本](scripts/)
- [MIT 许可证](LICENSE)

## 🤖 把其他 AI 加入监测怎么配

### 方式一：把其他 AI 工具加进本工具的监测范围

1. **进程识别（`config/tools.local.json`）**：在 `tools` 数组里加一条，写清显示名和可执行文件名（共享 `node.exe` 的 CLI 补 `cmd_contains`，IDE 扩展宿主加 `"host_level": true`）：

```json
{ "tool": "Cursor（宿主）", "exe": ["Cursor.exe"], "host_level": true },
{ "tool": "Aider", "exe": ["aider.exe", "python.exe"], "cmd_contains": ["aider"] }
```

2. **目标名单（`config/targets.local.json`）**：把该 AI 正常的模型接口或自有中转域名加到对应分类（如 `vendor` / `approved_relay`），未登记的外部目标会触发未分类外发告警。
3. **可选内容审计**：如果该 AI 支持环境变量 `HTTPS_PROXY` 和进程级 CA，直接用 `py -3 rules/proxy_runner.py --workspace D:\work\repo --tool "Aider" --ca all -- aider` 启动；不认环境变量 CA 的工具自动退回 ETW 元数据层监测。

### 方式二：让新 AI 会话帮你完成本机配置

把下面这段发给 Claude Code、Codex、Antigravity 或 Cursor 的新会话。

```text
请在当前 ai-upload-monitor 仓库按 README.md 和 docs/AI_SETUP.md，
为我使用的 AI 工具配置本机监测。先核对 Windows、.NET SDK 和 Python，
识别工具的实际可执行文件及进程树，复制模板到忽略跟踪的本地配置，
并完成 Release 构建。用普通权限启动规则端与本机网页，
把需要我在管理员终端执行的采集命令单独列出。
如果我明确授权内容审计，请先用独立的待测实例和合成请求验证代理及 CA，
兼容时通过 proxy_runner.py 启动，不兼容时退回元数据监测。
保持只告警，保护现有主会话。安装依赖、改系统代理或证书库、
启用阻断、发起外网请求和提交配置都须先得到我的授权。
```

### 手动接入

以下 PowerShell 命令从仓库根目录运行。使用 Windows 11、.NET 10 SDK 和 Python 3.11+。

**1. 构建采集器**

```powershell
dotnet build .\AiUploadMonitor.sln -c Release
```

**2. 核对 Python，按需准备 P3 代理环境**

```powershell
py -3 --version
# 只在启用内容审计时执行以下两行。安装前确认包来源。
py -3 -m venv .venv-p3
.\.venv-p3\Scripts\python.exe -m pip install 'mitmproxy==12.3.1'
```

**3. 首次复制模板，按实际工具调整进程匹配与目标名单**

```powershell
foreach ($name in 'tools', 'targets', 'rules', 'sensitive', 'netguard') {
    $local = "config\$name.local.json"
    if (-not (Test-Path -LiteralPath $local)) { Copy-Item "config\$name.json" $local }
}
```

**4. 启动采集器、规则端与网页**

在被监控用户的管理员 PowerShell 中启动采集器。每次从空的采集目录开始。

```powershell
.\src\Collector\bin\Release\net10.0\Collector.exe --mode etw --out out\collector --window 2 --flush-grace 0 --config config\tools.local.json --netguard config\netguard.local.json --metadata-only
```

采集器就绪后，在两个普通权限 PowerShell 窗口中分别运行以下命令。网页地址由托盘程序打印。

```powershell
py -3 rules\monitor.py --collector-out out\collector --targets config\targets.local.json --config config\rules.local.json --sensitive config\sensitive.local.json --out out
py -3 rules\tray.py --db out\monitor.db --with-web
```

读完[接入手册](docs/AI_SETUP.md)中的 P3 兼容性、主会话保护和停止流程，再接入专用代理或启用人工处置。
