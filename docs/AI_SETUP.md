# AI 工具接入与运行

## 环境

- Windows 11 x64、.NET 10 SDK、Python 3.11 或更新版本。在仓库根目录用 PowerShell 运行命令。
- 采集器需要管理员权限。规则端、托盘、网页和日报通常使用被监控用户的普通权限。规则端只用 Python 标准库。
- P3 内容审计另建 `.venv-p3`，在其中安装 mitmproxy。已验证的版本为 `12.3.1`。基础监测可以跳过这一步。

```powershell
dotnet --list-sdks
py -3 --version
dotnet build .\AiUploadMonitor.sln -c Release

# 仅在需要内容审计且获准安装依赖时执行。
py -3 -m venv .venv-p3
.\.venv-p3\Scripts\python.exe -m pip install 'mitmproxy==12.3.1'
.\.venv-p3\Scripts\mitmdump.exe --version
```

离线环境使用已缓存的 NuGet 包或离线包源。安装代理时，用 `pip install --no-index --find-links <本地wheel目录> mitmproxy==12.3.1` 指向预先准备的包。

## 配置

首次接入时用 README 的命令复制常用模板到对应的 `config/*.local.json`。已有本地配置时，核对现状再修改。程序按各自的参数读取指定文件，传入本地副本的路径才能生效。

| 文件 | 用途与编辑方式 |
| --- | --- |
| `tools.json` | 采集器 `--config`。在 `tools` 中加一条规则，填写显示用 `tool` 和真实 `exe` 文件名。共享 `node.exe` 的 CLI 还应填可辨识的 `cmd_contains`。共享 IDE 扩展宿主用 `host_level: true`。 |
| `targets.json` | 规则端 `--targets`。每条填写 `tools`、`category`，以及 `host` 或 `cidr`。类别有 `vendor`、`approved_relay`、`telemetry`、`observed_unclassified`。主机名前置点表示后缀匹配。`expires_at` 可填 UTC 到期时间。 |
| `rules.json` | 规则端 `--config`。按文件内单位调整 DNS 等待、R2 窗口字节、R3 期限和字节、R5 文件关联及 R6/R7 时窗。建议先记录正常负载和受控异常，再调整阈值。 |
| `sensitive.json` | 规则端 `--sensitive`。`patterns` 匹配文件名，`directory_names` 匹配目录名。用 `directories` 或 `other_project_directories` 加目录前缀，`tool_allow_directories` 按工具名排除该工具自己的配置目录。`user_home: null` 使用当前用户主目录。 |
| `proxies.json` | 本机代理进程名列表。规则端固定从 `config/proxies.json` 读取，采集器可用 `--proxies` 指定同一文件。需加入自定义代理时，在本地工作树编辑两端共用的这份名单，提交前复核本机值。 |
| `netguard.json` | 采集器 `--netguard`。`tun_interface_patterns` 匹配 TUN 接口，`command_patterns` 定义配置命令正则，`firewall_correlation_seconds` 控制防火墙变更关联时窗。先用受控记录核对新增模式。 |
| `p1b-target.example.json` | 仅用于远端验收。复制为 `config/p1b-target.local.json`，填自己控制的接收地址 `host`、`port`、`sshUser`、私钥文件路径 `sshKey` 和远端目录 `remoteDir`。模板地址 `192.0.2.10` 用于说明格式。 |

示例工具规则 `{"tool":"Cursor（宿主）","exe":["Cursor.exe"],"host_level":true}` 放入 `tools` 数组前，先核对本机进程名和实际派生的网络进程。对共享宿主只承诺宿主级归属。确认自有中转后，在 `targets.local.json` 中新增 `approved_relay` 项并限定对应工具。允许发送名单与阻断的主会话保护分别从各自入口配置。

远端验收需要先在受控 Linux 主机上部署 [P1b 接收器](../tools/RemoteReceiver/p1b_recv.py)。在 SSH 用户下，将脚本放进 `remoteDir`，用 Python 3.14 和 systemd 启动名为 `p1b-recv.service` 的服务。以下命令从接收端目录运行，端口须与本地配置一致。

```bash
systemd-run --user --unit=p1b-recv --property="WorkingDirectory=$PWD" \
  "$(command -v python3.14)" "$PWD/p1b_recv.py" --port 18080 --out "$PWD"
```

按测试机来源限制 TCP/UDP 端口访问，配置本地文件后才运行 [run-p1b.ps1](../scripts/run-p1b.ps1)。完成后用 `systemctl --user stop p1b-recv.service` 停止接收端。平时监测和离线单测可以跳过此配置。

## 启动与日常运行

**1. 管理员 PowerShell 启动采集器。** 在被监控用户下运行。示例从空的 `out\collector` 开始。后续采集换一个新的子目录，并同步改第二步的路径。

```powershell
.\src\Collector\bin\Release\net10.0\Collector.exe --mode etw --out out\collector --window 2 --flush-grace 0 --config config\tools.local.json --proxies config\proxies.json --netguard config\netguard.local.json --metadata-only
```

**2. 等采集器报告就绪，普通权限启动规则端。** `out\monitor.db` 可继续供下一次采集和页面读取，同一数据库只运行一个规则进程。

```powershell
py -3 rules\monitor.py --collector-out out\collector --targets config\targets.local.json --config config\rules.local.json --sensitive config\sensitive.local.json --out out --db out\monitor.db
```

**3. 另开普通权限窗口启动托盘和网页。** 打开终端打印的回环地址，核对工具、发送目标和采集健康。首周只收集告警时可加 `--quiet-baseline` 静默托盘。

```powershell
py -3 rules\tray.py --db out\monitor.db --with-web
```

**4. 用 UTC 日期生成日报。** 查看 `out/reports/` 下的 Markdown 和 HTML。

```powershell
$date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
py -3 rules\daily_report.py --db out\monitor.db --date $date --out out\reports
```

停止时先在采集器窗口按 Ctrl+C，等待采集器写出 `done` 和规则端收尾，再退出托盘。回放历史采集时给 `monitor.py` 加 `--once`，用独立的 `--out` 和 `--db` 保管回放结果。

## P3 内容审计代理

从仓库根目录运行以下命令。将 `D:\work\repo` 换成获准审计的工作区，分别选择一个独立的待测 CLI 实例。启动器优先找本仓库的 `.venv-p3\Scripts\mitmdump.exe`，也可通过 `--mitmdump` 或 `P3B_MITMDUMP` 指定绝对路径。

```powershell
$workspace = 'D:\work\repo'
py -3 rules\proxy_runner.py --workspace $workspace --tool 'Claude Code' --ca node -- claude
py -3 rules\proxy_runner.py --workspace $workspace --tool 'Codex CLI' --ca all -- codex
```

启动器在 `127.0.0.1` 监听，默认使用系统分配的端口。它只为子进程注入 `HTTP_PROXY`、`HTTPS_PROXY` 和选定的 CA 环境变量。`--ca node` 对应 `NODE_EXTRA_CA_CERTS`，`--ca all` 还设置 `SSL_CERT_FILE`、`REQUESTS_CA_BUNDLE` 和 `CURL_CA_BUNDLE`。上游使用私有 CA 时可传入 `--upstream-ca`。CA 目录默认是 `out/p3b/ca`，由启动器保护。将私钥和审计结果留在本机，保持系统代理和系统证书库原样。

先用合成片段验证目标请求走代理且客户端信任 CA。工具退出后，在 `out/p3b/<实例>/events.jsonl` 核对命中位置和脱敏字段，在 `stats.json` 核对处理、解码失败和 TLS 隧道计数。结合 ETW 看是否另有直连。空命中和零失败本身无法证明请求经过代理。遇到证书固定或不兼容的后台进程，恢复工具原有启动方式，继续看元数据。

| 工具 | 实测与接入选择 |
| --- | --- |
| Codex CLI | 已观察到代理解密的 HTTPS POST。用 `--ca all` 起测，新版本重新核对。 |
| Claude Code | 已验证代理与 Node CA 通路。成功对话的内容命中还需用已授权的独立会话确认。 |
| Antigravity `agy.exe` | 被测版本忽略环境代理，使用元数据层。 |
| Kimi 桌面版 | 被测版本走代理但不接受环境 CA，使用元数据层。 |
| VS Code / Cursor | VS Code 部分 Node 请求可解密，Chromium 和扩展宿主的覆盖不完整。Cursor 未实测。默认使用元数据层，逐工具验证后再扩大覆盖。 |

## 主会话保护与撤销

- 普通托盘网页和默认专用代理只告警。内容阻断仅在专用待测进程明确传入 `--block-rules file=PATH` 或 `--block-rules credential=TYPE` 时启用。把主会话留在原启动链路。
- 只有明确获准人工处置时，才用独立管理员窗口启动 `web.py --wfp-blocker` 或 `web.py --enable-firewall`。两者都需用 `--protect-pid` 或 `--protect-program` 指定主会话与宿主。PID 在启动时解析为程序路径，共用同一可执行路径的会话一起受保护。
- 网页默认保护 `api.anthropic.com` 和 `platform.claude.com`。自定义中转按实际主机名重复传入 `--protect-host`，固定地址使用 `--protect-ip`。保护目标无法解析核实时，拒绝安装阻断。
- 在告警详情核对程序路径、目标 IP 和有效期后再点击拦截。网页规则适用于该程序路径的所有出站实例和所选 IP 的任意端口，共享目标可能影响其他连接。
- 可在网页执行一键撤销。WFP 网页后端使用动态会话，结束管理进程或关闭管道后 Windows 回收本会话的过滤器。优先使用一键撤销并确认清理结果，详细边界见[架构说明](ARCHITECTURE.md#阻断边界)。

已获准使用 WFP 人工处置时，从管理员 PowerShell 发起。若已有托盘网页，先退出它以释放网页端口。

```powershell
$protectedPid = [int](Read-Host '主会话进程 PID')
$wfp = '.\src\WfpBlocker\bin\Release\net10.0\WfpBlocker.exe'
py -3 rules\web.py --db out\monitor.db --wfp-blocker $wfp --protect-pid $protectedPid
```

使用自有中转时，在命令末尾追加 `--protect-host` 及真实主机名。需要保护多个宿主时重复传入 `--protect-pid`。
