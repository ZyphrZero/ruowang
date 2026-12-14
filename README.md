# Android 弱网测试 Web 服务

基于纯 Python 标准库（零第三方依赖、无需 PowerShell）的本地弱网测试 Web 服务，直接通过 ADB 下发设备端 `tc (HTB + NETEM + U32)` 与 `iptables / ip6tables (statistic + hashlimit)` 规则，覆盖 TCP / UDP / HTTP / WebSocket / 音视频流等全部协议。

## 快速启动

直接双击 `ruowang.bat`，会自动启动本地 Web 服务并打开浏览器 `http://127.0.0.1:8787`。

命令行可选启动参数：
```powershell
# 默认启动（本机访问 127.0.0.1:8787，默认连接 192.168.1.115）
e:\ruowang\ruowang.bat

# 指定初始设备 IP 或端口
e:\ruowang\ruowang.bat --ip 192.168.1.107 --port 8787

# 允许局域网同事共同访问（默认仅本机 127.0.0.1）
e:\ruowang\ruowang.bat --host 0.0.0.0 --port 8787 --no-browser
```

## Web 控制台功能一览

- **自定义设备 IP / 网卡 / 豁免端口**：
  - 自动扫描已连接 ADB 设备，支持输入任意纯 IP（自动补 `:5555`、离线自动 `adb connect`）或自定义端口（自动同步豁免该端口）。
  - 自动探测设备绑定该 IP 的活跃网卡（`eth0`/`wlan0`），也可在下拉框手动切换，并支持追加额外豁免端口。
- **实时网速曲线（1Hz 采集 · 自动剔除 ADB/投屏干扰）**：
  - 弱网态直读内核 `tc class 1:20` 与 `iptables RW_IN` 放行计数器，正常态通过 `eth0 - ss(5555)` 扣除 ADB/scrcpy 流量，可在图表上方切换「仅业务流量 / 业务+ADB / 整卡总流量」。
  - 默认**对数刻度（Log）**，可清晰同时呈现 `1 MB/s`、`10 KB/s`、`200~500 B/s` 与 `0 B/s` 断网，叠加限速参考虚线、波动阶段彩色背景带与鼠标悬停详单。
- **固定弱网档位与字节级自定义（最低 `64 B/s`）**：
  - 一键瞬时切换（纯 Python 直连 ADB 下发，无需 PowerShell 启动耗时），内置 `4g-weak`、`3g`、`2g`、`crawl (500 B/s)`、`starve (200 B/s)`、`high-latency`、`high-loss`、`extreme`、`offline (黑洞断网)` 9 个档位。
  - 自定义限速支持 `300B`、`500B/s`、`10KB`、`64kbps`、`1Mbps` 等写法，并支持设定定时自动恢复秒数。
- **网络波动模式**：
  - `dip-bytes`（偶发骤降 `200~800 B/s`）、`elevator`（电梯地库综合波动）、`subway`（地铁随机弱网）、`custom`（自定义双态波动）。
  - 每阶段自动附带 `阶段时长 + 30s` 的设备端 watchdog 兜底，停止波动或按 `Ctrl+C` 退出服务时自动恢复正常网络。
- **连通性实测 & 内核规则详情**：
  - 页面顶部一键执行设备端 `ping` 与 ADB 延迟对比；一键查看原始 `tc qdisc`、`tc class`、`iptables` 与 `watchdog` 倒计时。

## 预设档位对照表

| 档位 | 名称 | 延迟 ± 抖动 (RTT) | 上行丢包 (`tc`) | 下行丢包 (`iptables`) | 上行限速 (`tc htb`) | 下行限速 (`hashlimit`) |
|---|---|---|---|---|---|---|
| `4g-weak` | 弱 4G / 地铁电梯 | `150ms ± 50ms` | `2%` | `2%` | `188 KB/s (1500 kbps)` | `375 KB/s (3000 kbps)` |
| `3g` | 典型 3G 网络 | `200ms ± 40ms` | `1%` | `1%` | `64 KB/s (512 kbps)` | `188 KB/s (1500 kbps)` |
| `2g` | 极慢 2G / EDGE | `400ms ± 80ms` | `3%` | `3%` | `8 KB/s (64 kbps)` | `16 KB/s (128 kbps)` |
| `crawl` | 几百 B/s 极慢龟速 | `500ms ± 150ms` | `5%` | `5%` | `500 B/s (4 kbps)` | `500 B/s (4 kbps)` |
| `starve` | 极限窒息 200 B/s | `800ms ± 250ms` | `10%` | `10%` | `200 B/s (1.6 kbps)` | `200 B/s (1.6 kbps)` |
| `high-latency` | 纯高延迟与抖动 | `600ms ± 150ms` | `0%` | `0%` | 不限 | 不限 |
| `high-loss` | 高丢包网络 | `100ms ± 30ms` | `15%` | `15%` | 不限 | 不限 |
| `extreme` | 极端劣质弱网 | `800ms ± 200ms` | `20%` | `20%` | `16 KB/s (128 kbps)` | `32 KB/s (256 kbps)` |
| `offline` | 彻底断网（黑洞） | 双向 100% 静默丢包 | `100%` | `100%` | `0` | `0` |

## 手工急救恢复命令（跨全网卡零残留清理）
```powershell
adb -s <IP>:5555 shell "su 0 sh -c 'pkill -9 -f ruowang_cleanup.sh 2>/dev/null; for c in INPUT OUTPUT; do iptables -S $c 2>/dev/null | grep -E \" -j RW_(IN|OUT)\" | sed \"s/^-A /-D /\" | while read -r r; do iptables $r 2>/dev/null; done; ip6tables -S $c 2>/dev/null | grep -E \" -j RW_(IN6|OUT6)\" | sed \"s/^-A /-D /\" | while read -r r6; do ip6tables $r6 2>/dev/null; done; done; for ch in RW_IN RW_OUT; do iptables -F $ch 2>/dev/null; iptables -X $ch 2>/dev/null; done; for ch6 in RW_IN6 RW_OUT6; do ip6tables -F $ch6 2>/dev/null; ip6tables -X $ch6 2>/dev/null; done; for d in /sys/class/net/*; do tc qdisc del dev $(basename $d) root 2>/dev/null; done; rm -f /data/local/tmp/ruowang_*'"
```
所有规则仅在内存中生效，重启设备也会完全还原。
