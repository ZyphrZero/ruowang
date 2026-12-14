#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Android 弱网测试一体化本地 Web 服务（纯 Python 标准库，零外部依赖，无需 PowerShell）
内置完整 tc (HTB + NETEM + U32) + iptables/ip6tables (statistic + hashlimit) 规则引擎、
ADB 端口与 ARP 豁免、设备端 watchdog 自动兜底、1Hz 业务/ADB 分离实时曲线、
多场景波动模式、一键连通性实测与内核状态查看。
"""

import argparse
import base64
from collections import deque
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid
import webbrowser

try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

STATE_FILE = "/data/local/tmp/ruowang_state.txt"
WATCHDOG_PID_FILE = "/data/local/tmp/ruowang_watchdog.pid"
WATCHDOG_TOKEN_FILE = "/data/local/tmp/ruowang_watchdog.token"
CLEANUP_SCRIPT = "/data/local/tmp/ruowang_cleanup.sh"

PRESETS = [
    {
        "id": "4g-weak",
        "name": "弱 4G / 地铁电梯",
        "summary": "150±50ms · 2%丢包 · 188K/375KB/s",
        "kind": "weak",
        "offline": False,
        "delay_ms": 150,
        "jitter_ms": 50,
        "up_loss_pct": 2.0,
        "down_loss_pct": 2.0,
        "up_bps": 192000,
        "down_bps": 384000,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "3g",
        "name": "典型 3G 网络",
        "summary": "200±40ms · 1%丢包 · 64K/188KB/s",
        "kind": "weak",
        "offline": False,
        "delay_ms": 200,
        "jitter_ms": 40,
        "up_loss_pct": 1.0,
        "down_loss_pct": 1.0,
        "up_bps": 65536,
        "down_bps": 192000,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "2g",
        "name": "极慢 2G / EDGE",
        "summary": "400±80ms · 3%丢包 · 8K/16KB/s",
        "kind": "weak",
        "offline": False,
        "delay_ms": 400,
        "jitter_ms": 80,
        "up_loss_pct": 3.0,
        "down_loss_pct": 3.0,
        "up_bps": 8192,
        "down_bps": 16384,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "crawl",
        "name": "几百 B/s 龟速",
        "summary": "500±150ms · 5%丢包 · 500 B/s",
        "kind": "dip",
        "offline": False,
        "delay_ms": 500,
        "jitter_ms": 150,
        "up_loss_pct": 5.0,
        "down_loss_pct": 5.0,
        "up_bps": 500,
        "down_bps": 500,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "starve",
        "name": "极限窒息 200B/s",
        "summary": "800±250ms · 10%丢包 · 200 B/s",
        "kind": "dip",
        "offline": False,
        "delay_ms": 800,
        "jitter_ms": 250,
        "up_loss_pct": 10.0,
        "down_loss_pct": 10.0,
        "up_bps": 200,
        "down_bps": 200,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "high-latency",
        "name": "纯高延迟抖动",
        "summary": "600±150ms · 0%丢包 · 不限速",
        "kind": "weak",
        "offline": False,
        "delay_ms": 600,
        "jitter_ms": 150,
        "up_loss_pct": 0.0,
        "down_loss_pct": 0.0,
        "up_bps": 0,
        "down_bps": 0,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "high-loss",
        "name": "高丢包网络",
        "summary": "100±30ms · 双向各15%丢包",
        "kind": "weak",
        "offline": False,
        "delay_ms": 100,
        "jitter_ms": 30,
        "up_loss_pct": 15.0,
        "down_loss_pct": 15.0,
        "up_bps": 0,
        "down_bps": 0,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "extreme",
        "name": "极端劣质弱网",
        "summary": "800±200ms · 20%丢包 · 16K/32KB/s",
        "kind": "dip",
        "offline": False,
        "delay_ms": 800,
        "jitter_ms": 200,
        "up_loss_pct": 20.0,
        "down_loss_pct": 20.0,
        "up_bps": 16384,
        "down_bps": 32768,
        "duplicate_pct": 1.0,
        "reorder_pct": 0.0,
    },
    {
        "id": "offline",
        "name": "彻底断网（黑洞）",
        "summary": "100%静默丢包 · 保留ADB",
        "kind": "offline",
        "offline": True,
        "delay_ms": 0,
        "jitter_ms": 0,
        "up_loss_pct": 100.0,
        "down_loss_pct": 100.0,
        "up_bps": 0,
        "down_bps": 0,
        "duplicate_pct": 0.0,
        "reorder_pct": 0.0,
    },
]
PRESET_MAP = {p["id"]: p for p in PRESETS}


def resolve_adb() -> str:
    env_p = os.environ.get("ADB_PATH")
    if env_p and os.path.isfile(env_p):
        return env_p
    found = shutil.which("adb")
    if found:
        return found
    for cand in (
        r"D:\Escrcpy\resources\extra\win\scrcpy\adb.exe",
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Android\Sdk\platform-tools\adb.exe"),
    ):
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("未找到 adb.exe，请将其加入 PATH 或设置环境变量 ADB_PATH")


def is_valid_ipv4(ip: str) -> bool:
    m = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})", ip)
    if not m:
        return False
    return all(0 <= int(g) <= 255 for g in m.groups())


def normalize_device_target(raw: str, default_port: int = 5555):
    s = (raw or "").strip() or "192.168.1.115"
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", s):
        if not is_valid_ipv4(s):
            raise ValueError(f"非法 IPv4 地址：{s}")
        return f"{s}:{default_port}", s, default_port, True
    m = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})", s)
    if m:
        ip_part, port_part = m.group(1), int(m.group(2))
        if not is_valid_ipv4(ip_part) or not (1 <= port_part <= 65535):
            raise ValueError(f"非法地址或端口：{s}")
        return f"{ip_part}:{port_part}", ip_part, port_part, True
    if not re.fullmatch(r"[a-zA-Z0-9._:-]+", s):
        raise ValueError(f"非法设备标识：{s}")
    m2 = re.fullmatch(r"([a-zA-Z0-9.-]+):(\d{1,5})", s)
    if m2:
        p = int(m2.group(2))
        if not (1 <= p <= 65535):
            raise ValueError(f"非法端口号：{p}")
        return s, m2.group(1), p, True
    return s, "", default_port, False


def parse_exempt_ports(raw: str):
    ports = []
    if not raw or not str(raw).strip():
        return ports
    for part in re.split(r"[,\s;]+", str(raw).strip()):
        if not part:
            continue
        if not part.isdigit():
            raise ValueError(f"非法豁免端口：{part}")
        val = int(part)
        if not (1 <= val <= 65535):
            raise ValueError(f"豁免端口超出范围 (1~65535)：{val}")
        if val not in ports:
            ports.append(val)
    return ports


def parse_rate_bps(raw) -> int:
    s = str(raw if raw is not None else "").strip()
    if not s or s == "0":
        return 0
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*([a-zA-Z/]*)", s)
    if not m:
        raise ValueError(f"无法识别的限速格式：{raw}（示例：300B、500B/s、10KB、64kbps，0=不限）")
    num = float(m.group(1))
    unit = m.group(2).strip().lower()
    if num == 0:
        return 0
    table = {
        "": 1.0,
        "b": 1.0,
        "b/s": 1.0,
        "byte": 1.0,
        "bytes": 1.0,
        "bytes/s": 1.0,
        "kb": 1024.0,
        "kb/s": 1024.0,
        "kib": 1024.0,
        "kib/s": 1024.0,
        "mb": 1048576.0,
        "mb/s": 1048576.0,
        "mib": 1048576.0,
        "mib/s": 1048576.0,
        "bit": 0.125,
        "bits": 0.125,
        "bit/s": 0.125,
        "bps": 0.125,
        "kbit": 125.0,
        "kbit/s": 125.0,
        "kbps": 125.0,
        "mbit": 125000.0,
        "mbit/s": 125000.0,
        "mbps": 125000.0,
    }
    if unit not in table:
        raise ValueError(f"不支持的限速单位：{m.group(2)}（支持 B、B/s、KB、KB/s、MB/s、kbps、Mbps）")
    return int(round(num * table[unit]))


def format_rate_human(bps: float) -> str:
    v = max(0.0, float(bps))
    if v < 1024:
        return f"{int(round(v))} B/s"
    if v < 1048576:
        return f"{v / 1024.0:.1f} KB/s"
    return f"{v / 1048576.0:.2f} MB/s"


def fmt_num(val: float, decimals: int = 4) -> str:
    s = f"{round(float(val), decimals):.{decimals}f}".rstrip("0").rstrip(".")
    return s or "0"


def classify_phase_kind(profile: str, offline: bool, up_bps: int, down_bps: int) -> str:
    if offline or profile in ("offline", "wave-offline"):
        return "offline"
    if not profile or profile == "normal":
        return "normal"
    active_rates = [r for r in (up_bps, down_bps) if r > 0]
    if profile in ("crawl", "starve", "wave-dip") or (active_rates and min(active_rates) <= 2048):
        return "dip"
    return "weak"


def build_cleanup_shell(iface: str, remove_cleanup_script: bool = False) -> str:
    rm_extra = f' "{CLEANUP_SCRIPT}"' if remove_cleanup_script else ""
    return f"""
# 1. 终止超时自动恢复守护进程（使 token 失效 + 杀进程组 + 兜底清理孤儿进程）
rm -f "{WATCHDOG_TOKEN_FILE}"
if [ -f "{WATCHDOG_PID_FILE}" ]; then
  OLD_PID=$(cat "{WATCHDOG_PID_FILE}" 2>/dev/null)
  rm -f "{WATCHDOG_PID_FILE}"
  if [ -n "$OLD_PID" ]; then
    kill -TERM -"$OLD_PID" 2>/dev/null || kill -TERM "$OLD_PID" 2>/dev/null || true
    kill -KILL -"$OLD_PID" 2>/dev/null || kill -KILL "$OLD_PID" 2>/dev/null || true
  fi
fi
pkill -9 -f "{CLEANUP_SCRIPT}" 2>/dev/null || true

# 2. 跨全网卡摘除 IPv4 INPUT/OUTPUT 中的 RW_IN/RW_OUT 跳转（防止切换网卡后旧网卡规则漏删）
iptables -S INPUT 2>/dev/null | grep -E ' -j RW_(IN|OUT)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule; do
  [ -n "$rule" ] && iptables $rule 2>/dev/null || true
done
iptables -S OUTPUT 2>/dev/null | grep -E ' -j RW_(IN|OUT)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule; do
  [ -n "$rule" ] && iptables $rule 2>/dev/null || true
done
iptables -F RW_IN 2>/dev/null || true
iptables -X RW_IN 2>/dev/null || true
iptables -F RW_OUT 2>/dev/null || true
iptables -X RW_OUT 2>/dev/null || true

# 3. 跨全网卡摘除 IPv6 INPUT/OUTPUT 中的 RW_IN6/RW_OUT6 跳转
if which ip6tables >/dev/null 2>&1; then
  ip6tables -S INPUT 2>/dev/null | grep -E ' -j RW_(IN6|OUT6)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule6; do
    [ -n "$rule6" ] && ip6tables $rule6 2>/dev/null || true
  done
  ip6tables -S OUTPUT 2>/dev/null | grep -E ' -j RW_(IN6|OUT6)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule6; do
    [ -n "$rule6" ] && ip6tables $rule6 2>/dev/null || true
  done
  ip6tables -F RW_IN6 2>/dev/null || true
  ip6tables -X RW_IN6 2>/dev/null || true
  ip6tables -F RW_OUT6 2>/dev/null || true
  ip6tables -X RW_OUT6 2>/dev/null || true
fi

# 4. 清理当前网卡、上次记录网卡及全机任意残留本工具 htb 1:/netem 20: 根队列的网卡（绝不触碰系统 clsact）
STATE_IF=$(grep '^IFACE=' "{STATE_FILE}" 2>/dev/null | cut -d= -f2)
tc qdisc del dev "{iface}" root 2>/dev/null || true
if [ -n "$STATE_IF" ] && [ "$STATE_IF" != "{iface}" ]; then
  tc qdisc del dev "$STATE_IF" root 2>/dev/null || true
fi
for dev_path in /sys/class/net/*; do
  d=$(basename "$dev_path")
  if [ -n "$d" ] && tc qdisc show dev "$d" 2>/dev/null | grep -qE 'qdisc (htb 1:|netem 20:)'; then
    tc qdisc del dev "$d" root 2>/dev/null || true
  fi
done

# 5. 清理状态与临时脚本文件
rm -f "{STATE_FILE}"{rm_extra}
""".strip()


def build_verify_clean_shell() -> str:
    return f"""
VERIFY_FAIL=0
if iptables -S 2>/dev/null | grep -qE '(^| )(-N|-A|-j) RW_(IN|OUT)($| )'; then
  echo "RESIDUAL_IPTABLES:$(iptables -S 2>/dev/null | grep -E 'RW_(IN|OUT)' | tr '\\n' ';')"
  VERIFY_FAIL=1
fi
if which ip6tables >/dev/null 2>&1 && ip6tables -S 2>/dev/null | grep -qE '(^| )(-N|-A|-j) RW_(IN6|OUT6)($| )'; then
  echo "RESIDUAL_IP6TABLES:$(ip6tables -S 2>/dev/null | grep -E 'RW_(IN6|OUT6)' | tr '\\n' ';')"
  VERIFY_FAIL=1
fi
if [ -e /proc/net/ipt_hashlimit/rw_dl ] || [ -e /proc/net/ip6t_hashlimit/rw_dl ]; then
  echo "RESIDUAL_HASHLIMIT:rw_dl"
  VERIFY_FAIL=1
fi
for dev_path in /sys/class/net/*; do
  d=$(basename "$dev_path")
  if [ -n "$d" ] && tc qdisc show dev "$d" 2>/dev/null | grep -qE 'qdisc (htb 1:|netem 20:)'; then
    echo "RESIDUAL_TC:$d"
    VERIFY_FAIL=1
  fi
done
if ps -ef 2>/dev/null | grep "{CLEANUP_SCRIPT}" | grep -qv grep; then
  echo "RESIDUAL_WATCHDOG_PROC"
  VERIFY_FAIL=1
fi
for f in /data/local/tmp/ruowang_*; do
  if [ -e "$f" ]; then
    echo "RESIDUAL_FILE:$f"
    VERIFY_FAIL=1
  fi
done
if [ "$VERIFY_FAIL" -ne 0 ]; then
  exit 21
fi
echo "RESET_VERIFIED_ALL_CLEAN"
""".strip()


class RuowangWebService:
    def __init__(self, initial_ip: str = "192.168.1.115", initial_iface: str = "auto"):
        self.adb = resolve_adb()

        self.apply_lock = threading.Lock()
        self.data_lock = threading.Lock()
        self.stop_event = threading.Event()

        self.serial = ""
        self.host_ip = ""
        self.adb_port = 5555
        self.is_network = True
        self.requested_iface = initial_iface or "auto"
        self.iface = "eth0"
        self.available_ifaces = []
        self.extra_exempt_ports = []
        self.online = False
        self.last_error = ""

        self.state = self._normal_state()
        self.history = deque(maxlen=150)
        self._prev_sample = None

        self._wave_stop = threading.Event()
        self._wave_thread = None
        self.wave = {
            "running": False,
            "mode": "dip-bytes",
            "phase_label": "未运行",
            "phase_kind": "normal",
            "phase_end_ts": 0.0,
            "total_end_ts": 0.0,
            "step_idx": 0,
            "logs": deque(maxlen=60),
        }

        try:
            self.select_device(initial_ip, initial_iface, quiet=True)
        except Exception as exc:
            self.last_error = str(exc)

        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()

    @staticmethod
    def _normal_state():
        return {
            "profile": "normal",
            "title": "正常网络",
            "offline": False,
            "delay_ms": 0,
            "jitter_ms": 0,
            "up_loss_pct": 0.0,
            "down_loss_pct": 0.0,
            "up_bps": 0,
            "down_bps": 0,
            "duplicate_pct": 0.0,
            "reorder_pct": 0.0,
            "auto_reset_sec": 0,
            "expire_epoch": 0,
        }

    def _run_adb(self, args, timeout=6.0):
        return subprocess.run(
            [self.adb] + args,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

    def _run_root_script(self, serial: str, shell_script: str, timeout: float = 10.0):
        norm = shell_script.replace("\r\n", "\n").replace("\r", "\n") + "\n"
        b64 = base64.b64encode(norm.encode("utf-8")).decode("ascii")
        t0 = time.perf_counter()
        res = self._run_adb(["-s", serial, "shell", f"echo '{b64}' | base64 -d | su 0 sh"], timeout=timeout)
        elapsed_ms = int(round((time.perf_counter() - t0) * 1000))
        return res, elapsed_ms

    def _append_log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        with self.data_lock:
            self.wave["logs"].appendleft(f"[{ts}] {msg}")

    def list_devices(self):
        res = self._run_adb(["devices", "-l"], timeout=5.0)
        items = []
        for line in (res.stdout or "").splitlines():
            t = line.strip()
            if not t or t.startswith("List of devices") or "daemon" in t:
                continue
            m = re.match(r"^(\S+)\s+(\S+)(?:\s+(.*))?$", t)
            if not m:
                continue
            serial, state, meta = m.group(1), m.group(2), m.group(3) or ""
            mm = re.search(r"model:(\S+)", meta)
            items.append({
                "serial": serial,
                "state": state,
                "model": mm.group(1) if mm else "",
            })
        return items

    def _inspect_ifaces(self, serial: str, host_ip: str, is_net: bool, requested: str):
        res = self._run_adb(["-s", serial, "shell", "ip -br addr 2>/dev/null"], timeout=5.0)
        ifaces = []
        ip_matched_if = ""
        for line in (res.stdout or "").splitlines():
            t = line.strip()
            if not t:
                continue
            parts = t.split()
            if len(parts) >= 2:
                name = parts[0].split("@", 1)[0]
                st = parts[1]
                addrs = " ".join(parts[2:]) if len(parts) > 2 else ""
                if name not in ("lo", "dummy0"):
                    ifaces.append({"name": name, "state": st, "addrs": addrs})
                if is_net and is_valid_ipv4(host_ip) and (host_ip + "/") in addrs:
                    ip_matched_if = name

        req = (requested or "auto").strip()
        if req and req.lower() != "auto":
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", req):
                raise ValueError(f"非法网卡名：{req}")
            return req, ifaces

        if ip_matched_if:
            return ip_matched_if, ifaces

        rt = self._run_adb(["-s", serial, "shell", "ip route show table all 2>/dev/null"], timeout=5.0)
        for line in (rt.stdout or "").splitlines():
            m = re.search(r"^default\s+.*\bdev\s+([a-zA-Z0-9_.-]+)", line.strip())
            if m and m.group(1) not in ("dummy0", "lo"):
                return m.group(1), ifaces

        for item in ifaces:
            if item["state"] == "UP":
                return item["name"], ifaces
        return "eth0", ifaces

    def _assert_device_ready(self, serial: str, iface: str):
        st = self._run_adb(["-s", serial, "get-state"], timeout=5.0)
        if st.returncode != 0 or st.stdout.strip() != "device":
            raise RuntimeError(f"设备 {serial} 未在线（当前状态：{st.stdout.strip()}）")
        check = f"""
id_out=$(id)
case "$id_out" in *uid=0*) ;; *) echo "ERR_NO_ROOT:$id_out"; exit 11 ;; esac
ip link show dev "{iface}" >/dev/null 2>&1 || {{ echo "ERR_NO_IFACE:{iface}"; exit 12; }}
which tc >/dev/null 2>&1 || {{ echo "ERR_NO_TC"; exit 13; }}
which iptables >/dev/null 2>&1 || {{ echo "ERR_NO_IPTABLES"; exit 14; }}
echo "READY_OK"
"""
        res, _ = self._run_root_script(serial, check, timeout=6.0)
        if res.returncode != 0 or "READY_OK" not in (res.stdout or ""):
            raise RuntimeError(f"设备 {serial} 环境校验失败（需 root、网卡 {iface}、tc 与 iptables）：{res.stdout.strip()}")

    def select_device(self, raw_ip: str, requested_iface: str = "auto", exempt_ports_raw: str = None, quiet: bool = False):
        serial, host_ip, port, is_net = normalize_device_target(raw_ip)
        # 若从一台正在运行波动模式的旧设备切换到另一台设备，自动恢复旧设备正常网络，防止旧设备遗留在弱网态
        reset_old = bool(self.serial and self.serial != serial)
        self.stop_wave(reset_network=reset_old)
        extra_ports = self.extra_exempt_ports if exempt_ports_raw is None else parse_exempt_ports(exempt_ports_raw)

        st = self._run_adb(["-s", serial, "get-state"], timeout=5.0)
        if st.returncode != 0 or st.stdout.strip() != "device":
            if is_net:
                self._run_adb(["connect", serial], timeout=8.0)
                st = self._run_adb(["-s", serial, "get-state"], timeout=5.0)
        if st.returncode != 0 or st.stdout.strip() != "device":
            raise RuntimeError(f"无法连接设备 {serial}（状态：{st.stdout.strip()}），请确认设备在线并开启端口 {port}")

        iface, ifaces = self._inspect_ifaces(serial, host_ip, is_net, requested_iface)
        self._assert_device_ready(serial, iface)

        with self.data_lock:
            self.serial = serial
            self.host_ip = host_ip
            self.adb_port = port
            self.is_network = is_net
            self.requested_iface = requested_iface or "auto"
            self.iface = iface
            self.available_ifaces = ifaces
            self.extra_exempt_ports = extra_ports
            self.online = True
            self.last_error = ""
            self.history.clear()
            self._prev_sample = None

        if not quiet:
            self._append_log(f"已切换设备：{serial}（网卡 {iface}，ADB 豁免端口 {port}）")
        return {"serial": serial, "iface": iface, "adb_port": port, "ifaces": ifaces}

    def _validate_rule_params(
        self,
        is_offline: bool,
        delay_ms: int,
        jitter_ms: int,
        up_loss_pct: float,
        down_loss_pct: float,
        up_bps: int,
        down_bps: int,
        dup_pct: float,
        reorder_pct: float,
        ttl_sec: int,
    ):
        if ttl_sec != 0 and not (5 <= ttl_sec <= 86400):
            raise ValueError("自动恢复秒数需为 0（关闭）或 5~86400")
        if is_offline:
            return
        if not (0 <= delay_ms <= 30000):
            raise ValueError("延迟 Delay 范围应为 0~30000 ms")
        if not (0 <= jitter_ms <= 10000):
            raise ValueError("抖动 Jitter 范围应为 0~10000 ms")
        if jitter_ms > 0 and delay_ms == 0:
            raise ValueError("设置抖动 Jitter 时，延迟 Delay 必须大于 0")
        if not (0.0 <= up_loss_pct <= 100.0) or not (0.0 <= down_loss_pct <= 100.0):
            raise ValueError("上下行丢包率范围应为 0~100%")
        if up_bps != 0 and not (64 <= up_bps <= 125000000):
            raise ValueError(f"上行限速需为 0（不限）或 64 B/s ~ 125 MB/s（当前 {up_bps} B/s）")
        if down_bps != 0 and not (64 <= down_bps <= 125000000):
            raise ValueError(f"下行限速需为 0（不限）或 64 B/s ~ 125 MB/s（当前 {down_bps} B/s）")
        if not (0.0 <= dup_pct <= 100.0) or not (0.0 <= reorder_pct <= 100.0):
            raise ValueError("重复/乱序比例范围应为 0~100%")
        if reorder_pct > 0 and delay_ms == 0:
            raise ValueError("设置乱序时，延迟 Delay 必须大于 0")
        if delay_ms == 0 and up_loss_pct == 0 and down_loss_pct == 0 and up_bps == 0 and down_bps == 0 and dup_pct == 0 and reorder_pct == 0:
            raise ValueError("至少需要配置一项弱网参数（延迟、丢包或限速）；如需恢复请点击 Reset")

    def _apply_weaknet_internal(
        self,
        profile_id: str,
        title: str,
        is_offline: bool,
        delay_ms: int,
        jitter_ms: int,
        up_loss_pct: float,
        down_loss_pct: float,
        up_bps: int,
        down_bps: int,
        dup_pct: float,
        reorder_pct: float,
        ttl_sec: int,
        from_wave: bool = False,
    ):
        self._validate_rule_params(
            is_offline, delay_ms, jitter_ms, up_loss_pct, down_loss_pct,
            up_bps, down_bps, dup_pct, reorder_pct, ttl_sec,
        )

        with self.data_lock:
            serial = self.serial
            iface = self.iface
            adb_port = self.adb_port
            extra_ports = list(self.extra_exempt_ports)
        if not serial:
            raise RuntimeError("尚未连接目标设备")
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", iface):
            raise ValueError(f"非法网卡名：{iface}")

        all_exempt = [adb_port] + [p for p in extra_ports if p != adb_port]
        cleanup_body = build_cleanup_shell(iface)

        # 生成独立 watchdog 清理脚本（校验 token 防止旧守护进程误清，跨全网卡清理并自删临时脚本）
        wd_script = f"""#!/system/bin/sh
EXPECTED_TOKEN="$1"
if [ -n "$EXPECTED_TOKEN" ]; then
  CUR_TOKEN=$(cat "{WATCHDOG_TOKEN_FILE}" 2>/dev/null)
  if [ "$CUR_TOKEN" != "$EXPECTED_TOKEN" ]; then
    exit 0
  fi
fi
iptables -S INPUT 2>/dev/null | grep -E ' -j RW_(IN|OUT)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule; do
  [ -n "$rule" ] && iptables $rule 2>/dev/null || true
done
iptables -S OUTPUT 2>/dev/null | grep -E ' -j RW_(IN|OUT)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule; do
  [ -n "$rule" ] && iptables $rule 2>/dev/null || true
done
iptables -F RW_IN 2>/dev/null || true
iptables -X RW_IN 2>/dev/null || true
iptables -F RW_OUT 2>/dev/null || true
iptables -X RW_OUT 2>/dev/null || true
if which ip6tables >/dev/null 2>&1; then
  ip6tables -S INPUT 2>/dev/null | grep -E ' -j RW_(IN6|OUT6)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule6; do
    [ -n "$rule6" ] && ip6tables $rule6 2>/dev/null || true
  done
  ip6tables -S OUTPUT 2>/dev/null | grep -E ' -j RW_(IN6|OUT6)($| )' | sed 's/^-A /-D /' | while IFS= read -r rule6; do
    [ -n "$rule6" ] && ip6tables $rule6 2>/dev/null || true
  done
  ip6tables -F RW_IN6 2>/dev/null || true
  ip6tables -X RW_IN6 2>/dev/null || true
  ip6tables -F RW_OUT6 2>/dev/null || true
  ip6tables -X RW_OUT6 2>/dev/null || true
fi
tc qdisc del dev "{iface}" root 2>/dev/null || true
for dev_path in /sys/class/net/*; do
  d=$(basename "$dev_path")
  if [ -n "$d" ] && tc qdisc show dev "$d" 2>/dev/null | grep -qE 'qdisc (htb 1:|netem 20:)'; then
    tc qdisc del dev "$d" root 2>/dev/null || true
  fi
done
rm -f "{STATE_FILE}" "{WATCHDOG_PID_FILE}" "{WATCHDOG_TOKEN_FILE}" "{CLEANUP_SCRIPT}"
"""
        wd_b64 = base64.b64encode(wd_script.encode("utf-8")).decode("ascii")

        lines = [
            "set -e",
            cleanup_body,
            f"echo '{wd_b64}' | base64 -d > \"{CLEANUP_SCRIPT}\"",
            f"chmod 700 \"{CLEANUP_SCRIPT}\"",
        ]

        if is_offline:
            # 真实黑洞断网：出向 tc netem loss 100% + 5555/ARP 豁免，入向 iptables/ip6tables DROP + 5555 豁免
            lines += [
                f'tc qdisc add dev "{iface}" root handle 1: htb default 20',
                f'tc class add dev "{iface}" parent 1: classid 1:1 htb rate 1000mbit ceil 1000mbit',
                f'tc class add dev "{iface}" parent 1:1 classid 1:10 htb rate 1000mbit ceil 1000mbit prio 0',
                f'tc class add dev "{iface}" parent 1:1 classid 1:20 htb rate 1000mbit ceil 1000mbit prio 2',
            ]
            for p in all_exempt:
                lines += [
                    f'tc filter add dev "{iface}" protocol ip parent 1: prio 1 u32 match ip protocol 6 0xff match ip sport {p} 0xffff flowid 1:10',
                    f'tc filter add dev "{iface}" protocol ip parent 1: prio 1 u32 match ip protocol 6 0xff match ip dport {p} 0xffff flowid 1:10',
                    f'tc filter add dev "{iface}" protocol ipv6 parent 1: prio 3 u32 match ip6 protocol 6 0xff match ip6 sport {p} 0xffff flowid 1:10 2>/dev/null || true',
                    f'tc filter add dev "{iface}" protocol ipv6 parent 1: prio 3 u32 match ip6 protocol 6 0xff match ip6 dport {p} 0xffff flowid 1:10 2>/dev/null || true',
                ]
            lines += [
                f'tc filter add dev "{iface}" protocol arp parent 1: prio 2 u32 match u32 0 0 flowid 1:10',
                f'tc qdisc add dev "{iface}" parent 1:20 handle 20: netem loss 100%',
                "iptables -N RW_IN",
            ]
            for p in all_exempt:
                lines += [
                    f"iptables -A RW_IN -p tcp --dport {p} -j RETURN",
                    f"iptables -A RW_IN -p tcp --sport {p} -j RETURN",
                ]
            lines += [
                "iptables -A RW_IN -j DROP",
                f'iptables -I INPUT 1 -i "{iface}" -j RW_IN',
                "if which ip6tables >/dev/null 2>&1; then",
                "  ip6tables -N RW_IN6",
            ]
            for p in all_exempt:
                lines += [
                    f"  ip6tables -A RW_IN6 -p tcp --dport {p} -j RETURN",
                    f"  ip6tables -A RW_IN6 -p tcp --sport {p} -j RETURN",
                ]
            lines += [
                "  ip6tables -A RW_IN6 -j DROP",
                f'  ip6tables -I INPUT 1 -i "{iface}" -j RW_IN6',
                "fi",
            ]
        else:
            need_tc = (delay_ms > 0) or (up_loss_pct > 0) or (up_bps > 0) or (dup_pct > 0) or (reorder_pct > 0)
            if need_tc:
                if up_bps > 0:
                    up_spec = (
                        f"rate {up_bps}bps ceil {up_bps}bps burst 1600b cburst 1600b"
                        if up_bps < 4096
                        else f"rate {up_bps}bps ceil {up_bps}bps"
                    )
                else:
                    up_spec = "rate 1000mbit ceil 1000mbit"

                lines += [
                    f'tc qdisc add dev "{iface}" root handle 1: htb default 20',
                    f'tc class add dev "{iface}" parent 1: classid 1:1 htb rate 1000mbit ceil 1000mbit',
                    f'tc class add dev "{iface}" parent 1:1 classid 1:10 htb rate 1000mbit ceil 1000mbit prio 0',
                    f'tc class add dev "{iface}" parent 1:1 classid 1:20 htb {up_spec} prio 2',
                ]
                for p in all_exempt:
                    lines += [
                        f'tc filter add dev "{iface}" protocol ip parent 1: prio 1 u32 match ip protocol 6 0xff match ip sport {p} 0xffff flowid 1:10',
                        f'tc filter add dev "{iface}" protocol ip parent 1: prio 1 u32 match ip protocol 6 0xff match ip dport {p} 0xffff flowid 1:10',
                        f'tc filter add dev "{iface}" protocol ipv6 parent 1: prio 3 u32 match ip6 protocol 6 0xff match ip6 sport {p} 0xffff flowid 1:10 2>/dev/null || true',
                        f'tc filter add dev "{iface}" protocol ipv6 parent 1: prio 3 u32 match ip6 protocol 6 0xff match ip6 dport {p} 0xffff flowid 1:10 2>/dev/null || true',
                    ]
                lines.append(f'tc filter add dev "{iface}" protocol arp parent 1: prio 2 u32 match u32 0 0 flowid 1:10')

                netem_parts = []
                if delay_ms > 0:
                    netem_parts.append(f"delay {delay_ms}ms {jitter_ms}ms" if jitter_ms > 0 else f"delay {delay_ms}ms")
                if up_loss_pct > 0:
                    netem_parts.append(f"loss {fmt_num(up_loss_pct, 2)}%")
                if dup_pct > 0:
                    netem_parts.append(f"duplicate {fmt_num(dup_pct, 2)}%")
                if reorder_pct > 0:
                    netem_parts.append(f"reorder {fmt_num(reorder_pct, 2)}%")
                if netem_parts:
                    lines.append(f'tc qdisc add dev "{iface}" parent 1:20 handle 20: netem {" ".join(netem_parts)}')

            # 入向 RW_IN：始终构建并附带末尾 RETURN 精确统计有效业务下行字节
            lines.append("iptables -N RW_IN")
            for p in all_exempt:
                lines += [
                    f"iptables -A RW_IN -p tcp --dport {p} -j RETURN",
                    f"iptables -A RW_IN -p tcp --sport {p} -j RETURN",
                ]
            if down_loss_pct > 0:
                if down_loss_pct >= 100.0:
                    lines.append("iptables -A RW_IN -j DROP")
                else:
                    lines.append(f"iptables -A RW_IN -m statistic --mode random --probability {fmt_num(down_loss_pct / 100.0, 4)} -j DROP")
            if down_bps > 0 and down_loss_pct < 100.0:
                if down_bps < 2048:
                    lines.append(
                        f"iptables -A RW_IN -m hashlimit --hashlimit-name rw_dl --hashlimit-mode dstip --hashlimit-above {down_bps}b/s --hashlimit-burst 2kb -j DROP"
                    )
                else:
                    kib = max(2, int(round(down_bps / 1024.0)))
                    lines.append(
                        f"iptables -A RW_IN -m hashlimit --hashlimit-name rw_dl --hashlimit-mode dstip --hashlimit-above {kib}kb/s --hashlimit-burst {kib}kb -j DROP"
                    )
            lines.append("iptables -A RW_IN -j RETURN")
            lines.append(f'iptables -I INPUT 1 -i "{iface}" -j RW_IN')

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        exempt_csv = ",".join(str(p) for p in all_exempt)
        state_txt = (
            f"PROFILE={profile_id}\n"
            f"TITLE={title}\n"
            f"APPLIED_AT={now_str}\n"
            f"IFACE={iface}\n"
            f"EXEMPT_PORTS={exempt_csv}\n"
            f"OFFLINE={'True' if is_offline else 'False'}\n"
            f"DELAY_MS={delay_ms}\n"
            f"JITTER_MS={jitter_ms}\n"
            f"UP_LOSS_PCT={fmt_num(up_loss_pct, 2)}\n"
            f"DOWN_LOSS_PCT={fmt_num(down_loss_pct, 2)}\n"
            f"UP_BYTES_PER_SEC={up_bps}\n"
            f"DOWN_BYTES_PER_SEC={down_bps}\n"
            f"DUPLICATE_PCT={fmt_num(dup_pct, 2)}\n"
            f"REORDER_PCT={fmt_num(reorder_pct, 2)}\n"
            f"AUTO_RESET_SEC={ttl_sec}\n"
        )
        state_b64 = base64.b64encode(state_txt.encode("utf-8")).decode("ascii")
        lines.append(f"echo '{state_b64}' | base64 -d > \"{STATE_FILE}\"")
        if ttl_sec > 0:
            lines.append("NOW_EP=$(date +%s 2>/dev/null || echo 0)")
            lines.append(f'echo "EXPIRE_EPOCH=$((NOW_EP + {ttl_sec}))" >> "{STATE_FILE}"')
            wd_token = uuid.uuid4().hex
            lines.append(f"echo '{wd_token}' > \"{WATCHDOG_TOKEN_FILE}\"")
            lines.append(
                f'setsid sh -c \'echo $$ > "{WATCHDOG_PID_FILE}"; sleep {ttl_sec}; "{CLEANUP_SCRIPT}" "{wd_token}"\' </dev/null >/dev/null 2>&1 &'
            )
        else:
            lines.append(f'echo "EXPIRE_EPOCH=0" >> "{STATE_FILE}"')
        lines.append("echo APPLY_OK")

        with self.apply_lock:
            # 防止波动停止瞬间残余线程在 Reset 之后反手把弱网规则刷回设备
            if from_wave and (self._wave_stop.is_set() or self.stop_event.is_set()):
                return 0
            res, elapsed_ms = self._run_root_script(serial, "\n".join(lines), timeout=12.0)
            if res.returncode != 0 or "APPLY_OK" not in (res.stdout or ""):
                raise RuntimeError(f"弱网规则下发失败：{res.stdout.strip()}")

        with self.data_lock:
            self.state = {
                "profile": profile_id,
                "title": title,
                "offline": is_offline,
                "delay_ms": delay_ms,
                "jitter_ms": jitter_ms,
                "up_loss_pct": up_loss_pct,
                "down_loss_pct": down_loss_pct,
                "up_bps": up_bps,
                "down_bps": down_bps,
                "duplicate_pct": dup_pct,
                "reorder_pct": reorder_pct,
                "auto_reset_sec": ttl_sec,
                "expire_epoch": int(time.time() + ttl_sec) if ttl_sec > 0 else 0,
            }
        return elapsed_ms

    def apply_preset(self, preset_id: str, auto_reset_sec: int = 0, from_wave: bool = False, custom_title: str = None):
        pid = str(preset_id or "").strip().lower()
        if pid not in PRESET_MAP:
            raise ValueError(f"未知预设档位：{preset_id}")
        if not from_wave:
            self.stop_wave(reset_network=False)
        p = PRESET_MAP[pid]
        ms = self._apply_weaknet_internal(
            profile_id=f"wave-{pid}" if from_wave else pid,
            title=custom_title or p["name"],
            is_offline=bool(p["offline"]),
            delay_ms=int(p["delay_ms"]),
            jitter_ms=int(p["jitter_ms"]),
            up_loss_pct=float(p["up_loss_pct"]),
            down_loss_pct=float(p["down_loss_pct"]),
            up_bps=int(p["up_bps"]),
            down_bps=int(p["down_bps"]),
            dup_pct=float(p["duplicate_pct"]),
            reorder_pct=float(p["reorder_pct"]),
            ttl_sec=int(auto_reset_sec or 0),
            from_wave=from_wave,
        )
        if not from_wave:
            self._append_log(f"切换预设：{p['name']} ({pid})（生效耗时 {ms}ms）")
        return ms

    def apply_custom(self, params: dict, from_wave: bool = False, profile_id: str = "custom", title: str = "自定义弱网"):
        if not from_wave:
            self.stop_wave(reset_network=False)
        delay_ms = int(params.get("delay_ms") or 0)
        jitter_ms = int(params.get("jitter_ms") or 0)
        up_loss = float(params.get("up_loss_pct") or 0)
        down_loss = float(params.get("down_loss_pct") or 0)
        up_bps = parse_rate_bps(params.get("up_rate", "0"))
        down_bps = parse_rate_bps(params.get("down_rate", "0"))
        dup_pct = float(params.get("duplicate_pct") or 0)
        reorder_pct = float(params.get("reorder_pct") or 0)
        ttl_sec = int(params.get("auto_reset_sec") or 0)

        ms = self._apply_weaknet_internal(
            profile_id=profile_id,
            title=title,
            is_offline=False,
            delay_ms=delay_ms,
            jitter_ms=jitter_ms,
            up_loss_pct=up_loss,
            down_loss_pct=down_loss,
            up_bps=up_bps,
            down_bps=down_bps,
            dup_pct=dup_pct,
            reorder_pct=reorder_pct,
            ttl_sec=ttl_sec,
            from_wave=from_wave,
        )
        if not from_wave:
            self._append_log(
                f"应用自定义：延迟 {delay_ms}±{jitter_ms}ms · 丢包 ↑{up_loss}% ↓{down_loss}% · 限速 ↑{format_rate_human(up_bps) if up_bps else '不限'} ↓{format_rate_human(down_bps) if down_bps else '不限'}（{ms}ms）"
            )
        return ms

    def reset_network(self, from_wave: bool = False):
        if not from_wave:
            self.stop_wave(reset_network=False)
        with self.data_lock:
            serial = self.serial
            iface = self.iface
        if not serial:
            raise RuntimeError("尚未连接目标设备")
        script = (
            build_cleanup_shell(iface, remove_cleanup_script=True)
            + "\n"
            + build_verify_clean_shell()
        )
        with self.apply_lock:
            if from_wave and (self._wave_stop.is_set() or self.stop_event.is_set()):
                # 若由 stop_wave 之外的旧波动循环调入且正在停止，交由主停止路径统一执行最终 reset
                pass
            res, ms = self._run_root_script(serial, script, timeout=12.0)
            if res.returncode != 0 or "RESET_VERIFIED_ALL_CLEAN" not in (res.stdout or ""):
                raise RuntimeError(f"恢复网络或零残留核验失败：{res.stdout.strip()}")
        with self.data_lock:
            self.state = self._normal_state()
        if not from_wave:
            self._append_log(f"已恢复正常网络 · 6大内核与文件维度零残留核验通过（{ms}ms）")
        return ms

    def get_kernel_status_text(self):
        with self.data_lock:
            serial, iface = self.serial, self.iface
        if not serial:
            raise RuntimeError("尚未连接目标设备")
        script = f"""
echo "=== STATE ==="
if [ -f "{STATE_FILE}" ]; then cat "{STATE_FILE}"; else echo "INACTIVE"; fi
echo "=== WATCHDOG ==="
if [ -f "{WATCHDOG_PID_FILE}" ]; then
  WPID=$(cat "{WATCHDOG_PID_FILE}" 2>/dev/null)
  if [ -n "$WPID" ] && kill -0 "$WPID" 2>/dev/null; then
    NOW_E=$(date +%s 2>/dev/null || echo 0)
    EXP_E=$(grep '^EXPIRE_EPOCH=' "{STATE_FILE}" 2>/dev/null | cut -d= -f2)
    if [ -n "$EXP_E" ] && [ "$EXP_E" -gt 0 ] 2>/dev/null && [ "$NOW_E" -gt 0 ] 2>/dev/null; then
      REM=$((EXP_E - NOW_E)); [ "$REM" -lt 0 ] && REM=0
      echo "RUNNING PID=$WPID (约剩余 ${{REM}}s 自动恢复)"
    else
      echo "RUNNING PID=$WPID"
    fi
  else
    echo "NOT_RUNNING"
  fi
else
  echo "NONE"
fi
echo "=== TC QDISC ({iface}) ==="
tc qdisc show dev "{iface}"
echo "=== TC CLASS STATS ({iface}) ==="
tc -s class show dev "{iface}" 2>/dev/null | awk '/^class htb 1:10 /{{s=1; print "[ADB豁免通道] " $0; next}} /^class htb 1:20 /{{s=1; print "[弱网通道]    " $0; next}} /^class /{{s=0}} s && /Sent /{{print "  " $0}}'
echo "=== IPTABLES RW_IN ==="
iptables -L RW_IN -nvx 2>/dev/null || echo "(未启用)"
echo "=== IP6TABLES RW_IN6 ==="
ip6tables -L RW_IN6 -nvx 2>/dev/null || echo "(IPv6 未启用)"
"""
        res, ms = self._run_root_script(serial, script, timeout=8.0)
        return {"output": res.stdout.strip(), "adb_ms": ms}

    def run_connectivity_test(self, ping_target: str = "", count: int = 4):
        with self.data_lock:
            serial, iface, port = self.serial, self.iface, self.adb_port
        if not serial:
            raise RuntimeError("尚未连接目标设备")
        count = max(1, min(15, int(count or 4)))
        target = (ping_target or "").strip()
        if not target:
            gw = self._run_adb(["-s", serial, "shell", f"ip route show table {iface} 2>/dev/null | grep '^default' | head -n 1"], timeout=5.0)
            m = re.search(r"via\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", gw.stdout or "")
            if m:
                target = m.group(1)
            else:
                gw2 = self._run_adb(["-s", serial, "shell", "ip route show table all 2>/dev/null | grep '^default via' | head -n 1"], timeout=5.0)
                m2 = re.search(r"via\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", gw2.stdout or "")
                target = m2.group(1) if m2 else "192.168.1.1"
        if not re.fullmatch(r"[a-zA-Z0-9._:-]+", target):
            raise ValueError(f"非法 Ping 目标：{target}")

        t0 = time.perf_counter()
        self._run_adb(["-s", serial, "shell", "echo adb_ok"], timeout=5.0)
        adb_ms = int(round((time.perf_counter() - t0) * 1000))

        ping_res = self._run_adb(["-s", serial, "shell", f"ping -c {count} -W 2 {target}"], timeout=count * 3 + 5)
        return {
            "target": target,
            "adb_port": port,
            "adb_ms": adb_ms,
            "ping_output": (ping_res.stdout or "").strip(),
        }

    # ---------- 波动模式引擎 ----------

    def start_wave(self, cfg: dict):
        mode = str(cfg.get("mode", "dip-bytes")).strip().lower()
        if mode not in ("dip-bytes", "elevator", "subway", "custom"):
            raise ValueError(f"不支持的波动模式：{mode}")

        high_bps = parse_rate_bps(cfg.get("high_rate", "0"))
        low_min_bps = parse_rate_bps(cfg.get("low_rate_min", "200B"))
        low_max_bps = parse_rate_bps(cfg.get("low_rate_max", "800B"))
        high_min_sec = int(cfg.get("high_min_sec", 8))
        high_max_sec = int(cfg.get("high_max_sec", 15))
        low_min_sec = int(cfg.get("low_min_sec", 5))
        low_max_sec = int(cfg.get("low_max_sec", 12))
        low_delay_ms = int(cfg.get("low_delay_ms", 550))
        low_jitter_ms = int(cfg.get("low_jitter_ms", 150))
        low_loss_pct = float(cfg.get("low_loss_pct", 6.0))
        duration_sec = int(cfg.get("duration_sec", 0))

        if low_min_bps < 64 or low_max_bps < low_min_bps:
            raise ValueError("低谷速率范围非法（最低 64 B/s，且上限需 >= 下限）")
        if high_min_sec < 2 or high_max_sec < high_min_sec or low_min_sec < 2 or low_max_sec < low_min_sec:
            raise ValueError("阶段持续时长非法（需 >= 2 秒且上限 >= 下限）")
        if not (0 <= duration_sec <= 86400):
            raise ValueError("总时长范围应为 0~86400 秒")

        self.stop_wave(reset_network=False)
        self._wave_stop.clear()

        parsed_cfg = {
            "mode": mode,
            "high_bps": high_bps,
            "low_min_bps": low_min_bps,
            "low_max_bps": low_max_bps,
            "high_min_sec": high_min_sec,
            "high_max_sec": high_max_sec,
            "low_min_sec": low_min_sec,
            "low_max_sec": low_max_sec,
            "low_delay_ms": low_delay_ms,
            "low_jitter_ms": low_jitter_ms,
            "low_loss_pct": low_loss_pct,
            "duration_sec": duration_sec,
        }

        with self.data_lock:
            self.wave["running"] = True
            self.wave["mode"] = mode
            self.wave["step_idx"] = 0
            self.wave["phase_label"] = "启动中..."
            self.wave["phase_kind"] = "normal"
            self.wave["total_end_ts"] = (time.time() + duration_sec) if duration_sec > 0 else 0.0

        self._append_log(f"启动波动模式：{mode}" + (f"（限时 {duration_sec}s）" if duration_sec > 0 else "（持续循环）"))
        self._wave_thread = threading.Thread(target=self._wave_loop, args=(parsed_cfg,), daemon=True)
        self._wave_thread.start()

    def stop_wave(self, reset_network: bool = True):
        with self.data_lock:
            was_running = self.wave["running"]
        self._wave_stop.set()
        if self._wave_thread and self._wave_thread.is_alive() and threading.current_thread() is not self._wave_thread:
            self._wave_thread.join(timeout=15.0)
        with self.data_lock:
            self.wave["running"] = False
            self.wave["phase_label"] = "未运行"
            self.wave["phase_kind"] = "normal"
            self.wave["phase_end_ts"] = 0.0
            self.wave["total_end_ts"] = 0.0
        if was_running:
            self._append_log("波动模式已停止")
            if reset_network and self.serial:
                try:
                    self.reset_network(from_wave=True)
                    self._append_log("已自动恢复正常网络")
                except Exception as exc:
                    self._append_log(f"自动恢复失败：{exc}")

    def _set_wave_phase(self, step: int, label: str, kind: str, dur: int):
        with self.data_lock:
            self.wave["step_idx"] = step
            self.wave["phase_label"] = label
            self.wave["phase_kind"] = kind
            self.wave["phase_end_ts"] = time.time() + dur

    def _wave_loop(self, cfg: dict):
        mode = cfg["mode"]
        deadline = (time.time() + cfg["duration_sec"]) if cfg["duration_sec"] > 0 else 0.0
        step = 0
        try:
            while not self._wave_stop.is_set() and not self.stop_event.is_set():
                if deadline and time.time() >= deadline:
                    break
                step += 1

                if mode in ("dip-bytes", "custom"):
                    is_low = (step % 2 == 0)
                    if not is_low:
                        dur = random.randint(cfg["high_min_sec"], cfg["high_max_sec"])
                        if deadline:
                            dur = min(dur, max(1, int(deadline - time.time())))
                        if cfg["high_bps"] <= 0:
                            self.reset_network(from_wave=True)
                            self._set_wave_phase(step, "正常网络", "normal", dur)
                            self._append_log(f"阶段 #{step}：正常网络（{dur}s）")
                        else:
                            label = f"高态 {format_rate_human(cfg['high_bps'])}"
                            self.apply_custom({
                                "delay_ms": 40,
                                "jitter_ms": 15,
                                "up_loss_pct": 0,
                                "down_loss_pct": 0,
                                "up_rate": f"{cfg['high_bps']}B",
                                "down_rate": f"{cfg['high_bps']}B",
                                "auto_reset_sec": dur + 30,
                            }, from_wave=True, profile_id="wave-high", title=f"波动-{label}")
                            self._set_wave_phase(step, label, "weak", dur)
                            self._append_log(f"阶段 #{step}：{label}（{dur}s）")
                    else:
                        dur = random.randint(cfg["low_min_sec"], cfg["low_max_sec"])
                        if deadline:
                            dur = min(dur, max(1, int(deadline - time.time())))
                        rate = random.randint(cfg["low_min_bps"], cfg["low_max_bps"])
                        label = f"骤降低谷 {format_rate_human(rate)}"
                        self.apply_custom({
                            "delay_ms": cfg["low_delay_ms"],
                            "jitter_ms": cfg["low_jitter_ms"],
                            "up_loss_pct": cfg["low_loss_pct"],
                            "down_loss_pct": cfg["low_loss_pct"],
                            "up_rate": f"{rate}B",
                            "down_rate": f"{rate}B",
                            "auto_reset_sec": dur + 30,
                        }, from_wave=True, profile_id="wave-dip", title=f"波动-{label}")
                        self._set_wave_phase(step, label, "dip", dur)
                        self._append_log(f"阶段 #{step}：{label} · {cfg['low_delay_ms']}ms · {cfg['low_loss_pct']}%丢包（{dur}s）")

                elif mode == "elevator":
                    seq = (step - 1) % 5
                    if seq == 0:
                        dur = random.randint(6, 10)
                        self.reset_network(from_wave=True)
                        self._set_wave_phase(step, "室外正常网络", "normal", dur)
                        self._append_log(f"电梯 #{step}：室外正常网络（{dur}s）")
                    elif seq == 1:
                        dur = random.randint(4, 7)
                        self.apply_preset("4g-weak", auto_reset_sec=dur + 30, from_wave=True, custom_title="波动-电梯衰减(弱4G)")
                        self._set_wave_phase(step, "信号衰减 (弱 4G)", "weak", dur)
                        self._append_log(f"电梯 #{step}：信号衰减 4g-weak（{dur}s）")
                    elif seq == 2:
                        dur = random.randint(5, 10)
                        rate = random.randint(250, 700)
                        label = f"轿厢几百 B/s ({format_rate_human(rate)})"
                        self.apply_custom({
                            "delay_ms": 650,
                            "jitter_ms": 200,
                            "up_loss_pct": 8,
                            "down_loss_pct": 8,
                            "up_rate": f"{rate}B",
                            "down_rate": f"{rate}B",
                            "auto_reset_sec": dur + 30,
                        }, from_wave=True, profile_id="wave-dip", title=f"波动-{label}")
                        self._set_wave_phase(step, label, "dip", dur)
                        self._append_log(f"电梯 #{step}：{label}（{dur}s）")
                    elif seq == 3:
                        dur = random.randint(3, 5)
                        self.apply_preset("offline", auto_reset_sec=dur + 30, from_wave=True, custom_title="波动-电梯短暂断网")
                        self._set_wave_phase(step, "电梯井短暂断网", "offline", dur)
                        self._append_log(f"电梯 #{step}：短暂黑洞断网（{dur}s）")
                    else:
                        dur = random.randint(4, 6)
                        self.apply_preset("2g", auto_reset_sec=dur + 30, from_wave=True, custom_title="波动-出梯爬坡(2G)")
                        self._set_wave_phase(step, "出梯爬坡恢复 (2G)", "weak", dur)
                        self._append_log(f"电梯 #{step}：出梯爬坡 2g（{dur}s）")

                elif mode == "subway":
                    pool = [
                        ("normal", "站台正常网", "normal"),
                        ("4g-weak", "弱 4G 区间", "weak"),
                        ("3g", "3G 区间", "weak"),
                        ("2g", "2G 隧道", "weak"),
                        ("crawl", "几百 B/s 隧道 (500B/s)", "dip"),
                        ("high-loss", "高丢包区", "weak"),
                        ("starve", "极限窒息 (200B/s)", "dip"),
                    ]
                    pid, label, kind = random.choice(pool)
                    dur = random.randint(6, 12)
                    if deadline:
                        dur = min(dur, max(1, int(deadline - time.time())))
                    if pid == "normal":
                        self.reset_network(from_wave=True)
                    else:
                        self.apply_preset(pid, auto_reset_sec=dur + 30, from_wave=True, custom_title=f"波动-地铁({label})")
                    self._set_wave_phase(step, label, kind, dur)
                    self._append_log(f"地铁 #{step}：{label}（{dur}s）")

                wait_until = time.time() + dur
                while time.time() < wait_until:
                    if self._wave_stop.is_set() or self.stop_event.is_set():
                        break
                    if deadline and time.time() >= deadline:
                        break
                    time.sleep(0.15)
        except Exception as exc:
            self._append_log(f"波动异常停止：{exc}")
        finally:
            auto_ended = not self._wave_stop.is_set() and not self.stop_event.is_set()
            with self.data_lock:
                self.wave["running"] = False
                self.wave["phase_label"] = "未运行"
                self.wave["phase_kind"] = "normal"
                self.wave["phase_end_ts"] = 0.0
                self.wave["total_end_ts"] = 0.0
            if auto_ended and self.serial:
                self._append_log("波动定时结束，自动恢复正常网络")
                try:
                    self.reset_network(from_wave=True)
                except Exception as exc:
                    self._append_log(f"自动恢复失败：{exc}")

    # ---------- 1Hz 实时流量采集线程 ----------

    def _probe_once(self, serial: str, iface: str, adb_port: int):
        script = (
            f'echo "===DEV==="\n'
            f'grep "^[[:space:]]*{iface}:" /proc/net/dev 2>/dev/null || true\n'
            f'echo "===TC==="\n'
            f'tc -s class show dev "{iface}" 2>/dev/null | awk \'BEGIN{{c=""}} /^class htb 1:10 /{{c="10"; next}} /^class htb 1:20 /{{c="20"; next}} /^class /{{c=""}} c!="" && /Sent /{{gsub(/,/, "", $7); print c, $2, $4, $7}}\'\n'
            f'echo "===IPT==="\n'
            f'iptables -L RW_IN -nvx 2>/dev/null || true\n'
            f'echo "===SS==="\n'
            f'ss -tin "( sport = :{adb_port} or dport = :{adb_port} )" 2>/dev/null || true\n'
            f'echo "===STATE==="\n'
            f'if [ -f "{STATE_FILE}" ]; then cat "{STATE_FILE}"; else echo "PROFILE=normal"; fi\n'
        )
        res, adb_ms = self._run_root_script(serial, script, timeout=5.0)
        if res.returncode != 0:
            raise RuntimeError(res.stdout.strip() or f"adb exit={res.returncode}")

        sample = {
            "ts": time.time(),
            "adb_ms": adb_ms,
            "dev_rx": 0,
            "dev_tx": 0,
            "tc_adb_tx": -1,
            "tc_biz_tx": -1,
            "tc_biz_drop": 0,
            "ipt_adb_rx": 0,
            "ipt_biz_pass_rx": -1,
            "ipt_biz_drop_pkts": 0,
            "ss_tx": 0,
            "ss_rx": 0,
            "state": self._normal_state(),
        }

        section = ""
        port_pat_d = re.compile(rf"\bdpt:{adb_port}\b")
        port_pat_s = re.compile(rf"\bspt:{adb_port}\b")

        for line in (res.stdout or "").splitlines():
            t = line.strip()
            if not t:
                continue
            m_sec = re.fullmatch(r"===(DEV|TC|IPT|SS|STATE)===", t)
            if m_sec:
                section = m_sec.group(1)
                continue

            if section == "DEV":
                m_dev = re.match(rf"^{re.escape(iface)}:\s*(.+)$", t)
                if m_dev:
                    cols = m_dev.group(1).split()
                    if len(cols) >= 9:
                        sample["dev_rx"] = int(cols[0])
                        sample["dev_tx"] = int(cols[8])
            elif section == "TC":
                m_tc = re.match(r"^(10|20)\s+(\d+)\s+(\d+)\s+(\d+)", t)
                if m_tc:
                    if m_tc.group(1) == "10":
                        sample["tc_adb_tx"] = int(m_tc.group(2))
                    else:
                        sample["tc_biz_tx"] = int(m_tc.group(2))
                        sample["tc_biz_drop"] = int(m_tc.group(4))
            elif section == "IPT":
                m_ipt = re.match(r"^(\d+)\s+(\d+)\s+(RETURN|DROP)\s+(.*)$", t)
                if m_ipt:
                    pkts, bts, target, rest = int(m_ipt.group(1)), int(m_ipt.group(2)), m_ipt.group(3), m_ipt.group(4)
                    if target == "RETURN" and (port_pat_d.search(rest) or port_pat_s.search(rest)):
                        sample["ipt_adb_rx"] += bts
                    elif target == "RETURN":
                        sample["ipt_biz_pass_rx"] = bts
                    elif target == "DROP":
                        sample["ipt_biz_drop_pkts"] += pkts
            elif section == "SS":
                m_ack = re.search(r"bytes_acked:(\d+)", t)
                if m_ack:
                    sample["ss_tx"] += int(m_ack.group(1))
                m_rcv = re.search(r"bytes_received:(\d+)", t)
                if m_rcv:
                    sample["ss_rx"] += int(m_rcv.group(1))
            elif section == "STATE" and "=" in t:
                k, v = t.split("=", 1)
                st = sample["state"]
                if k == "PROFILE":
                    st["profile"] = v
                elif k == "TITLE":
                    st["title"] = v
                elif k == "OFFLINE":
                    st["offline"] = v.lower() == "true"
                elif k == "DELAY_MS":
                    st["delay_ms"] = int(float(v or 0))
                elif k == "JITTER_MS":
                    st["jitter_ms"] = int(float(v or 0))
                elif k == "UP_LOSS_PCT":
                    st["up_loss_pct"] = float(v or 0)
                elif k == "DOWN_LOSS_PCT":
                    st["down_loss_pct"] = float(v or 0)
                elif k == "UP_BYTES_PER_SEC":
                    st["up_bps"] = int(float(v or 0))
                elif k == "DOWN_BYTES_PER_SEC":
                    st["down_bps"] = int(float(v or 0))
                elif k == "AUTO_RESET_SEC":
                    st["auto_reset_sec"] = int(float(v or 0))
                elif k == "EXPIRE_EPOCH":
                    st["expire_epoch"] = int(float(v or 0))

        return sample

    def _poll_loop(self):
        while not self.stop_event.is_set():
            loop_t0 = time.monotonic()
            with self.data_lock:
                serial, iface, port = self.serial, self.iface, self.adb_port

            if serial:
                try:
                    cur = self._probe_once(serial, iface, port)
                    with self.data_lock:
                        if serial != self.serial:
                            continue
                        self.online = True
                        self.last_error = ""
                        self.state = cur["state"]

                        prev = self._prev_sample
                        self._prev_sample = cur
                        if prev is not None:
                            dt = max(0.25, cur["ts"] - prev["ts"])
                            dev_rx_bps = max(0.0, (cur["dev_rx"] - prev["dev_rx"]) / dt) if cur["dev_rx"] >= prev["dev_rx"] else 0.0
                            dev_tx_bps = max(0.0, (cur["dev_tx"] - prev["dev_tx"]) / dt) if cur["dev_tx"] >= prev["dev_tx"] else 0.0

                            st = cur["state"]
                            is_offline = bool(st["offline"])

                            if is_offline:
                                biz_rx_bps = 0.0
                                adb_rx_bps = max(0.0, (cur["ipt_adb_rx"] - prev["ipt_adb_rx"]) / dt) if cur["ipt_adb_rx"] >= prev["ipt_adb_rx"] else 0.0
                            elif cur["ipt_biz_pass_rx"] >= 0 and prev["ipt_biz_pass_rx"] >= 0 and cur["ipt_biz_pass_rx"] >= prev["ipt_biz_pass_rx"]:
                                biz_rx_bps = (cur["ipt_biz_pass_rx"] - prev["ipt_biz_pass_rx"]) / dt
                                adb_rx_bps = max(0.0, (cur["ipt_adb_rx"] - prev["ipt_adb_rx"]) / dt) if cur["ipt_adb_rx"] >= prev["ipt_adb_rx"] else 0.0
                            else:
                                adb_rx_bps = max(0.0, (cur["ss_rx"] - prev["ss_rx"]) / dt) if cur["ss_rx"] >= prev["ss_rx"] else 0.0
                                biz_rx_bps = max(0.0, dev_rx_bps - adb_rx_bps)

                            if is_offline:
                                biz_tx_bps = 0.0
                                adb_tx_bps = max(0.0, (cur["tc_adb_tx"] - prev["tc_adb_tx"]) / dt) if (cur["tc_adb_tx"] >= 0 and prev["tc_adb_tx"] >= 0 and cur["tc_adb_tx"] >= prev["tc_adb_tx"]) else 0.0
                            elif cur["tc_biz_tx"] >= 0 and prev["tc_biz_tx"] >= 0 and cur["tc_biz_tx"] >= prev["tc_biz_tx"]:
                                biz_tx_bps = (cur["tc_biz_tx"] - prev["tc_biz_tx"]) / dt
                                adb_tx_bps = max(0.0, (cur["tc_adb_tx"] - prev["tc_adb_tx"]) / dt) if (cur["tc_adb_tx"] >= 0 and prev["tc_adb_tx"] >= 0 and cur["tc_adb_tx"] >= prev["tc_adb_tx"]) else 0.0
                            else:
                                adb_tx_bps = max(0.0, (cur["ss_tx"] - prev["ss_tx"]) / dt) if cur["ss_tx"] >= prev["ss_tx"] else 0.0
                                biz_tx_bps = max(0.0, dev_tx_bps - adb_tx_bps)

                            drop_rx_delta = max(0, cur["ipt_biz_drop_pkts"] - prev["ipt_biz_drop_pkts"]) if cur["ipt_biz_drop_pkts"] >= prev["ipt_biz_drop_pkts"] else 0
                            drop_tx_delta = max(0, cur["tc_biz_drop"] - prev["tc_biz_drop"]) if cur["tc_biz_drop"] >= prev["tc_biz_drop"] else 0
                            phase_kind = classify_phase_kind(st["profile"], is_offline, st["up_bps"], st["down_bps"])

                            self.history.append({
                                "ts": round(cur["ts"], 2),
                                "time_str": datetime.fromtimestamp(cur["ts"]).strftime("%H:%M:%S"),
                                "biz_rx_bps": round(biz_rx_bps, 1),
                                "biz_tx_bps": round(biz_tx_bps, 1),
                                "adb_rx_bps": round(adb_rx_bps, 1),
                                "adb_tx_bps": round(adb_tx_bps, 1),
                                "dev_rx_bps": round(dev_rx_bps, 1),
                                "dev_tx_bps": round(dev_tx_bps, 1),
                                "limit_up_bps": st["up_bps"],
                                "limit_down_bps": st["down_bps"],
                                "drop_rx_delta": drop_rx_delta,
                                "drop_tx_delta": drop_tx_delta,
                                "adb_ms": cur["adb_ms"],
                                "phase_kind": phase_kind,
                                "profile": st["profile"],
                                "title": st["title"],
                            })
                except Exception as exc:
                    with self.data_lock:
                        self.online = False
                        self.last_error = str(exc)

            elapsed = time.monotonic() - loop_t0
            self.stop_event.wait(max(0.15, 1.0 - elapsed))

    def get_snapshot(self):
        now = time.time()
        with self.data_lock:
            wave_info = {
                "running": self.wave["running"],
                "mode": self.wave["mode"],
                "phase_label": self.wave["phase_label"],
                "phase_kind": self.wave["phase_kind"],
                "step_idx": self.wave["step_idx"],
                "phase_remaining_sec": max(0, int(round(self.wave["phase_end_ts"] - now))) if self.wave["running"] and self.wave["phase_end_ts"] > 0 else 0,
                "total_remaining_sec": max(0, int(round(self.wave["total_end_ts"] - now))) if self.wave["running"] and self.wave["total_end_ts"] > 0 else 0,
                "logs": list(self.wave["logs"]),
            }
            return {
                "device": {
                    "serial": self.serial,
                    "iface": self.iface,
                    "ifaces": list(self.available_ifaces),
                    "adb_port": self.adb_port,
                    "extra_exempt_ports": list(self.extra_exempt_ports),
                    "online": self.online,
                    "last_error": self.last_error,
                },
                "state": dict(self.state),
                "wave": wave_info,
                "presets": [{k: p[k] for k in ("id", "name", "summary", "kind")} for p in PRESETS],
                "history": list(self.history),
            }

    def shutdown(self):
        self.stop_wave(reset_network=True)
        self.stop_event.set()


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="zh-CN" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Android 弱网测试控制台 · Ruowang Studio</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400..800&display=swap" rel="stylesheet">
<script>
  (function() {
    try {
      var saved = localStorage.getItem('rw_theme');
      var sysLight = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches;
      var theme = saved || (sysLight ? 'light' : 'dark');
      document.documentElement.setAttribute('data-theme', theme);
    } catch (e) {}
  })();
</script>
<style>
  /* ==================== 双主题语义设计系统 ==================== */
  :root, [data-theme="dark"] {
    color-scheme: dark;
    --bg: #070b14;
    --bg-glow: radial-gradient(ellipse 80% 420px at 50% -120px, rgba(37, 99, 235, 0.20), rgba(6, 182, 212, 0.06) 55%, transparent 80%);
    --surface: rgba(15, 23, 42, 0.84);
    --surface-solid: #0f172a;
    --surface-2: #131e33;
    --surface-3: #192742;
    --input-bg: #090f1d;
    --code-bg: #060a13;
    --border: rgba(148, 163, 184, 0.14);
    --border-strong: rgba(148, 163, 184, 0.26);
    --card-shadow: 0 1px 0 inset rgba(255, 255, 255, 0.04), 0 10px 30px -10px rgba(0, 0, 0, 0.55);
    --hover-shadow: 0 8px 24px -6px rgba(0, 0, 0, 0.6);

    --text: #f1f5f9;
    --text-2: #cbd5e1;
    --muted: #8b9bb4;
    --subtle: #64748b;

    --blue: #3b82f6;
    --blue-text: #60a5fa;
    --blue-soft: rgba(59, 130, 246, 0.14);

    --cyan: #06b6d4;
    --cyan-text: #22d3ee;
    --cyan-soft: rgba(6, 182, 212, 0.14);

    --green: #10b981;
    --green-text: #34d399;
    --green-soft: rgba(16, 185, 129, 0.14);

    --amber: #f59e0b;
    --amber-text: #fbbf24;
    --amber-soft: rgba(245, 158, 11, 0.15);

    --orange: #f97316;
    --orange-text: #fb923c;
    --orange-soft: rgba(249, 115, 22, 0.16);

    --red: #ef4444;
    --red-text: #f87171;
    --red-soft: rgba(239, 68, 68, 0.16);

    --purple: #a855f7;
    --purple-text: #c084fc;
    --purple-soft: rgba(168, 85, 247, 0.16);

    --seg-bg: #080d19;
    --seg-active: #1e3252;
    --seg-active-text: #ffffff;
    --tooltip-bg: rgba(11, 17, 32, 0.96);
    --modal-mask: rgba(2, 6, 23, 0.74);
  }

  [data-theme="light"] {
    color-scheme: light;
    --bg: #f3f6fc;
    --bg-glow: radial-gradient(ellipse 80% 380px at 50% -110px, rgba(59, 130, 246, 0.12), rgba(6, 182, 212, 0.05) 55%, transparent 80%);
    --surface: rgba(255, 255, 255, 0.94);
    --surface-solid: #ffffff;
    --surface-2: #f8fafc;
    --surface-3: #eef2f8;
    --input-bg: #f8fafc;
    --code-bg: #f1f5f9;
    --border: rgba(15, 23, 42, 0.09);
    --border-strong: rgba(15, 23, 42, 0.18);
    --card-shadow: 0 1px 3px rgba(15, 23, 42, 0.03), 0 8px 24px -6px rgba(15, 23, 42, 0.06);
    --hover-shadow: 0 10px 26px -6px rgba(15, 23, 42, 0.11);

    --text: #0f172a;
    --text-2: #334155;
    --muted: #5b6b82;
    --subtle: #8494a9;

    --blue: #2563eb;
    --blue-text: #1d4ed8;
    --blue-soft: rgba(37, 99, 235, 0.10);

    --cyan: #0891b2;
    --cyan-text: #0e7490;
    --cyan-soft: rgba(8, 145, 178, 0.10);

    --green: #059669;
    --green-text: #047857;
    --green-soft: rgba(5, 150, 105, 0.11);

    --amber: #d97706;
    --amber-text: #b45309;
    --amber-soft: rgba(217, 119, 6, 0.12);

    --orange: #ea580c;
    --orange-text: #c2410c;
    --orange-soft: rgba(234, 88, 12, 0.12);

    --red: #dc2626;
    --red-text: #b91c1c;
    --red-soft: rgba(220, 38, 38, 0.11);

    --purple: #7c3aed;
    --purple-text: #6d28d9;
    --purple-soft: rgba(124, 58, 237, 0.11);

    --seg-bg: #eaeff7;
    --seg-active: #ffffff;
    --seg-active-text: #0f172a;
    --tooltip-bg: rgba(255, 255, 255, 0.97);
    --modal-mask: rgba(15, 23, 42, 0.42);
  }

  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; min-height: 100vh; }
  body {
    background-color: var(--bg);
    background-image: var(--bg-glow);
    background-repeat: no-repeat;
    color: var(--text);
    font-family: "Plus Jakarta Sans", "JetBrains Mono", "PingFang SC", "Microsoft YaHei", system-ui, -apple-system, "Segoe UI", sans-serif;
    font-size: 13px;
    line-height: 1.5;
    transition: background-color .22s ease, color .22s ease;
    -webkit-font-smoothing: antialiased;
  }
  button, input, select, textarea {
    font-family: inherit;
  }
  .mono {
    font-family: "Plus Jakarta Sans", "JetBrains Mono", "PingFang SC", "Microsoft YaHei", system-ui, -apple-system, "Segoe UI", sans-serif;
    font-variant-numeric: tabular-nums;
    font-feature-settings: "tnum" 1;
  }
  pre.code-out {
    font-family: "JetBrains Mono", "Cascadia Code", Consolas, "SFMono-Regular", ui-monospace, monospace;
  }
  svg.ico { width: 15px; height: 15px; stroke: currentColor; fill: none; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }

  .wrap { max-width: 1420px; margin: 0 auto; padding: 16px 20px 36px; }

  /* ==================== 顶栏与设备连接栏 ==================== */
  .header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--surface); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px);
    border: 1px solid var(--border); border-radius: 16px; padding: 12px 18px;
    box-shadow: var(--card-shadow); margin-bottom: 12px;
  }
  .brand-left { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
  .logo-box {
    width: 36px; height: 36px; border-radius: 10px;
    background: linear-gradient(135deg, #2563eb, #06b6d4);
    color: #fff; display: inline-flex; align-items: center; justify-content: center;
    box-shadow: 0 4px 14px rgba(37, 99, 235, 0.35);
  }
  .brand-title { font-weight: 700; font-size: 15.5px; letter-spacing: -0.01em; display: flex; align-items: center; gap: 8px; }
  .brand-sub { font-size: 11.5px; color: var(--muted); font-weight: 400; }

  .status-pills { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-left: 4px; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px;
    font-size: 12px; font-weight: 600; background: var(--surface-2); border: 1px solid var(--border); color: var(--text-2);
  }
  .dot {
    width: 8px; height: 8px; border-radius: 50%; background: var(--green);
    box-shadow: 0 0 0 3px var(--green-soft); transition: .2s;
  }
  .dot.offline { background: var(--red); box-shadow: 0 0 0 3px var(--red-soft); }

  .header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  .device-bar {
    display: flex; flex-wrap: wrap; align-items: flex-end; gap: 10px;
    background: var(--surface); backdrop-filter: blur(12px);
    border: 1px solid var(--border); border-radius: 14px; padding: 11px 16px;
    box-shadow: var(--card-shadow); margin-bottom: 14px;
  }
  .d-group { display: flex; flex-direction: column; gap: 4px; flex: 1 1 160px; min-width: 135px; }
  .d-group.sm { flex: 0 1 130px; min-width: 110px; }
  .d-group label { font-size: 11px; font-weight: 600; color: var(--muted); display: flex; align-items: center; gap: 4px; }
  .d-btns { display: flex; align-items: center; gap: 8px; padding-bottom: 1px; }

  /* ==================== 表单与按钮组件 ==================== */
  input, select {
    background: var(--input-bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 9px; padding: 7px 10px; font-size: 12.5px; outline: none;
    transition: border-color .16s, box-shadow .16s, background-color .2s;
    height: 34px;
  }
  input::placeholder { color: var(--subtle); }
  input:hover, select:hover { border-color: var(--border-strong); }
  input:focus, select:focus { border-color: var(--blue); box-shadow: 0 0 0 3px var(--blue-soft); }

  button {
    cursor: pointer; border: 1px solid var(--border); border-radius: 9px; padding: 0 12px; height: 34px;
    background: var(--surface-2); color: var(--text); font-weight: 600; font-size: 12.5px;
    display: inline-flex; align-items: center; justify-content: center; gap: 6px;
    transition: transform .1s ease, border-color .16s, background-color .16s, box-shadow .16s;
    white-space: nowrap;
  }
  button:hover:not(:disabled) { border-color: var(--border-strong); background: var(--surface-3); }
  button:active:not(:disabled) { transform: translateY(1px); }
  button:disabled { opacity: .48; cursor: not-allowed; }

  .btn-primary {
    background: linear-gradient(180deg, #3b82f6, #2563eb); border-color: #2563eb; color: #fff;
    box-shadow: 0 2px 10px rgba(37, 99, 235, 0.28);
  }
  .btn-primary:hover:not(:disabled) { background: linear-gradient(180deg, #60a5fa, #2563eb); border-color: #3b82f6; }

  .btn-green {
    background: linear-gradient(180deg, #10b981, #059669); border-color: #059669; color: #fff;
    box-shadow: 0 2px 10px rgba(16, 185, 129, 0.28);
  }
  .btn-green:hover:not(:disabled) { background: linear-gradient(180deg, #34d399, #059669); border-color: #10b981; }

  .btn-purple {
    background: linear-gradient(180deg, #9333ea, #7e22ce); border-color: #7e22ce; color: #fff;
    box-shadow: 0 2px 10px rgba(147, 51, 234, 0.28);
  }
  .btn-purple:hover:not(:disabled) { background: linear-gradient(180deg, #a855f7, #7e22ce); border-color: #9333ea; }

  .btn-red {
    background: linear-gradient(180deg, #ef4444, #dc2626); border-color: #dc2626; color: #fff;
    box-shadow: 0 2px 10px rgba(239, 68, 68, 0.25);
  }
  .btn-red:hover:not(:disabled) { background: linear-gradient(180deg, #f87171, #dc2626); border-color: #ef4444; }

  .theme-btn { padding: 0 11px; }

  .badge {
    display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px; border-radius: 999px;
    font-size: 11.5px; font-weight: 600; border: 1px solid var(--border); background: var(--surface-2); color: var(--muted);
  }
  .badge.ok { color: var(--green-text); border-color: rgba(16,185,129,.32); background: var(--green-soft); }
  .badge.warn { color: var(--amber-text); border-color: rgba(245,158,11,.35); background: var(--amber-soft); }
  .badge.dip { color: var(--orange-text); border-color: rgba(249,115,22,.38); background: var(--orange-soft); }
  .badge.err { color: var(--red-text); border-color: rgba(239,68,68,.38); background: var(--red-soft); }
  .badge.info { color: var(--blue-text); border-color: rgba(59,130,246,.32); background: var(--blue-soft); }

  /* ==================== 4 张核心 KPI 指标卡 ==================== */
  .kpi-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 14px; }
  @media (max-width: 980px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 540px) { .kpi-grid { grid-template-columns: 1fr; } }

  .kpi {
    position: relative; overflow: hidden;
    background: var(--surface); backdrop-filter: blur(12px);
    border: 1px solid var(--border); border-radius: 15px; padding: 14px 16px;
    box-shadow: var(--card-shadow); display: flex; flex-direction: column; justify-content: space-between;
  }
  .kpi::before {
    content: ""; position: absolute; left: 0; top: 0; right: 0; height: 3px;
    background: var(--kpi-accent, var(--blue)); opacity: .88;
  }
  .kpi-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .kpi-label { color: var(--muted); font-size: 12px; font-weight: 600; display: flex; align-items: center; gap: 6px; }
  .kpi-icon {
    width: 28px; height: 28px; border-radius: 8px; display: inline-flex; align-items: center; justify-content: center;
    background: var(--kpi-soft, var(--blue-soft)); color: var(--kpi-color, var(--blue-text));
  }
  .kpi-val { font-size: 25px; font-weight: 700; letter-spacing: -0.02em; margin: 6px 0 3px; color: var(--kpi-color, var(--text)); }
  .kpi-sub { font-size: 11.5px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .progress-track {
    width: 100%; height: 4px; border-radius: 99px; background: var(--surface-3); overflow: hidden; margin-top: 7px; display: none;
  }
  .progress-bar { height: 100%; border-radius: 99px; background: linear-gradient(90deg, var(--purple), var(--cyan)); transition: width .35s ease; }

  /* ==================== 通用卡片与分段切换 ==================== */
  .card {
    background: var(--surface); backdrop-filter: blur(12px);
    border: 1px solid var(--border); border-radius: 16px; padding: 16px 18px;
    box-shadow: var(--card-shadow); margin-bottom: 14px;
  }
  .card-head {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
    margin-bottom: 12px;
  }
  .card-title { font-weight: 700; font-size: 14.5px; display: flex; align-items: center; gap: 8px; }
  .card-title .title-ico { color: var(--blue-text); }

  .seg {
    display: inline-flex; background: var(--seg-bg); border: 1px solid var(--border);
    border-radius: 10px; padding: 3px; gap: 2px;
  }
  .seg button {
    border: none; background: transparent; height: 27px; padding: 0 11px;
    font-size: 12px; font-weight: 600; color: var(--muted); border-radius: 7px; box-shadow: none;
  }
  .seg button:hover:not(.active) { color: var(--text); background: transparent; }
  .seg button.active {
    background: var(--seg-active); color: var(--seg-active-text);
    box-shadow: 0 1px 4px rgba(0, 0, 0, 0.14);
  }

  /* ==================== 实时网速曲线面板 ==================== */
  .chart-wrap { position: relative; width: 100%; height: 310px; }
  canvas#speedChart {
    width: 100%; height: 100%; display: block; border-radius: 12px;
    border: 1px solid var(--border); cursor: crosshair;
  }
  .tooltip {
    position: absolute; pointer-events: none; display: none; z-index: 20;
    background: var(--tooltip-bg); backdrop-filter: blur(10px);
    border: 1px solid var(--border-strong); border-radius: 11px;
    padding: 10px 12px; font-size: 12px; min-width: 220px;
    box-shadow: var(--hover-shadow); color: var(--text);
  }
  .tip-head {
    display: flex; justify-content: space-between; align-items: center; gap: 8px;
    padding-bottom: 6px; margin-bottom: 6px; border-bottom: 1px solid var(--border);
    font-weight: 700; color: var(--text);
  }
  .tip-row { display: flex; justify-content: space-between; gap: 12px; padding: 1.5px 0; }
  .tip-k { color: var(--muted); display: inline-flex; align-items: center; gap: 5px; }
  .tip-dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }

  .legend {
    display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px;
    margin-top: 10px; font-size: 12px; color: var(--muted); align-items: center;
  }
  .legend-items { display: flex; flex-wrap: wrap; gap: 14px; align-items: center; }
  .lg-item { display: inline-flex; align-items: center; gap: 6px; }
  .lg-line { width: 15px; height: 3px; border-radius: 2px; }
  .lg-box { width: 12px; height: 10px; border-radius: 3px; }

  /* ==================== 下半区双栏工作台 ==================== */
  .main-grid { display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 14px; align-items: start; }
  @media (max-width: 1060px) { .main-grid { grid-template-columns: 1fr; } }

  .preset-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 9px; margin-bottom: 16px; }
  @media (max-width: 640px) { .preset-grid { grid-template-columns: repeat(2, 1fr); } }

  .preset-btn {
    position: relative; height: auto; text-align: left; padding: 11px 12px; border-radius: 12px;
    background: var(--surface-2); border: 1px solid var(--border);
    display: flex; flex-direction: column; align-items: flex-start; gap: 5px;
    white-space: normal;
  }
  .preset-btn:hover { transform: translateY(-1px); box-shadow: var(--hover-shadow); }
  .preset-top { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 6px; }
  .preset-btn .pname { font-weight: 700; font-size: 13px; color: var(--text); }
  .preset-btn .ptag {
    font-size: 10.5px; padding: 1px 6px; border-radius: 5px; font-weight: 600;
    background: var(--surface-3); color: var(--muted);
  }
  .preset-btn.dip .ptag { background: var(--orange-soft); color: var(--orange-text); }
  .preset-btn.offline .ptag { background: var(--red-soft); color: var(--red-text); }
  .preset-btn .pdesc { font-size: 11.5px; color: var(--muted); font-weight: 400; line-height: 1.35; }
  .preset-btn.active {
    border-color: var(--blue); background: var(--blue-soft);
    box-shadow: 0 0 0 1px var(--blue), var(--card-shadow);
  }
  .preset-btn.active.dip { border-color: var(--orange); background: var(--orange-soft); box-shadow: 0 0 0 1px var(--orange); }
  .preset-btn.active.offline { border-color: var(--red); background: var(--red-soft); box-shadow: 0 0 0 1px var(--red); }

  .divider { height: 1px; background: var(--border); margin: 14px 0; }

  .quick-chips { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 10px; }
  .quick-chips span { font-size: 11.5px; color: var(--muted); margin-right: 2px; }
  .chip {
    height: 24px; padding: 0 9px; border-radius: 999px; font-size: 11.5px; font-weight: 600;
    background: var(--surface-2); border: 1px solid var(--border); color: var(--text-2);
  }
  .chip:hover { border-color: var(--blue); color: var(--blue-text); background: var(--blue-soft); }

  .form-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
  @media (max-width: 640px) { .form-grid { grid-template-columns: repeat(2, 1fr); } }
  .field { display: flex; flex-direction: column; gap: 4px; }
  .field label { font-size: 11.5px; font-weight: 600; color: var(--muted); }
  .field input, .field select { width: 100%; }

  /* 波动实验室 */
  .wave-modes { display: grid; grid-template-columns: repeat(2, 1fr); gap: 9px; margin-bottom: 12px; }
  @media (max-width: 520px) { .wave-modes { grid-template-columns: 1fr; } }
  .wmode {
    height: auto; text-align: left; padding: 10px 12px; border-radius: 12px;
    background: var(--surface-2); border: 1px solid var(--border);
    display: flex; flex-direction: column; align-items: flex-start; gap: 3px; white-space: normal;
  }
  .wmode .wt { font-weight: 700; font-size: 13px; color: var(--text); display: flex; align-items: center; gap: 6px; }
  .wmode .wd { font-size: 11.5px; color: var(--muted); font-weight: 400; line-height: 1.35; }
  .wmode.active {
    border-color: var(--purple); background: var(--purple-soft);
    box-shadow: 0 0 0 1px var(--purple);
  }

  .flow-hint {
    display: none; align-items: center; flex-wrap: wrap; gap: 6px;
    padding: 9px 12px; border-radius: 10px; background: var(--surface-2); border: 1px dashed var(--border-strong);
    font-size: 12px; color: var(--text-2); margin-bottom: 10px;
  }

  .log-head {
    display: flex; align-items: center; justify-content: space-between; margin-top: 12px; margin-bottom: 6px;
    font-size: 11.5px; font-weight: 600; color: var(--muted);
  }
  .log-box {
    background: var(--code-bg); border: 1px solid var(--border); border-radius: 11px; padding: 8px 11px;
    height: 165px; overflow-y: auto; font-size: 12px; color: var(--text-2);
  }
  .log-line { padding: 3.5px 0; border-bottom: 1px dashed var(--border); display: flex; gap: 6px; align-items: baseline; }
  .log-line:last-child { border-bottom: none; }
  .log-line.dip { color: var(--orange-text); }
  .log-line.off { color: var(--red-text); }
  .log-line.ok  { color: var(--green-text); }

  /* ==================== 模态框与轻提示 ==================== */
  .modal-mask {
    position: fixed; inset: 0; background: var(--modal-mask); backdrop-filter: blur(4px); z-index: 50;
    display: none; align-items: center; justify-content: center; padding: 16px;
  }
  .modal {
    background: var(--surface-solid); border: 1px solid var(--border-strong); border-radius: 16px;
    width: min(780px, 96vw); max-height: 85vh; display: flex; flex-direction: column;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
  }
  .modal-head {
    display: flex; align-items: center; justify-content: space-between; padding: 14px 18px;
    border-bottom: 1px solid var(--border); font-weight: 700; font-size: 14.5px;
  }
  .modal-body { padding: 16px 18px; overflow: auto; }
  pre.code-out {
    margin: 0; background: var(--code-bg); border: 1px solid var(--border); border-radius: 11px;
    padding: 12px 14px; font-size: 12px; color: var(--text-2); white-space: pre-wrap; word-break: break-all; line-height: 1.55;
  }

  .toast {
    position: fixed; right: 20px; bottom: 20px; z-index: 70;
    background: var(--surface-solid); border: 1px solid var(--blue); color: var(--text);
    padding: 10px 16px; border-radius: 11px; font-size: 13px; font-weight: 600; display: none;
    box-shadow: var(--hover-shadow);
  }
  .toast.err { border-color: var(--red); color: var(--red-text); }
</style>
</head>
<body>
<div class="wrap">
  <!-- 顶部主导航 -->
  <header class="header">
    <div class="brand-left">
      <div class="logo-box" aria-hidden="true">
        <svg class="ico" style="width:20px;height:20px;stroke-width:2.2" viewBox="0 0 24 24"><path d="M2 12h3l2.5-6 4 12 3.5-9 2 3h5"/></svg>
      </div>
      <div>
        <div class="brand-title">
          <span>Android 弱网测试控制台</span>
          <span class="badge info mono" style="font-size:10.5px;">tc + iptables</span>
        </div>
        <div class="brand-sub">全协议网卡级整形 · 字节级极低速 (B/s) · ADB 自动豁免</div>
      </div>
      <div class="status-pills">
        <span class="pill mono"><span id="onlineDot" class="dot"></span><span id="ifaceBadge">未连接</span></span>
        <span id="adbBadge" class="badge ok mono">
          <svg class="ico" style="width:13px;height:13px" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span id="adbBadgeText">豁免: TCP 5555</span>
        </span>
      </div>
    </div>

    <div class="header-actions">
      <button onclick="openPingModal()" title="对比 ADB 控制通道延迟与设备端真实业务 Ping">
        <svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 3"/></svg>
        <span>连通性实测</span>
      </button>
      <button onclick="openStatusModal()" title="查看设备底层 tc 队列、iptables 计数与 watchdog 状态">
        <svg class="ico" viewBox="0 0 24 24"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
        <span>内核详情</span>
      </button>
      <button id="themeToggleBtn" class="theme-btn" onclick="toggleTheme()" title="切换浅色 / 深色外观">
        <span id="themeIconWrap" style="display:inline-flex;"></span>
        <span id="themeLabel">浅色</span>
      </button>
      <button class="btn-green" onclick="doReset()" title="立即清除全部弱网规则与波动任务，恢复默认网络">
        <svg class="ico" viewBox="0 0 24 24"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/></svg>
        <span>一键恢复 (Reset)</span>
      </button>
    </div>
  </header>

  <!-- 独立舒展的目标设备连接条 -->
  <section class="device-bar" aria-label="目标设备设置">
    <div class="d-group">
      <label>
        <svg class="ico" style="width:13px;height:13px" viewBox="0 0 24 24"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>
        <span>已连接 ADB 设备</span>
      </label>
      <select id="devSelect"></select>
    </div>
    <div class="d-group">
      <label>或输入自定义设备 IP（自动补 :5555 并连接）</label>
      <input id="customIpInput" class="mono" type="text" placeholder="例: 192.168.1.107 或 192.168.1.200:5556" onkeydown="if(event.key==='Enter') switchDevice()">
    </div>
    <div class="d-group sm">
      <label>目标网卡</label>
      <select id="ifaceSelect">
        <option value="auto">自动识别 (auto)</option>
      </select>
    </div>
    <div class="d-group sm">
      <label>额外豁免端口</label>
      <input id="exemptInput" class="mono" type="text" placeholder="如 8080,9000" title="除 ADB 端口外额外免限速的 TCP 端口">
    </div>
    <div class="d-btns">
      <button id="btnSwitchDev" class="btn-primary" onclick="switchDevice()">切换 / 连接</button>
      <button onclick="refreshDevices()" title="重新扫描本机 adb devices">刷新列表</button>
    </div>
  </section>

  <!-- 4 张核心实时指标卡 -->
  <section class="kpi-grid">
    <div class="kpi" style="--kpi-accent:var(--blue);--kpi-color:var(--blue-text);--kpi-soft:var(--blue-soft);">
      <div class="kpi-top">
        <span class="kpi-label">业务实时下行 (剔除 ADB)</span>
        <span class="kpi-icon"><svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14"/><path d="m19 12-7 7-7-7"/></svg></span>
      </div>
      <div id="kpiRx" class="kpi-val mono">0 B/s</div>
      <div id="kpiRxSub" class="kpi-sub mono">限速：不限 · 整卡：0 B/s</div>
    </div>

    <div class="kpi" style="--kpi-accent:var(--cyan);--kpi-color:var(--cyan-text);--kpi-soft:var(--cyan-soft);">
      <div class="kpi-top">
        <span class="kpi-label">业务实时上行 (剔除 ADB)</span>
        <span class="kpi-icon"><svg class="ico" viewBox="0 0 24 24"><path d="M12 19V5"/><path d="m5 12 7-7 7 7"/></svg></span>
      </div>
      <div id="kpiTx" class="kpi-val mono">0 B/s</div>
      <div id="kpiTxSub" class="kpi-sub mono">限速：不限 · 整卡：0 B/s</div>
    </div>

    <div class="kpi" id="kpiStrategyCard" style="--kpi-accent:var(--green);--kpi-color:var(--text);--kpi-soft:var(--green-soft);">
      <div class="kpi-top">
        <span class="kpi-label">当前生效策略 / 波动阶段</span>
        <span id="kpiStateBadge" class="badge ok">正常</span>
      </div>
      <div id="kpiProfile" class="kpi-val" style="font-size:18.5px;margin:7px 0 3px;">正常网络</div>
      <div id="kpiProfileSub" class="kpi-sub mono">延迟 0ms · 丢包 0%</div>
      <div id="waveProgressWrap" class="progress-track"><div id="waveProgressBar" class="progress-bar" style="width:0%"></div></div>
    </div>

    <div class="kpi" style="--kpi-accent:var(--green);--kpi-color:var(--green-text);--kpi-soft:var(--green-soft);">
      <div class="kpi-top">
        <span class="kpi-label">ADB / 投屏豁免通道</span>
        <span class="kpi-icon"><svg class="ico" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg></span>
      </div>
      <div id="kpiAdb" class="kpi-val mono" style="font-size:21px;">0 B/s</div>
      <div id="kpiAdbSub" class="kpi-sub mono">控制延迟 - ms · 本秒丢包 0</div>
    </div>
  </section>

  <!-- 实时网速双曲线主面板 -->
  <section class="card">
    <div class="card-head">
      <div class="card-title">
        <svg class="ico title-ico" viewBox="0 0 24 24"><path d="M3 3v18h18"/><path d="m19 9-5 5-4-4-3 3"/></svg>
        <span>实时网速曲线</span>
        <span class="badge mono" style="font-weight:500;">120s · 1Hz</span>
        <span id="waveBanner" class="badge dip" style="display:none;">波动运行中</span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;">
        <button id="btnPauseChart" onclick="togglePauseChart()" style="height:31px;font-size:12px;" title="定格当前画面以便鼠标悬停逐秒分析">
          <span id="pauseBtnText">暂停视图</span>
        </button>
        <div class="seg" id="scaleSeg">
          <button class="active" data-val="log" onclick="setScale('log')">对数刻度 (看清几百B/s)</button>
          <button data-val="linear" onclick="setScale('linear')">线性刻度</button>
        </div>
        <div class="seg" id="seriesSeg">
          <button class="active" data-val="biz" onclick="setSeries('biz')">仅业务流量</button>
          <button data-val="biz_adb" onclick="setSeries('biz_adb')">业务 + ADB</button>
          <button data-val="dev" onclick="setSeries('dev')">整卡总流量</button>
        </div>
      </div>
    </div>

    <div class="chart-wrap">
      <canvas id="speedChart"></canvas>
      <div id="chartTip" class="tooltip mono"></div>
    </div>

    <div class="legend">
      <div class="legend-items">
        <span class="lg-item"><span class="lg-line" style="background:var(--blue)"></span>业务下行 RX</span>
        <span class="lg-item"><span class="lg-line" style="background:var(--cyan)"></span>业务上行 TX</span>
        <span class="lg-item"><span class="lg-line" style="background:var(--amber);height:0;border-top:2px dashed var(--amber)"></span>下行限速参考线</span>
        <span class="lg-item"><span class="lg-line" style="background:var(--purple)"></span>ADB/投屏通道</span>
      </div>
      <div class="legend-items">
        <span class="lg-item"><span class="lg-box" style="background:var(--amber-soft);border:1px solid var(--amber)"></span>常规弱网区</span>
        <span class="lg-item"><span class="lg-box" style="background:var(--orange-soft);border:1px solid var(--orange)"></span>几百 B/s 低谷区</span>
        <span class="lg-item"><span class="lg-box" style="background:var(--red-soft);border:1px solid var(--red)"></span>黑洞断网区</span>
      </div>
    </div>
  </section>

  <!-- 下半区双栏控制台 -->
  <section class="main-grid">
    <!-- 左栏：固定弱网预设 + 精细自定义 -->
    <div class="card">
      <div class="card-head">
        <div class="card-title">
          <svg class="ico title-ico" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/></svg>
          <span>预设弱网档位（一键瞬时切换）</span>
        </div>
        <div style="display:flex;align-items:center;gap:6px;font-size:12px;color:var(--muted)">
          <span>定时自动恢复(秒):</span>
          <input id="presetTtl" class="mono" type="number" min="0" max="86400" value="0" style="width:78px;height:30px;" title="0 表示不自动超时，>5 到期后设备端自动恢复正常网络">
        </div>
      </div>
      <div id="presetGrid" class="preset-grid"></div>

      <div class="divider"></div>

      <div class="card-head" style="margin-bottom:8px;">
        <div class="card-title">
          <svg class="ico title-ico" viewBox="0 0 24 24"><line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/></svg>
          <span>自定义弱网参数（最低支持 64 B/s）</span>
        </div>
        <button class="btn-primary" onclick="applyCustom()">应用自定义弱网</button>
      </div>

      <div class="quick-chips">
        <span>快捷填入上下行限速：</span>
        <button type="button" class="chip mono" onclick="fillQuickRate('200B','200B')">200 B/s</button>
        <button type="button" class="chip mono" onclick="fillQuickRate('500B','500B')">500 B/s</button>
        <button type="button" class="chip mono" onclick="fillQuickRate('2KB','2KB')">2 KB/s</button>
        <button type="button" class="chip mono" onclick="fillQuickRate('16KB','32KB')">16/32 KB/s</button>
        <button type="button" class="chip mono" onclick="fillQuickRate('64KB','188KB')">3G 带宽</button>
        <button type="button" class="chip mono" onclick="fillQuickRate('0','0')">不限速 (0)</button>
      </div>

      <div class="form-grid">
        <div class="field"><label>往返延迟 Delay (ms)</label><input id="cDelay" class="mono" type="number" min="0" value="400"></div>
        <div class="field"><label>延迟抖动 Jitter (ms)</label><input id="cJitter" class="mono" type="number" min="0" value="100"></div>
        <div class="field"><label>上行丢包率 (%)</label><input id="cUpLoss" class="mono" type="number" min="0" max="100" step="0.5" value="5"></div>
        <div class="field"><label>下行丢包率 (%)</label><input id="cDownLoss" class="mono" type="number" min="0" max="100" step="0.5" value="5"></div>
        <div class="field"><label>上行限速 (支持 B / KB / kbps)</label><input id="cUpRate" class="mono" type="text" value="300B" placeholder="如 300B / 10KB / 0"></div>
        <div class="field"><label>下行限速 (支持 B / KB / kbps)</label><input id="cDownRate" class="mono" type="text" value="500B" placeholder="如 500B / 20KB / 0"></div>
      </div>
    </div>

    <!-- 右栏：网络波动实验室 -->
    <div class="card">
      <div class="card-head">
        <div class="card-title">
          <svg class="ico" style="color:var(--purple-text)" viewBox="0 0 24 24"><path d="M2 12c2-4 4-4 6 0s4 4 6 0 4-4 6 0"/><path d="M2 17c2-4 4-4 6 0s4 4 6 0 4-4 6 0"/></svg>
          <span>网络波动模式（周期切换 + 30s 设备兜底）</span>
        </div>
        <div style="display:flex;gap:8px;">
          <button id="btnWaveStart" class="btn-purple" onclick="startWave()">启动波动</button>
          <button id="btnWaveStop" class="btn-red" onclick="stopWave()" disabled>停止并恢复</button>
        </div>
      </div>

      <div class="wave-modes" id="waveModes">
        <button class="wmode active" data-mode="dip-bytes" onclick="pickWaveMode('dip-bytes')">
          <div class="wt"><span>偶发骤降几百 B/s</span><span class="badge dip" style="font-size:10px;padding:0 6px;">推荐</span></div>
          <div class="wd">正常/高态 ↔ 突然跌至 200~800 B/s 持续数秒后恢复</div>
        </button>
        <button class="wmode" data-mode="elevator" onclick="pickWaveMode('elevator')">
          <div class="wt">电梯 / 地下车库波动</div>
          <div class="wd">正常 → 弱4G → 几百B/s → 短断网 → 2G爬坡循环</div>
        </button>
        <button class="wmode" data-mode="subway" onclick="pickWaveMode('subway')">
          <div class="wt">地铁 / 高铁随机弱网</div>
          <div class="wd">在正常、弱4G、3G、2G、500B/s、200B/s 间随机跳变</div>
        </button>
        <button class="wmode" data-mode="custom" onclick="pickWaveMode('custom')">
          <div class="wt">自定义双态波动</div>
          <div class="wd">自由设定高态与低谷速率区间、延迟、丢包和持续秒数</div>
        </button>
      </div>

      <div id="waveFlowHint" class="flow-hint"></div>

      <div id="waveParamGrid" class="form-grid">
        <div class="field"><label>高态速率 (0=正常不限)</label><input id="wHighRate" class="mono" type="text" value="0"></div>
        <div class="field"><label>低谷最小速率</label><input id="wLowMin" class="mono" type="text" value="200B"></div>
        <div class="field"><label>低谷最大速率</label><input id="wLowMax" class="mono" type="text" value="800B"></div>
        <div class="field"><label>高态持续 (秒 min~max)</label><div style="display:flex;gap:5px;"><input id="wHMin" class="mono" type="number" min="2" value="8"><input id="wHMax" class="mono" type="number" min="2" value="15"></div></div>
        <div class="field"><label>低谷持续 (秒 min~max)</label><div style="display:flex;gap:5px;"><input id="wLMin" class="mono" type="number" min="2" value="5"><input id="wLMax" class="mono" type="number" min="2" value="12"></div></div>
        <div class="field"><label>低谷延迟(ms) / 丢包(%)</label><div style="display:flex;gap:5px;"><input id="wLDelay" class="mono" type="number" min="0" value="550"><input id="wLLoss" class="mono" type="number" min="0" max="100" value="6"></div></div>
      </div>

      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px;font-size:12px;color:var(--muted);">
        <span>波动总运行时长 (秒，0 = 持续循环直到手动停止):</span>
        <input id="wDuration" class="mono" type="number" min="0" max="86400" value="0" style="width:96px;height:30px;">
      </div>

      <div class="log-head">
        <span>实时阶段切换与操作日志</span>
        <span class="mono" style="font-weight:400;font-size:11px;">最新在顶部</span>
      </div>
      <div id="waveLogs" class="log-box mono">等待采集数据...</div>
    </div>
  </section>
</div>

<!-- 连通性实测弹窗 -->
<div id="pingModal" class="modal-mask" onclick="if(event.target===this) closeModal('pingModal')">
  <div class="modal">
    <div class="modal-head">
      <span>连通性与延迟实测（对比 ADB 控制通道 vs 业务 Ping）</span>
      <button onclick="closeModal('pingModal')">关闭</button>
    </div>
    <div class="modal-body">
      <div style="display:flex;gap:8px;margin-bottom:12px;align-items:center;">
        <input id="pingTargetInput" class="mono" type="text" placeholder="目标 IP 或域名（留空自动取设备默认网关）" style="flex:1;">
        <input id="pingCountInput" class="mono" type="number" min="1" max="15" value="4" style="width:76px;" title="ping 次数">
        <button id="btnRunPing" class="btn-primary" onclick="runPingTest()">开始实测</button>
      </div>
      <pre id="pingOutput" class="code-out mono">点击「开始实测」运行设备端 ping 与 ADB 往返耗时对比...</pre>
    </div>
  </div>
</div>

<!-- 内核详情弹窗 -->
<div id="statusModal" class="modal-mask" onclick="if(event.target===this) closeModal('statusModal')">
  <div class="modal">
    <div class="modal-head">
      <span>设备内核队列与防火墙实时详情（tc / iptables / watchdog）</span>
      <div style="display:flex;gap:8px;">
        <button onclick="loadKernelStatus()">刷新状态</button>
        <button onclick="closeModal('statusModal')">关闭</button>
      </div>
    </div>
    <div class="modal-body">
      <pre id="statusOutput" class="code-out mono">加载中...</pre>
    </div>
  </div>
</div>

<div id="toast" class="toast"></div>

<script>
let snapshot = null;
let frozenHistory = null;
let chartPaused = false;
let scaleMode = 'log';
let seriesMode = 'biz';
let selectedWaveMode = 'dip-bytes';
let hoverIdx = -1;
let lastIfaceSig = '';
let lastPhaseTotalSec = 0;
let lastStepIdx = -1;

/* ==================== 明暗主题管理 ==================== */
const SUN_SVG = '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>';
const MOON_SVG = '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>';

const CHART_PALETTES = {
  dark: {
    canvasBg: '#060a14',
    grid: 'rgba(148, 163, 184, 0.12)',
    axisText: '#8b9bb4',
    timeText: '#64748b',
    rxStroke: '#60a5fa',
    rxGradTop: 'rgba(96, 165, 250, 0.28)',
    rxGradBot: 'rgba(96, 165, 250, 0.00)',
    txStroke: '#22d3ee',
    txGradTop: 'rgba(34, 211, 238, 0.20)',
    txGradBot: 'rgba(34, 211, 238, 0.00)',
    adbStroke: 'rgba(192, 132, 252, 0.78)',
    limitStroke: 'rgba(251, 191, 36, 0.85)',
    crosshair: 'rgba(226, 232, 240, 0.45)',
    zoneWeak: 'rgba(245, 158, 11, 0.09)',
    zoneDip: 'rgba(249, 115, 22, 0.17)',
    zoneOff: 'rgba(239, 68, 68, 0.20)',
    zoneTextWeak: '#fbbf24',
    zoneTextDip: '#fb923c',
    zoneTextOff: '#f87171',
  },
  light: {
    canvasBg: '#ffffff',
    grid: 'rgba(15, 23, 42, 0.08)',
    axisText: '#5b6b82',
    timeText: '#7c8ba1',
    rxStroke: '#2563eb',
    rxGradTop: 'rgba(37, 99, 235, 0.20)',
    rxGradBot: 'rgba(37, 99, 235, 0.00)',
    txStroke: '#0891b2',
    txGradTop: 'rgba(8, 145, 178, 0.16)',
    txGradBot: 'rgba(8, 145, 178, 0.00)',
    adbStroke: 'rgba(124, 58, 237, 0.72)',
    limitStroke: 'rgba(217, 119, 6, 0.85)',
    crosshair: 'rgba(15, 23, 42, 0.35)',
    zoneWeak: 'rgba(245, 158, 11, 0.10)',
    zoneDip: 'rgba(249, 115, 22, 0.14)',
    zoneOff: 'rgba(239, 68, 68, 0.15)',
    zoneTextWeak: '#b45309',
    zoneTextDip: '#c2410c',
    zoneTextOff: '#b91c1c',
  }
};

function getTheme() {
  return document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
}
function syncThemeButton() {
  const isLight = getTheme() === 'light';
  document.getElementById('themeIconWrap').innerHTML = isLight ? MOON_SVG : SUN_SVG;
  document.getElementById('themeLabel').textContent = isLight ? '深色' : '浅色';
}
function toggleTheme() {
  const next = getTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('rw_theme', next); } catch (e) {}
  syncThemeButton();
  drawChart();
}

/* ==================== 工具函数 ==================== */
function fmtRate(bps) {
  const v = Math.max(0, Number(bps || 0));
  if (v < 1024) return `${Math.round(v)} B/s`;
  if (v < 1048576) return `${(v / 1024).toFixed(1)} KB/s`;
  return `${(v / 1048576).toFixed(2)} MB/s`;
}
function fmtRateDual(bps) {
  const v = Number(bps || 0);
  if (v <= 0) return '不限';
  const kbps = (v * 8) / 1000;
  const ktxt = kbps >= 1000 ? `${(kbps / 1000).toFixed(2)} Mbps` : `${kbps.toFixed(1)} kbps`;
  return `${fmtRate(v)} (${ktxt})`;
}

let toastTimer = null;
function showToast(msg, isErr = false) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast' + (isErr ? ' err' : '');
  el.style.display = 'block';
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3400);
}

async function api(path, body = null) {
  const opts = body === null
    ? { method: 'GET' }
    : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  const resp = await fetch(path, opts);
  const data = await resp.json();
  if (!resp.ok || data.error) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function fillQuickRate(up, down) {
  document.getElementById('cUpRate').value = up;
  document.getElementById('cDownRate').value = down;
}

function togglePauseChart() {
  chartPaused = !chartPaused;
  if (chartPaused && snapshot) {
    frozenHistory = (snapshot.history || []).slice();
  } else {
    frozenHistory = null;
  }
  const btn = document.getElementById('btnPauseChart');
  document.getElementById('pauseBtnText').textContent = chartPaused ? '继续跟随' : '暂停视图';
  btn.classList.toggle('btn-primary', chartPaused);
  drawChart();
}

function openModal(id) { document.getElementById(id).style.display = 'flex'; }
function closeModal(id) { document.getElementById(id).style.display = 'none'; }
function openPingModal() { openModal('pingModal'); runPingTest(); }
function openStatusModal() { openModal('statusModal'); loadKernelStatus(); }

async function runPingTest() {
  const btn = document.getElementById('btnRunPing');
  const out = document.getElementById('pingOutput');
  btn.disabled = true;
  out.textContent = '正在执行设备端连通性实测，请稍候...';
  try {
    const res = await api('/api/test', {
      target: document.getElementById('pingTargetInput').value.trim(),
      count: Number(document.getElementById('pingCountInput').value || 4),
    });
    out.textContent =
      `[1/2] ADB 控制通道（TCP ${res.adb_port} 豁免）单次往返耗时：${res.adb_ms} ms\n` +
      `[2/2] 设备端 ping ${res.target} 实测结果：\n\n${res.ping_output}`;
  } catch (e) {
    out.textContent = '[ERROR] ' + e.message;
  } finally {
    btn.disabled = false;
  }
}

async function loadKernelStatus() {
  const out = document.getElementById('statusOutput');
  out.textContent = '正在读取设备内核状态...';
  try {
    const res = await api('/api/status');
    out.textContent = `[读取耗时 ${res.adb_ms} ms]\n\n${res.output}`;
  } catch (e) {
    out.textContent = '[ERROR] ' + e.message;
  }
}

function setScale(m) {
  scaleMode = m;
  document.querySelectorAll('#scaleSeg button').forEach(b => b.classList.toggle('active', b.dataset.val === m));
  drawChart();
}
function setSeries(m) {
  seriesMode = m;
  document.querySelectorAll('#seriesSeg button').forEach(b => b.classList.toggle('active', b.dataset.val === m));
  drawChart();
}
function pickWaveMode(m) {
  selectedWaveMode = m;
  document.querySelectorAll('#waveModes button').forEach(b => b.classList.toggle('active', b.dataset.mode === m));
  const showDualForm = (m === 'dip-bytes' || m === 'custom');
  document.getElementById('waveParamGrid').style.display = showDualForm ? 'grid' : 'none';
  const hint = document.getElementById('waveFlowHint');
  if (m === 'elevator') {
    hint.style.display = 'flex';
    hint.innerHTML = '<strong>电梯循环路径：</strong>室外正常 (6~10s) → 弱4G衰减 (4~7s) → 轿厢 250~700 B/s (5~10s) → 电梯井短断网 (3~5s) → 出梯 2G 爬坡 (4~6s)';
  } else if (m === 'subway') {
    hint.style.display = 'flex';
    hint.innerHTML = '<strong>地铁随机池：</strong>每隔 6~12s 在「站台正常 / 弱4G / 3G / 2G / 500 B/s 隧道 / 高丢包 / 200 B/s 窒息」之间随机切换';
  } else {
    hint.style.display = 'none';
  }
}

async function refreshDevices() {
  try {
    const data = await api('/api/devices');
    const sel = document.getElementById('devSelect');
    const cur = data.current?.serial || '';
    sel.innerHTML = '';
    if (!data.devices.length) {
      const opt = document.createElement('option');
      opt.value = cur;
      opt.textContent = cur ? `${cur} (未在线)` : '无已连接设备';
      sel.appendChild(opt);
    } else {
      data.devices.forEach(d => {
        const opt = document.createElement('option');
        opt.value = d.serial;
        opt.textContent = `${d.serial} (${d.model || d.state})`;
        if (d.serial === cur) opt.selected = true;
        sel.appendChild(opt);
      });
    }
  } catch (e) { showToast('刷新设备失败：' + e.message, true); }
}

async function switchDevice() {
  const customIp = document.getElementById('customIpInput').value.trim();
  const selIp = document.getElementById('devSelect').value;
  const target = customIp || selIp;
  const iface = document.getElementById('ifaceSelect').value || 'auto';
  const exempt = document.getElementById('exemptInput').value.trim();
  if (!target) return showToast('请输入或选择设备 IP', true);
  try {
    const btn = document.getElementById('btnSwitchDev');
    btn.disabled = true;
    const res = await api('/api/device', { ip: target, iface, exempt_ports: exempt });
    document.getElementById('customIpInput').value = '';
    frozenHistory = null; chartPaused = false;
    document.getElementById('pauseBtnText').textContent = '暂停视图';
    document.getElementById('btnPauseChart').classList.remove('btn-primary');
    showToast(`已切换设备：${res.serial} (${res.iface})`);
    await refreshDevices();
    await pollMetrics();
  } catch (e) { showToast('切换失败：' + e.message, true); }
  finally { document.getElementById('btnSwitchDev').disabled = false; }
}

async function applyPreset(pid) {
  const ttl = Number(document.getElementById('presetTtl').value || 0);
  try {
    const res = await api('/api/preset', { preset: pid, auto_reset_sec: ttl });
    showToast(`已切换至 ${pid}（耗时 ${res.elapsed_ms}ms）`);
    await pollMetrics();
  } catch (e) { showToast('切换失败：' + e.message, true); }
}

async function applyCustom() {
  const payload = {
    delay_ms: Number(document.getElementById('cDelay').value || 0),
    jitter_ms: Number(document.getElementById('cJitter').value || 0),
    up_loss_pct: Number(document.getElementById('cUpLoss').value || 0),
    down_loss_pct: Number(document.getElementById('cDownLoss').value || 0),
    up_rate: document.getElementById('cUpRate').value.trim(),
    down_rate: document.getElementById('cDownRate').value.trim(),
    auto_reset_sec: Number(document.getElementById('presetTtl').value || 0),
  };
  try {
    const res = await api('/api/custom', payload);
    showToast(`自定义弱网已生效（${res.elapsed_ms}ms）`);
    await pollMetrics();
  } catch (e) { showToast('下发失败：' + e.message, true); }
}

async function doReset() {
  try {
    const res = await api('/api/reset', {});
    showToast(`已恢复正常网络 · 内核与文件零残留核验通过（${res.elapsed_ms}ms）`);
    await pollMetrics();
  } catch (e) { showToast('恢复失败：' + e.message, true); }
}

async function startWave() {
  const payload = {
    mode: selectedWaveMode,
    high_rate: document.getElementById('wHighRate').value.trim() || '0',
    low_rate_min: document.getElementById('wLowMin').value.trim() || '200B',
    low_rate_max: document.getElementById('wLowMax').value.trim() || '800B',
    high_min_sec: Number(document.getElementById('wHMin').value || 8),
    high_max_sec: Number(document.getElementById('wHMax').value || 15),
    low_min_sec: Number(document.getElementById('wLMin').value || 5),
    low_max_sec: Number(document.getElementById('wLMax').value || 12),
    low_delay_ms: Number(document.getElementById('wLDelay').value || 550),
    low_jitter_ms: 150,
    low_loss_pct: Number(document.getElementById('wLLoss').value || 6),
    duration_sec: Number(document.getElementById('wDuration').value || 0),
  };
  try {
    await api('/api/wave/start', payload);
    showToast(`波动模式已启动：${selectedWaveMode}`);
    await pollMetrics();
  } catch (e) { showToast('启动波动失败：' + e.message, true); }
}

async function stopWave() {
  try {
    await api('/api/wave/stop', {});
    showToast('已停止波动并恢复正常网络');
    await pollMetrics();
  } catch (e) { showToast('停止失败：' + e.message, true); }
}

function renderPresets(presets, activeProfile) {
  const grid = document.getElementById('presetGrid');
  if (!grid.dataset.ready) {
    const tagMap = { 'crawl': '极低速 B/s', 'starve': '极低速 B/s', 'offline': '黑洞断网', 'extreme': '极限压力' };
    grid.innerHTML = presets.map(p => `
      <button class="preset-btn ${p.kind}" data-id="${p.id}" onclick="applyPreset('${p.id}')">
        <div class="preset-top">
          <span class="pname">${p.name}</span>
          <span class="ptag mono">${tagMap[p.id] || p.id}</span>
        </div>
        <span class="pdesc">${p.summary}</span>
      </button>
    `).join('');
    grid.dataset.ready = '1';
  }
  grid.querySelectorAll('.preset-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.id === activeProfile);
  });
}

function syncIfaceSelect(device) {
  const sig = `${device.serial}|${(device.ifaces || []).map(x => x.name + ':' + x.state).join(',')}`;
  if (sig === lastIfaceSig) return;
  lastIfaceSig = sig;
  const sel = document.getElementById('ifaceSelect');
  sel.innerHTML = '<option value="auto">自动识别 (auto)</option>';
  (device.ifaces || []).forEach(it => {
    const opt = document.createElement('option');
    opt.value = it.name;
    opt.textContent = `${it.name} (${it.state})`;
    sel.appendChild(opt);
  });
}

function formatLogLine(line) {
  const safe = line.replace(/</g, '&lt;');
  let cls = '';
  if (safe.includes('断网') || safe.includes('失败') || safe.includes('异常')) cls = 'off';
  else if (safe.includes('低谷') || safe.includes('几百') || safe.includes('crawl') || safe.includes('starve')) cls = 'dip';
  else if (safe.includes('恢复正常') || safe.includes('室外正常') || safe.includes('站台正常') || safe.includes('：正常网络')) cls = 'ok';
  return `<div class="log-line ${cls}">${safe}</div>`;
}

function updateUI() {
  if (!snapshot) return;
  const { device, state, wave, presets, history } = snapshot;
  const last = history.length ? history[history.length - 1] : null;

  syncIfaceSelect(device);

  document.getElementById('onlineDot').className = 'dot' + (device.online ? '' : ' offline');
  document.getElementById('ifaceBadge').textContent = device.serial ? `${device.serial} · ${device.iface}` : '未连接';
  const extraStr = (device.extra_exempt_ports && device.extra_exempt_ports.length) ? ',' + device.extra_exempt_ports.join(',') : '';
  document.getElementById('adbBadgeText').textContent = `豁免: TCP ${device.adb_port}${extraStr}` + (last ? ` · ${last.adb_ms}ms` : '');

  if (last) {
    document.getElementById('kpiRx').textContent = fmtRate(last.biz_rx_bps);
    document.getElementById('kpiTx').textContent = fmtRate(last.biz_tx_bps);
    document.getElementById('kpiRxSub').textContent = `限速：${fmtRateDual(state.down_bps)} · 整卡：${fmtRate(last.dev_rx_bps)}`;
    document.getElementById('kpiTxSub').textContent = `限速：${fmtRateDual(state.up_bps)} · 整卡：${fmtRate(last.dev_tx_bps)}`;
    document.getElementById('kpiAdb').textContent = fmtRate(last.adb_tx_bps + last.adb_rx_bps);
    document.getElementById('kpiAdbSub').textContent = `控制延迟 ${last.adb_ms}ms · 本秒丢包 ↑${last.drop_tx_delta} ↓${last.drop_rx_delta}`;
  }

  const badge = document.getElementById('kpiStateBadge');
  const sCard = document.getElementById('kpiStrategyCard');
  const progWrap = document.getElementById('waveProgressWrap');
  const progBar = document.getElementById('waveProgressBar');

  if (wave.running) {
    if (wave.step_idx !== lastStepIdx) {
      lastStepIdx = wave.step_idx;
      lastPhaseTotalSec = Math.max(1, wave.phase_remaining_sec);
    }
    document.getElementById('kpiProfile').textContent = wave.phase_label;
    document.getElementById('kpiProfileSub').textContent =
      `波动(${wave.mode}) #${wave.step_idx} · 本阶段剩余 ${wave.phase_remaining_sec}s` +
      (wave.total_remaining_sec > 0 ? ` · 总剩余 ${wave.total_remaining_sec}s` : '');
    badge.textContent = '波动中';
    const bCls = wave.phase_kind === 'offline' ? 'err' : wave.phase_kind === 'dip' ? 'dip' : wave.phase_kind === 'weak' ? 'warn' : 'ok';
    badge.className = 'badge ' + bCls;
    const accent = wave.phase_kind === 'offline' ? 'var(--red)' : wave.phase_kind === 'dip' ? 'var(--orange)' : 'var(--purple)';
    sCard.style.setProperty('--kpi-accent', accent);
    progWrap.style.display = 'block';
    const pct = Math.max(0, Math.min(100, (wave.phase_remaining_sec / Math.max(1, lastPhaseTotalSec)) * 100));
    progBar.style.width = `${pct}%`;
  } else {
    lastStepIdx = -1;
    progWrap.style.display = 'none';
    document.getElementById('kpiProfile').textContent = state.title || '正常网络';
    document.getElementById('kpiProfileSub').textContent = state.offline
      ? 'IPv4/IPv6 双向黑洞断网 · ADB 畅通'
      : `延迟 ${state.delay_ms}±${state.jitter_ms}ms · 丢包 ↑${state.up_loss_pct}% ↓${state.down_loss_pct}%`;
    const isNorm = !state.profile || state.profile === 'normal';
    badge.textContent = state.offline ? '断网' : isNorm ? '正常' : '弱网生效';
    const isDip = last && last.phase_kind === 'dip';
    badge.className = 'badge ' + (state.offline ? 'err' : isNorm ? 'ok' : (isDip ? 'dip' : 'warn'));
    sCard.style.setProperty('--kpi-accent', state.offline ? 'var(--red)' : isNorm ? 'var(--green)' : (isDip ? 'var(--orange)' : 'var(--amber)'));
  }

  const wb = document.getElementById('waveBanner');
  if (wave.running) {
    wb.style.display = 'inline-flex';
    wb.textContent = `波动中：${wave.phase_label} (${wave.phase_remaining_sec}s)`;
  } else {
    wb.style.display = 'none';
  }
  document.getElementById('btnWaveStart').disabled = wave.running;
  document.getElementById('btnWaveStop').disabled = !wave.running;

  const logEl = document.getElementById('waveLogs');
  if (wave.logs && wave.logs.length) {
    logEl.innerHTML = wave.logs.map(formatLogLine).join('');
  } else if (device.last_error) {
    logEl.innerHTML = `<div class="log-line off">[错误] ${device.last_error.replace(/</g, '&lt;')}</div>`;
  } else {
    logEl.innerHTML = `<div class="log-line" style="color:var(--subtle)">已就绪，切换任意档位或启动波动后将在此记录事件流...</div>`;
  }

  renderPresets(presets || [], state.profile || 'normal');
  drawChart();
}

/* ==================== 明暗自适应高清 Canvas 2D 曲线渲染 ==================== */
function drawChart() {
  const canvas = document.getElementById('speedChart');
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const W = Math.max(300, Math.floor(rect.width));
  const H = Math.max(200, Math.floor(rect.height));
  if (canvas.width !== Math.floor(W * dpr) || canvas.height !== Math.floor(H * dpr)) {
    canvas.width = Math.floor(W * dpr);
    canvas.height = Math.floor(H * dpr);
  }
  const pal = CHART_PALETTES[getTheme()];
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

  // 画布底色
  ctx.fillStyle = pal.canvasBg;
  ctx.fillRect(0, 0, W, H);

  const pad = { l: 68, r: 28, t: 20, b: 28 };
  const cw = W - pad.l - pad.r;
  const ch = H - pad.t - pad.b;

  const rawHist = chartPaused && frozenHistory ? frozenHistory : ((snapshot && snapshot.history) ? snapshot.history : []);
  const N = 120;
  const pts = rawHist.slice(-N);

  const getRx = p => seriesMode === 'dev' ? p.dev_rx_bps : p.biz_rx_bps;
  const getTx = p => seriesMode === 'dev' ? p.dev_tx_bps : p.biz_tx_bps;

  let mapY, ticks;
  if (scaleMode === 'log') {
    const minExp = 1.0;
    let maxVal = 1048576;
    pts.forEach(p => {
      maxVal = Math.max(maxVal, getRx(p), getTx(p), p.limit_down_bps || 0);
      if (seriesMode === 'biz_adb') maxVal = Math.max(maxVal, p.adb_tx_bps + p.adb_rx_bps);
    });
    const maxExp = Math.max(6.2, Math.ceil(Math.log10(Math.max(100, maxVal * 1.4))));
    mapY = v => {
      if (!v || v < 10) return pad.t + ch;
      const e = Math.max(minExp, Math.min(maxExp, Math.log10(v)));
      return pad.t + ch - ((e - minExp) / (maxExp - minExp)) * ch;
    };
    ticks = [
      { v: 0, label: '0 B/s' },
      { v: 100, label: '100 B/s' },
      { v: 1024, label: '1 KB/s' },
      { v: 10240, label: '10 KB/s' },
      { v: 102400, label: '100 KB/s' },
      { v: 1048576, label: '1 MB/s' },
    ];
    if (maxExp >= 7) ticks.push({ v: 10485760, label: '10 MB/s' });
  } else {
    let maxVal = 2048;
    pts.forEach(p => {
      maxVal = Math.max(maxVal, getRx(p), getTx(p), p.limit_down_bps || 0);
      if (seriesMode === 'biz_adb') maxVal = Math.max(maxVal, p.adb_tx_bps + p.adb_rx_bps);
    });
    const ceilVal = maxVal * 1.15;
    mapY = v => pad.t + ch - (Math.min(ceilVal, Math.max(0, v || 0)) / ceilVal) * ch;
    ticks = [0, 0.25, 0.5, 0.75, 1].map(f => ({ v: ceilVal * f, label: fmtRate(ceilVal * f) }));
  }

  const mapX = idx => pad.l + (((N - pts.length) + idx) / (N - 1)) * cw;

  // 1) 合并连续阶段色带 + 顶部微标签
  if (pts.length > 1) {
    const stepW = cw / (N - 1);
    let segStart = 0;
    for (let i = 0; i <= pts.length; i++) {
      const curKind = i < pts.length ? pts[i].phase_kind : null;
      const prevKind = pts[segStart].phase_kind;
      if (curKind !== prevKind) {
        if (prevKind && prevKind !== 'normal') {
          const x1 = Math.max(pad.l, mapX(segStart) - stepW * 0.5);
          const x2 = Math.min(pad.l + cw, mapX(i - 1) + stepW * 0.5);
          ctx.fillStyle = prevKind === 'offline' ? pal.zoneOff : prevKind === 'dip' ? pal.zoneDip : pal.zoneWeak;
          ctx.fillRect(x1, pad.t, Math.max(1, x2 - x1), ch);
          if (x2 - x1 > 44) {
            ctx.font = '600 10.5px "Plus Jakarta Sans", "JetBrains Mono", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif';
            ctx.textAlign = 'left';
            ctx.textBaseline = 'top';
            ctx.fillStyle = prevKind === 'offline' ? pal.zoneTextOff : prevKind === 'dip' ? pal.zoneTextDip : pal.zoneTextWeak;
            const zLabel = prevKind === 'offline' ? '断网' : prevKind === 'dip' ? '几百B/s低谷' : '弱网';
            ctx.fillText(zLabel, x1 + 5, pad.t + 4);
          }
        }
        segStart = i;
      }
    }
  }

  // 2) 水平参考网格与 Y 轴刻度
  ctx.font = '500 11px "Plus Jakarta Sans", "JetBrains Mono", "PingFang SC", "Microsoft YaHei", system-ui, sans-serif';
  ctx.textAlign = 'right';
  ctx.textBaseline = 'middle';
  ticks.forEach(tk => {
    const y = mapY(tk.v);
    ctx.strokeStyle = pal.grid;
    ctx.lineWidth = 1;
    ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(pad.l + cw, y); ctx.stroke();
    ctx.fillStyle = pal.axisText;
    ctx.fillText(tk.label, pad.l - 8, y);
  });

  // 3) X 轴时间刻度（首尾防贴边裁剪）
  ctx.textBaseline = 'top';
  if (pts.length > 0) {
    const step = Math.max(1, Math.floor(N / 6));
    for (let i = pts.length - 1; i >= 0; i -= step) {
      const tx = mapX(i);
      ctx.fillStyle = pal.timeText;
      ctx.textAlign = (tx > W - 36) ? 'right' : (tx < pad.l + 24 ? 'left' : 'center');
      ctx.fillText(pts[i].time_str, tx, pad.t + ch + 8);
    }
  }

  // 4) 下行限速目标虚线
  if (pts.length > 1) {
    ctx.save();
    ctx.strokeStyle = pal.limitStroke;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([6, 4]);
    ctx.beginPath();
    let started = false;
    pts.forEach((p, i) => {
      if (p.limit_down_bps > 0) {
        const x = mapX(i), y = mapY(p.limit_down_bps);
        if (!started) { ctx.moveTo(x, y); started = true; }
        else ctx.lineTo(x, y);
      } else {
        started = false;
      }
    });
    ctx.stroke();
    ctx.restore();
  }

  // 5) 渐变填充面积折线 + 最新采样点呼吸光圈
  function drawSeries(getter, strokeCol, gradTop, gradBot, width, showLiveDot) {
    if (pts.length < 2) return;
    ctx.save();
    ctx.beginPath();
    pts.forEach((p, i) => {
      const x = mapX(i), y = mapY(getter(p));
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = strokeCol;
    ctx.lineWidth = width;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();

    if (gradTop) {
      const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + ch);
      grad.addColorStop(0, gradTop);
      grad.addColorStop(1, gradBot);
      ctx.lineTo(mapX(pts.length - 1), pad.t + ch);
      ctx.lineTo(mapX(0), pad.t + ch);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
    }

    if (showLiveDot && pts.length > 0) {
      const lx = mapX(pts.length - 1);
      const ly = mapY(getter(pts[pts.length - 1]));
      ctx.beginPath(); ctx.arc(lx, ly, 6, 0, Math.PI * 2);
      ctx.fillStyle = gradTop || strokeCol; ctx.fill();
      ctx.beginPath(); ctx.arc(lx, ly, 3.2, 0, Math.PI * 2);
      ctx.fillStyle = strokeCol; ctx.fill();
    }
    ctx.restore();
  }

  if (seriesMode === 'biz_adb') {
    drawSeries(p => p.adb_tx_bps + p.adb_rx_bps, pal.adbStroke, null, null, 1.6, false);
  }
  drawSeries(getRx, pal.rxStroke, pal.rxGradTop, pal.rxGradBot, 2.3, true);
  drawSeries(getTx, pal.txStroke, pal.txGradTop, pal.txGradBot, 2.0, true);

  // 6) 鼠标悬停十字准星与精致浮窗
  const tip = document.getElementById('chartTip');
  if (hoverIdx >= 0 && hoverIdx < pts.length) {
    const p = pts[hoverIdx];
    const x = mapX(hoverIdx);
    ctx.save();
    ctx.strokeStyle = pal.crosshair;
    ctx.lineWidth = 1;
    ctx.setLineDash([4, 3]);
    ctx.beginPath(); ctx.moveTo(x, pad.t); ctx.lineTo(x, pad.t + ch); ctx.stroke();
    ctx.restore();

    [[getRx(p), pal.rxStroke], [getTx(p), pal.txStroke]].forEach(([val, col]) => {
      ctx.beginPath(); ctx.arc(x, mapY(val), 4.5, 0, Math.PI * 2);
      ctx.fillStyle = pal.canvasBg; ctx.fill();
      ctx.lineWidth = 2.2; ctx.strokeStyle = col; ctx.stroke();
    });

    tip.innerHTML =
      `<div class="tip-head"><span>${p.time_str}</span><span style="font-weight:600;color:var(--blue-text)">${p.title}</span></div>` +
      `<div class="tip-row"><span class="tip-k"><span class="tip-dot" style="background:${pal.rxStroke}"></span>业务下行</span><span>${fmtRate(p.biz_rx_bps)}</span></div>` +
      `<div class="tip-row"><span class="tip-k"><span class="tip-dot" style="background:${pal.txStroke}"></span>业务上行</span><span>${fmtRate(p.biz_tx_bps)}</span></div>` +
      `<div class="tip-row"><span class="tip-k"><span class="tip-dot" style="background:${pal.adbStroke}"></span>ADB/投屏</span><span>${fmtRate(p.adb_rx_bps + p.adb_tx_bps)} (${p.adb_ms}ms)</span></div>` +
      `<div class="tip-row"><span class="tip-k">限速阈值</span><span>↑${fmtRate(p.limit_up_bps || 0).replace(/^0 B\/s$/,'不限')} / ↓${fmtRate(p.limit_down_bps || 0).replace(/^0 B\/s$/,'不限')}</span></div>` +
      `<div class="tip-row"><span class="tip-k">本秒丢包</span><span style="color:var(--red-text)">↑${p.drop_tx_delta} ↓${p.drop_rx_delta}</span></div>`;
    tip.style.display = 'block';
    const left = x + 16 + 235 > W ? x - 240 : x + 16;
    tip.style.left = Math.max(8, left) + 'px';
    tip.style.top = '18px';
  } else {
    tip.style.display = 'none';
  }
}

document.getElementById('speedChart').addEventListener('mousemove', e => {
  const rawHist = chartPaused && frozenHistory ? frozenHistory : ((snapshot && snapshot.history) ? snapshot.history : []);
  const pts = rawHist.slice(-120);
  if (!pts.length) { hoverIdx = -1; return; }
  const rect = e.target.getBoundingClientRect();
  const x = e.clientX - rect.left;
  const padL = 68, cw = rect.width - 96;
  const slot = Math.round(((x - padL) / cw) * 119);
  const idx = slot - (120 - pts.length);
  hoverIdx = (idx >= 0 && idx < pts.length) ? idx : -1;
  drawChart();
});
document.getElementById('speedChart').addEventListener('mouseleave', () => { hoverIdx = -1; drawChart(); });
window.addEventListener('resize', drawChart);

async function pollMetrics() {
  try {
    snapshot = await api('/api/metrics');
    updateUI();
  } catch (e) {
    document.getElementById('onlineDot').className = 'dot offline';
  }
}

syncThemeButton();
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(() => drawChart());
}
refreshDevices();
pollMetrics();
setInterval(pollMetrics, 1000);
</script>
</body>
</html>
"""


def make_handler(svc: RuowangWebService):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            return

        def _send_json(self, obj, status=HTTPStatus.OK):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 65536:
                raise ValueError("请求体过大")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                body = HTML_PAGE.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif path == "/api/metrics":
                self._send_json(svc.get_snapshot())
            elif path == "/api/devices":
                try:
                    self._send_json({
                        "devices": svc.list_devices(),
                        "current": {"serial": svc.serial, "iface": svc.iface, "adb_port": svc.adb_port},
                    })
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            elif path == "/api/status":
                try:
                    self._send_json(svc.get_kernel_status_text())
                except Exception as exc:
                    self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            else:
                self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self):
            path = self.path.split("?", 1)[0]
            try:
                data = self._read_json()
                if path == "/api/device":
                    res = svc.select_device(
                        data.get("ip", ""),
                        data.get("iface", "auto"),
                        exempt_ports_raw=data.get("exempt_ports", ""),
                    )
                    self._send_json({"ok": True, **res})
                elif path == "/api/preset":
                    ms = svc.apply_preset(data.get("preset", ""), int(data.get("auto_reset_sec", 0)))
                    self._send_json({"ok": True, "elapsed_ms": ms})
                elif path == "/api/custom":
                    ms = svc.apply_custom(data)
                    self._send_json({"ok": True, "elapsed_ms": ms})
                elif path == "/api/reset":
                    ms = svc.reset_network()
                    self._send_json({"ok": True, "elapsed_ms": ms})
                elif path == "/api/test":
                    res = svc.run_connectivity_test(data.get("target", ""), int(data.get("count", 4)))
                    self._send_json({"ok": True, **res})
                elif path == "/api/wave/start":
                    svc.start_wave(data)
                    self._send_json({"ok": True})
                elif path == "/api/wave/stop":
                    svc.stop_wave(reset_network=True)
                    self._send_json({"ok": True})
                else:
                    self._send_json({"error": "Not Found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    return Handler


def find_free_port(host: str, preferred: int) -> int:
    bind_host = host if host != "0.0.0.0" else "0.0.0.0"
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((bind_host, port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"端口 {preferred}~{preferred + 19} 均被占用")


def main():
    parser = argparse.ArgumentParser(description="Android 弱网测试一体化 Web 服务（纯 Python 零依赖）")
    parser.add_argument("--ip", default="192.168.1.115", help="初始目标设备 IP 或 IP:端口")
    parser.add_argument("--iface", default="auto", help="目标网卡名，默认 auto 自动识别")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址（默认 127.0.0.1，局域网共享可设 0.0.0.0）")
    parser.add_argument("--port", type=int, default=8787, help="监听端口（默认 8787）")
    parser.add_argument("--no-browser", action="store_true", help="启动后不自动打开浏览器")
    args = parser.parse_args()

    port = find_free_port(args.host, args.port)
    svc = RuowangWebService(initial_ip=args.ip, initial_iface=args.iface)
    server = ThreadingHTTPServer((args.host, port), make_handler(svc))

    display_host = "127.0.0.1" if args.host == "0.0.0.0" else args.host
    url = f"http://{display_host}:{port}"
    print("=" * 66)
    print("  Android 弱网测试 Web 服务已启动（纯 Python 零依赖，无需 PowerShell）")
    print(f"  本机访问：{url}")
    if args.host == "0.0.0.0":
        print(f"  局域网监听：0.0.0.0:{port}")
    print(f"  当前设备：{svc.serial or args.ip} ({svc.iface}) | 按 Ctrl+C 安全退出")
    print("=" * 66, flush=True)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    def handle_sig(signum, frame):
        raise KeyboardInterrupt()

    signal.signal(signal.SIGINT, handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, handle_sig)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] 正在停止服务并清理波动状态...", flush=True)
    finally:
        server.server_close()
        svc.shutdown()
        print("[OK] 已安全退出。", flush=True)


if __name__ == "__main__":
    main()
