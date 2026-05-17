#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 chenxin527

"""
uBootEnter.py - U-Boot 网络中断工具
通过物理网卡发送 UBOOT:ABORT 数据包，中断 U-Boot 自动启动流程

用法:
  python uBootEnter.py list             # 列出物理网卡
  python uBootEnter.py all              # 在所有物理网卡上启用探测
  python uBootEnter.py 0                # 指定单个网卡（索引）进行探测
  python uBootEnter.py "以太网"          # 指定单个网卡（名称匹配）进行探测

依赖:
  pip install scapy requests colorama
  Windows 需要安装 Npcap: https://npcap.com/
"""

import sys
import os
import time
import socket
import threading
import webbrowser
import requests
from requests.exceptions import RequestException, ConnectionError, Timeout
from scapy.all import *

# 彩色输出支持
try:
    from colorama import init, Fore, Back, Style
    init(autoreset=True)
    COLOR_SUPPORT = True
except ImportError:
    # 无 colorama 时的回退方案
    COLOR_SUPPORT = False
    class Fore:
        RED = GREEN = YELLOW = BLUE = CYAN = MAGENTA = WHITE = RESET = ''
    class Back:
        RED = GREEN = YELLOW = BLUE = ''
    class Style:
        BRIGHT = DIM = NORMAL = RESET_ALL = ''

# ============ 配置 ============
TARGET_MAC = "ff:ff:ff:ff:ff:ff"
TARGET_IP = "255.255.255.255"
SOURCE_IP = "0.0.0.0"  # 未分配IP时使用
TARGET_PORT = 37541
REPLY_PORT = 37540
MAGIC_DATA = b"UBOOT:ABORT"
MAGIC_REPLY = b"UBOOT:ABORTED"
INTERVAL = 0.3  # 发送间隔（秒）

# 版本检测配置
VERSION_CHECK_URL = "/version"
VERSION_CHECK_TIMEOUT = 15  # 版本检测超时（秒）
VERSION_CHECK_INTERVAL = 0.5  # 版本检测间隔（秒）
VERSION_RESPONSE_PREFIX = "U-Boot"  # 版本响应前缀
HTTP_TIMEOUT = 2  # HTTP请求超时（秒）

# ============ 全局状态 ============
running = True
success = False
success_iface = None
received_reply_ip = None
received_event = threading.Event()  # 线程安全的事件标志

# ============ 终端输出辅助函数 ============

def clear_line():
    """清除当前行"""
    print('\r' + ' ' * 80 + '\r', end='', flush=True)

def cprint(text='', color='', style='', end='\n'):
    """彩色打印"""
    if text == '':
        print()
        return
    print(f"{style}{color}{text}{Style.RESET_ALL}", end=end, flush=True)

def success_msg(text):
    cprint(f"  ✓ {text}", Fore.GREEN, Style.BRIGHT)

def error_msg(text):
    cprint(f"  ✗ {text}", Fore.RED, Style.BRIGHT)

def warning_msg(text):
    cprint(f"  ⚠ {text}", Fore.YELLOW)

def info_msg(text):
    cprint(f"  ℹ {text}", Fore.CYAN)

def banner(text, width=60):
    """打印横幅"""
    cprint(f"\n{'='*width}", Fore.CYAN)
    cprint(f"  {text}", Fore.CYAN, Style.BRIGHT)
    cprint(f"{'='*width}", Fore.CYAN)

def separator(char='─', width=60):
    """打印分隔线"""
    cprint(char * width, Fore.BLUE)

def section_title(text):
    """打印章节标题"""
    cprint(f"\n{Style.BRIGHT}{text}", Fore.MAGENTA)


# ============ 网卡检测 ============

def is_physical_interface(iface):
    """
    判断接口是否为物理网卡
    过滤掉虚拟网卡、环回接口、隧道接口等
    """
    if not hasattr(iface, 'description') or not iface.description:
        return False

    desc = iface.description.lower()
    name = iface.name.lower() if hasattr(iface, 'name') else ""

    # 虚拟网卡关键词（不区分大小写）
    virtual_keywords = [
        'virtual', 'vpn', 'tunnel', 'loopback', '环回',
        'hyper-v', 'virtualbox', 'vmware', 'wsl',
        'bluetooth', 'wi-fi direct', 'microsoft wi-fi direct',
        'teredo', 'isatap', '6to4',
        'miniport', 'wan miniport',
        'pseudo', 'ndis', 'vethernet',
        'usb over ethernet',  # USB网络共享设备（可选过滤）
    ]

    for keyword in virtual_keywords:
        if keyword in desc or keyword in name:
            return False

    # 环回接口特征（WiFi 网卡被过滤掉了？）
    # if hasattr(iface, 'flags'):
    #     if iface.flags & 0x8:  # IFF_LOOPBACK
    #         return False

    # MAC地址检查（全0或无MAC的通常是虚拟接口）
    if hasattr(iface, 'mac'):
        mac = iface.mac.replace(':', '').replace('-', '').upper()
        if mac == '000000000000' or mac == '':
            return False

    return True


def get_physical_interfaces():
    """
    获取所有物理网卡接口
    返回: [(索引, 接口对象), ...]
    """
    physical = []
    for i, iface in enumerate(IFACES.data.values()):
        if is_physical_interface(iface):
            physical.append((i, iface))
    return physical


def list_physical_interfaces():
    """输出物理网卡列表"""
    physical = get_physical_interfaces()

    if not physical:
        error_msg("未找到物理网卡!")
        cprint("\n  所有网络接口:", Fore.WHITE)
        for i, iface in enumerate(IFACES.data.values()):
            if hasattr(iface, 'description'):
                cprint(f"    [{i}] {iface.description}", Fore.WHITE)
        sys.exit(1)

    banner("网络接口列表")

    # 表头
    header = f"  {'索引':<5} {'接口名称':<30} {'MAC地址':<20} {'描述'}"
    cprint(header, Fore.CYAN, Style.BRIGHT)
    separator(width=80)

    for idx, iface in physical:
        mac = iface.mac if hasattr(iface, 'mac') else 'N/A'
        name = iface.name if hasattr(iface, 'name') else 'N/A'
        desc = iface.description if hasattr(iface, 'description') else 'N/A'

        # 截断过长的描述
        if len(desc) > 50:
            desc = desc[:47] + "..."
        if len(name) > 30:
            name = name[:27] + "..."

        # 判断网卡类型
        if 'wireless' in desc.lower() or 'wi-fi' in desc.lower() or 'wlan' in desc.lower():
            icon = '📶'
        elif 'usb' in desc.lower():
            icon = '🔌'
        else:
            icon = '🖧'

        cprint(f"  [{idx:<3}] {icon} {name:<28} {mac:<20} {desc}", Fore.WHITE)

    cprint()
    return physical


def resolve_interfaces(interface_arg=None):
    """
    解析接口参数
    - None 或 "all": 所有物理网卡
    - 数字: 按索引指定单个网卡
    - 字符串: 按名称匹配单个网卡
    返回: [(索引, 接口对象), ...]
    """
    physical = get_physical_interfaces()

    if not physical:
        error_msg("未找到物理网卡!")
        sys.exit(1)

    # 模式1: 所有网卡
    if interface_arg is None or interface_arg.lower() in ('all', 'auto', ''):
        info_msg(f"检测到 {len(physical)} 个物理网卡")
        return physical

    # 模式2: 按索引
    try:
        index = int(interface_arg)
        for idx, iface in physical:
            if idx == index:
                desc = iface.description if hasattr(iface, 'description') else 'N/A'
                info_msg(f"已选择: [{idx}] {desc}")
                return [(idx, iface)]
        error_msg(f"索引 {index} 不在物理网卡列表中")
        cprint(f"  可用索引: {[p[0] for p in physical]}", Fore.WHITE)
        sys.exit(1)
    except ValueError:
        pass

    # 模式3: 按名称匹配
    search_term = interface_arg.lower()
    matched = []

    for idx, iface in physical:
        name = iface.name.lower() if hasattr(iface, 'name') else ''
        desc = iface.description.lower() if hasattr(iface, 'description') else ''
        if search_term in name or search_term in desc:
            matched.append((idx, iface))

    if len(matched) == 0:
        error_msg(f"未找到匹配 '{interface_arg}' 的物理网卡")
        cprint("  可用接口:", Fore.WHITE)
        for idx, iface in physical:
            desc = iface.description if hasattr(iface, 'description') else 'N/A'
            cprint(f"    [{idx}] {desc}", Fore.WHITE)
        sys.exit(1)

    if len(matched) > 1:
        warning_msg(f"匹配到多个接口: '{interface_arg}'")
        for idx, iface in matched:
            desc = iface.description if hasattr(iface, 'description') else 'N/A'
            cprint(f"    [{idx}] {desc}", Fore.YELLOW)
        cprint()

    desc = matched[0][1].description if hasattr(matched[0][1], 'description') else 'N/A'
    info_msg(f"已选择: {desc}")
    return matched


# ============ 数据包发送 ============

def send_uboot_packet(iface, src_mac=None):
    """
    通过指定接口发送 UBOOT:ABORT 数据包

    参数:
        iface: Scapy 接口对象
        src_mac: 源MAC地址 (None则自动获取)
    返回:
        bool: 发送是否成功
    """
    try:
        # 确定源MAC
        if src_mac is None:
            if hasattr(iface, 'mac') and iface.mac:
                src_mac = iface.mac
            else:
                # 使用随机本地MAC (保证不是多播/广播)
                src_mac = "02:00:00:00:00:01"

        # 构造数据包
        # 以太网层
        eth = Ether(dst=TARGET_MAC, src=src_mac)
        # IP层
        ip = IP(src=SOURCE_IP, dst=TARGET_IP, ttl=64, flags='DF')
        # UDP层
        udp = UDP(sport=40508, dport=TARGET_PORT)
        # 数据
        data = Raw(load=MAGIC_DATA)

        # 组装
        packet = eth / ip / udp / data

        # 删除校验和让Scapy重新计算
        del packet[IP].chksum
        del packet[UDP].chksum

        # 发送
        sendp(packet, iface=iface, verbose=False)
        return True
    except Exception:
        # 链路不通时可能失败，静默处理
        return False


# ============ 回复监听 ============

def create_raw_listener():
    """
    创建一个原始 socket 监听 UDP 回复包。
    返回 socket 对象，如果创建失败返回 None。
    """
    try:
        # 尝试创建 UDP socket（在 Windows 上绑定到特定端口）
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(0.1)  # 100ms 超时，用于非阻塞循环

        try:
            # 尝试绑定到回复端口
            sock.bind(('0.0.0.0', REPLY_PORT))
        except OSError:
            # 端口可能被占用，绑定到随机端口也没关系，因为我们是广播接收
            sock.bind(('0.0.0.0', 0))

        return sock
    except Exception:
        return None


def create_sniff_listener(iface):
    """
    使用 Scapy AsyncSniffer 创建后台监听器。
    返回 AsyncSniffer 对象。
    """
    bpf_filter = f"udp and dst port {REPLY_PORT}"

    def process_packet(pkt):
        """收到包时的回调"""
        global success, received_reply_ip, received_event

        if success:
            return

        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
            if payload == MAGIC_REPLY:
                # 尝试提取源IP
                src_ip = None
                if IP in pkt:
                    src_ip = pkt[IP].src
                if src_ip:
                    received_reply_ip = src_ip
                success = True
                received_event.set()

    sniffer = AsyncSniffer(
        iface=iface,
        filter=bpf_filter,
        prn=process_packet,
        store=False
    )
    return sniffer


def listen_with_raw_socket(timeout_seconds=2.0):
    """
    使用原始 UDP socket 轮询接收回复。

    返回: (bool, src_ip_string_or_None)
    """
    sock = create_raw_listener()
    if sock is None:
        return False, None

    start = time.time()
    while time.time() - start < timeout_seconds:
        try:
            data, addr = sock.recvfrom(2048)

            src_ip = addr[0]
            if data == MAGIC_REPLY:
                sock.close()
                return True, src_ip
        except socket.timeout:
            pass
        except OSError:
            pass

    sock.close()
    return False, None


def listen_for_reply(interfaces, timeout=1.0):
    """
    监听回复

    同时使用:
    1. AsyncSniffer 后台监听
    2. 原始 socket 轮询

    只要任一方法收到回复就返回 True。
    """
    global success, received_reply_ip, received_event

    success = False
    received_reply_ip = None
    received_event.clear()

    sniffer_list = []

    # 启动 AsyncSniffer 监听所有指定接口
    if interfaces:
        for _, iface in interfaces:
            try:
                sniffer = create_sniff_listener(iface)
                if sniffer is not None:
                    sniffer.start()
                    sniffer_list.append(sniffer)
            except Exception:
                pass

    # 同时使用原始 socket 轮询
    start_time = time.time()

    while time.time() - start_time < timeout:
        # 检查 AsyncSniffer 是否已收到
        if received_event.is_set():
            break

        # 原始 socket 轮询（快速检查）
        rc, ip = listen_with_raw_socket(timeout_seconds=0.15)
        if rc:
            if received_reply_ip is None:
                received_reply_ip = ip
            received_event.set()
            break

    # 停止所有 sniffer
    for s in sniffer_list:
        try:
            s.stop()
        except:
            pass

    return received_event.is_set(), received_reply_ip


# ============ 发送循环 ============

def sender_single_interface(idx, iface):
    """单网卡模式"""
    global running

    count = 0
    start_time = time.time()

    while running:
        count += 1
        elapsed = time.time() - start_time

        result = send_uboot_packet(iface)

        status = f"{Fore.GREEN}↑{Style.RESET_ALL}" if result else f"{Fore.RED}×{Style.RESET_ALL}"
        progress = f"[{Style.BRIGHT}{count:>3}{Style.RESET_ALL}, {elapsed:5.1f}s] {status}"
        cprint(f"\r{progress}  监听中...", end='')

        # 发送后立即检查回复
        received, src_ip = listen_for_reply([(idx, iface)], timeout=0.6)
        if received:
            global received_reply_ip
            if received_reply_ip is None:
                received_reply_ip = src_ip
            return count, elapsed, True

        # 等待后重试
        time.sleep(INTERVAL)

    return count, elapsed, False


def sender_all_interfaces(interfaces):
    """
    多网卡模式：向所有物理网卡发送
    """
    global running

    count = 0
    start_time = time.time()

    while running:
        count += 1
        elapsed = time.time() - start_time

        # 向所有接口发送
        send_results = []
        for _, iface in interfaces:
            result = send_uboot_packet(iface)
            send_results.append(result)

        status_chars = ''.join([f"{Fore.GREEN}↑{Style.RESET_ALL}" if r else f"{Fore.RED}×{Style.RESET_ALL}" for r in send_results])
        progress = f"[{Style.BRIGHT}{count:>3}{Style.RESET_ALL}, {elapsed:5.1f}s] {status_chars}"
        cprint(f"\r{progress}  监听中...", end='')

        success_count = sum(send_results)
        if success_count > 0:
            # 在所有有发送成功的接口上检查回复
            active_ifaces = [(idx, iface) for (idx, iface), ok in zip(interfaces, send_results) if ok]
            received, src_ip = listen_for_reply(active_ifaces, timeout=0.8)
            if received:
                global received_reply_ip
                if received_reply_ip is None:
                    received_reply_ip = src_ip
                return count, elapsed, True

        time.sleep(INTERVAL)

    return count, elapsed, False


# ============ 连接检测和浏览器 ============

def check_uboot_ready(ip_address):
    """
    检查 U-Boot Web 后台是否就绪
    通过访问 http://{ip}/version 检查返回值

    返回: (is_ready, version_string)
    """
    url = f"http://{ip_address}{VERSION_CHECK_URL}"

    try:
        response = requests.get(
            url,
            timeout=HTTP_TIMEOUT,
            headers={'User-Agent': 'uBootEnter/1.0'}
        )

        if response.status_code == 200:
            version_text = response.text.strip()

            # 检查是否以 "U-Boot" 开头
            if version_text.startswith(VERSION_RESPONSE_PREFIX):
                return True, version_text
            else:
                return False, version_text
        else:
            return False, None

    except (ConnectionError, Timeout):
        return False, None
    except RequestException:
        return False, None


def wait_for_uboot_ready(ip_address):
    """
    循环检测 U-Boot 后台是否就绪

    返回: (is_ready, version_string)
    """
    url = f"http://{ip_address}{VERSION_CHECK_URL}"

    banner("等待 U-Boot HTTP 服务就绪")
    separator()
    cprint(f"  检测地址: {Style.BRIGHT}{url}", Fore.CYAN)
    cprint(f"  超时时间: {VERSION_CHECK_TIMEOUT} 秒", Fore.CYAN)
    separator()

    start_time = time.time()
    dots = 0

    while time.time() - start_time < VERSION_CHECK_TIMEOUT:
        elapsed = time.time() - start_time
        remaining = VERSION_CHECK_TIMEOUT - elapsed

        # 动态进度显示
        dots = (dots + 1) % 4
        progress_bar_len = 20
        filled = int((elapsed / VERSION_CHECK_TIMEOUT) * progress_bar_len)
        bar = f"{Fore.GREEN}{'█' * filled}{Fore.WHITE}{'░' * (progress_bar_len - filled)}{Style.RESET_ALL}"

        cprint(f"\r  {bar} {remaining:3.0f}s {'...' + '.' * dots:<6}", end='')

        is_ready, version_text = check_uboot_ready(ip_address)

        if is_ready:
            cprint()
            success_msg(f"U-Boot HTTP 服务已就绪!")
            return True, version_text

        # 等待后重试
        time.sleep(VERSION_CHECK_INTERVAL)

    cprint()
    error_msg(f"超时 ({VERSION_CHECK_TIMEOUT}s)")
    return False, None


def open_browser(url):
    """打开系统默认浏览器"""
    cprint(f"\n  正在打开浏览器...", Fore.CYAN)
    try:
        time.sleep(0.5)
        webbrowser.open(url, new=2)
        success_msg(f"浏览器已打开: {Style.BRIGHT}{url}{Style.RESET_ALL}")
    except Exception as e:
        warning_msg(f"无法自动打开浏览器: {e}")
        info_msg(f"请手动访问: {Style.BRIGHT}{url}{Style.RESET_ALL}")


# ============ 主程序 ============

def main():
    global running, received_reply_ip

    # 启动画面
    banner("U-Boot Network Abort Tool")
    cprint(f"  {Fore.CYAN}UBOOT:ABORT → {Fore.GREEN}UBOOT:ABORTED → HTTP检测 → 浏览器", Style.BRIGHT)
    separator()
    cprint()

    # 解析命令行参数
    if len(sys.argv) > 1:
        arg = sys.argv[1]
        if arg.lower() in ('list', '-l', '--list'):
            list_physical_interfaces()
            return
        interface_arg = arg
    else:
        interface_arg = None

    # 解析接口
    interfaces = resolve_interfaces(interface_arg)

    # 显示配置信息
    section_title("📋 配置信息")
    cprint(f"  目标地址: {Style.BRIGHT}{TARGET_IP}:{TARGET_PORT}{Style.RESET_ALL}", Fore.WHITE)
    cprint(f"  回复端口: {Style.BRIGHT}{REPLY_PORT}{Style.RESET_ALL}", Fore.WHITE)
    cprint(f"  发送数据: {Style.BRIGHT}{MAGIC_DATA.decode()}{Style.RESET_ALL}", Fore.WHITE)
    cprint(f"  期望回复: {Style.BRIGHT}{MAGIC_REPLY.decode()}{Style.RESET_ALL}", Fore.WHITE)
    cprint(f"  发送频率: {Style.BRIGHT}每 {INTERVAL}s 一次{Style.RESET_ALL}", Fore.WHITE)

    if len(interfaces) > 1:
        cprint(f"  工作模式: {Fore.YELLOW}多网卡探测 ({len(interfaces)} 个接口){Style.RESET_ALL}", Fore.WHITE)
        for idx, iface in interfaces:
            desc = iface.description if hasattr(iface, 'description') else 'N/A'
            cprint(f"    [{idx}] {desc}", Fore.WHITE)
    else:
        idx, iface = interfaces[0]
        desc = iface.description if hasattr(iface, 'description') else 'N/A'
        cprint(f"  工作模式: {Fore.YELLOW}单网卡探测{Style.RESET_ALL}", Fore.WHITE)
        cprint(f"  选中接口: {Style.BRIGHT}{desc}{Style.RESET_ALL}", Fore.WHITE)

    separator()
    cprint(f"\n  {Fore.YELLOW}按 Ctrl+C 可随时停止{Style.RESET_ALL}")

    try:
        # ===== 阶段1: 发送中断包 =====
        section_title("🔍 阶段 1/3: 发送 UBOOT:ABORT 探测包")
        separator()

        if len(interfaces) > 1:
            count, elapsed, success = sender_all_interfaces(interfaces)
        else:
            idx, iface = interfaces[0]
            count, elapsed, success = sender_single_interface(idx, iface)

        cprint()

        if not success or not received_reply_ip:
            elapsed_str = f"{elapsed:.1f}s" if 'elapsed' in dir() else "N/A"
            count_str = str(count) if 'count' in dir() else "N/A"
            error_msg(f"未收到回复 ({count_str} 次尝试, 耗时 {elapsed_str})")
            cprint()
            return

        # ===== 阶段2: 成功信息 =====
        banner("✅ 阶段 2/3: 收到 UBOOT:ABORTED 确认!")
        success_msg(f"尝试次数: {Style.BRIGHT}{count}{Style.RESET_ALL}")
        success_msg(f"发送耗时: {Style.BRIGHT}{elapsed:.1f} 秒{Style.RESET_ALL}")
        success_msg(f"U-Boot IP: {Style.BRIGHT}{received_reply_ip}{Style.RESET_ALL}")

        # ===== 阶段3: HTTP 检测 =====
        is_ready, version_text = wait_for_uboot_ready(received_reply_ip)

        if is_ready:
            web_url = f"http://{received_reply_ip}"

            banner("🎉 阶段 3/3: U-Boot HTTP 服务就绪!")
            success_msg(f"Web 后台: {Style.BRIGHT}{web_url}{Style.RESET_ALL}")
            success_msg(f"U-Boot 版本: {Style.BRIGHT}{version_text}{Style.RESET_ALL}")
            separator()

            open_browser(web_url)
        else:
            error_msg("U-Boot HTTP 服务启动超时")
            warning_msg(f"请手动检查: {Style.BRIGHT}http://{received_reply_ip}{Style.RESET_ALL}")

    except KeyboardInterrupt:
        cprint(f"\n\n{Fore.YELLOW}  ⏹ 用户中断{Style.RESET_ALL}")
    finally:
        running = False
        cprint()


if __name__ == "__main__":
    main()
