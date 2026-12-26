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
  Linux 需要以 root 权限运行 (sudo)，且网卡需处于启用 (up) 状态
"""

import sys
import os
import re
import errno
import time
import shutil
import socket
import subprocess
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

# ============ 平台相关 (Linux) ============
IS_LINUX = sys.platform.startswith('linux')
SYSFS_NET_PATH = "/sys/class/net"

# Linux 接口标志位 (IFF_*)
IFF_UP = 0x1
IFF_BROADCAST = 0x2
IFF_LOOPBACK = 0x8

# Linux 接口硬件类型 (ARPHRD_*)
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772

# Linux 物理网卡命名 (eth0 / eno1 / ens33 / enp3s0 / enx<MAC> / wlan0 / wlp3s0 / wlo1)
LINUX_PHYSICAL_IFACE_RE = re.compile(r'^(en\w*\d+|eth\d+|wl\w*\d+)$')

# Linux 虚拟接口名称 (环回、网桥、veth、隧道、VPN、虚拟机网卡等)
LINUX_VIRTUAL_IFACE_RE = re.compile(
    r'^(lo|docker[\w-]*|br-[\w]+|br\d+|veth[\w-]*|virbr[\w-]*|lxcbr\d*|lxdbr\d*|'
    r'vnet\d+|tun\d*|tap\d*|wg\d+|tailscale\d+|zt[0-9a-z]+|utun\d+|bond\d+|team\d+|'
    r'ifb\d+|dummy\d+|nlmon\d*|ovs-system|(ip6)?gre(tap)?\w*|ip6tnl\d*|ipip\d*|'
    r'tunl\d+|sit\d*|erspan\d*|vxlan\w*|geneve\d+|mac(vlan|vtap|sec)\w*|'
    r'vmnet\d+|vboxnet\d+|bnep\d+|bat\d+|vrf\d+|pimreg\d*)$'
)

# Linux 虚拟网卡驱动 (虚拟机网卡、蓝牙等有设备链路的虚拟接口)
LINUX_VIRTUAL_DRIVERS = {
    'virtio_net', 'vmxnet3', 'hv_netvsc', 'xen-netfront', 'xen_netfront',
    'veth', 'tun', 'tap', 'bridge', 'bonding', 'wireguard', 'dummy',
    'macvlan', 'ipvlan', 'vlan', '8021q', 'vxlan', 'geneve', 'ifb', 'team',
    'vmnet', 'vboxnet', 'mac80211_hwsim', 'netdevsim', 'bluetooth',
    'batman-adv', 'openvswitch', 'vrf',
}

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

def iface_name(iface):
    """获取接口名称"""
    return getattr(iface, 'name', None) or str(iface)


def iface_flags(iface):
    """
    获取接口标志位 (Linux IFF_* 位掩码)
    取不到时返回 0
    """
    try:
        return int(getattr(iface, 'flags', 0) or 0)
    except (TypeError, ValueError):
        return 0


# ---------- Linux: sysfs 接口信息 ----------

_linux_iface_info_cache = {}


def _linux_iface_info(name):
    """
    从 sysfs (/sys/class/net/<name>) 读取接口信息
    返回 dict，读取失败返回 None
    """
    if name in _linux_iface_info_cache:
        return _linux_iface_info_cache[name]

    info = None
    path = os.path.join(SYSFS_NET_PATH, name)
    device_path = os.path.join(path, 'device')

    if os.path.isdir(path):
        info = {
            'type': None,  # ARPHRD_* 类型 (ARPHRD_ETHER = 以太网)
            'driver': None,
            'devtype': '',
            'has_device': os.path.exists(device_path),
            'wireless': os.path.isdir(os.path.join(path, 'wireless')) or
                        os.path.isdir(os.path.join(path, 'phy80211')),
            'usb': False,
        }
        try:
            with open(os.path.join(path, 'type')) as f:
                info['type'] = int(f.read().strip(), 0)
        except (OSError, ValueError):
            pass
        try:
            info['driver'] = os.path.basename(os.readlink(os.path.join(device_path, 'driver')))
        except OSError:
            pass
        try:
            info['usb'] = '/usb' in os.readlink(device_path)
        except OSError:
            pass
        try:
            with open(os.path.join(path, 'uevent')) as f:
                for line in f:
                    if line.startswith('DEVTYPE='):
                        info['devtype'] = line.split('=', 1)[1].strip()
        except OSError:
            pass

    _linux_iface_info_cache[name] = info
    return info


def _linux_is_physical_interface(iface, name):
    """
    Linux 的接口没有驱动描述，按接口标志、名称和 sysfs 判断是否为物理网卡
    """
    flags = iface_flags(iface)

    if flags & IFF_LOOPBACK:
        return False
    # 点对点/隧道接口 (tun/wg/gre 等) 没有广播标志
    if flags and not flags & IFF_BROADCAST:
        return False

    # VLAN/无线子接口 (如 eno1.100) 和名称命中虚拟接口名单的排除
    if '.' in name or LINUX_VIRTUAL_IFACE_RE.match(name):
        return False

    info = _linux_iface_info(name)
    if info is None:
        # sysfs 不可用时仅按名称判断
        return bool(LINUX_PHYSICAL_IFACE_RE.match(name))

    if info['driver'] in LINUX_VIRTUAL_DRIVERS:
        return False
    # 只处理以太网类型接口
    if info['type'] not in (None, ARPHRD_ETHER):
        return False

    # 有物理设备 (PCI/USB/SDIO 等) 的接口，或名称符合物理网卡命名规则
    return info['has_device'] or bool(LINUX_PHYSICAL_IFACE_RE.match(name))


def iface_description(iface):
    """
    获取接口的可读描述
    Windows 为驱动描述，Linux 为网卡类型和驱动名
    """
    name = iface_name(iface)
    if not IS_LINUX:
        return getattr(iface, 'description', None) or name

    info = _linux_iface_info(name)
    if info is None:
        return name

    if info['type'] == ARPHRD_LOOPBACK:
        kind = '环回接口'
    elif info['devtype'] == 'wlan' or info['wireless']:
        kind = '无线网卡'
    else:
        kind = '以太网卡'
    return f"{kind} ({info['driver']})" if info['driver'] else kind


def iface_is_wireless(iface):
    """判断是否为无线网卡"""
    if IS_LINUX:
        info = _linux_iface_info(iface_name(iface))
        return bool(info and (info['devtype'] == 'wlan' or info['wireless']))

    desc = (getattr(iface, 'description', '') or '').lower()
    return 'wireless' in desc or 'wi-fi' in desc or 'wlan' in desc


def iface_is_usb(iface):
    """判断是否为 USB 网卡"""
    if IS_LINUX:
        info = _linux_iface_info(iface_name(iface))
        return bool(info and info['usb'])

    desc = (getattr(iface, 'description', '') or '').lower()
    return 'usb' in desc


def iface_label(iface):
    """接口的显示标签 (Linux 下带上接口名)"""
    desc = iface_description(iface)
    return f"{iface_name(iface)} - {desc}" if IS_LINUX else desc


def is_physical_interface(iface):
    """
    判断接口是否为物理网卡
    过滤掉虚拟网卡、环回接口、隧道接口等
    """
    name = iface_name(iface)

    # MAC地址检查（全0或无MAC的通常是虚拟接口）
    mac = (getattr(iface, 'mac', None) or '').replace(':', '').replace('-', '').upper()
    if mac in ('', '000000000000'):
        return False

    if IS_LINUX:
        return _linux_is_physical_interface(iface, name)

    desc = (getattr(iface, 'description', '') or '').lower()
    if not desc:
        return False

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

    name = name.lower()

    for keyword in virtual_keywords:
        if keyword in desc or keyword in name:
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
            cprint(f"    [{i}] {iface_name(iface)}  {iface_description(iface)}", Fore.WHITE)
        sys.exit(1)

    banner("网络接口列表")

    # 表头
    header = f"  {'索引':<5} {'接口名称':<30} {'MAC地址':<20} {'描述'}"
    cprint(header, Fore.CYAN, Style.BRIGHT)
    separator(width=80)

    for idx, iface in physical:
        mac = getattr(iface, 'mac', None) or 'N/A'
        name = iface_name(iface)
        desc = iface_description(iface)

        # Linux 下接口未启用 (down) 时收发不了数据包，标出来
        if IS_LINUX:
            flags = iface_flags(iface)
            if flags and not flags & IFF_UP:
                desc += " [未启用]"

        # 截断过长的描述
        if len(desc) > 50:
            desc = desc[:47] + "..."
        if len(name) > 30:
            name = name[:27] + "..."

        # 判断网卡类型
        if iface_is_wireless(iface):
            icon = '📶'
        elif iface_is_usb(iface):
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
                desc = iface_label(iface)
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
        name = iface_name(iface).lower()
        desc = iface_description(iface).lower()
        if search_term in name or search_term in desc:
            matched.append((idx, iface))

    if len(matched) == 0:
        error_msg(f"未找到匹配 '{interface_arg}' 的物理网卡")
        cprint("  可用接口:", Fore.WHITE)
        for idx, iface in physical:
            desc = iface_label(iface)
            cprint(f"    [{idx}] {desc}", Fore.WHITE)
        sys.exit(1)

    if len(matched) > 1:
        warning_msg(f"匹配到多个接口: '{interface_arg}'")
        for idx, iface in matched:
            desc = iface_label(iface)
            cprint(f"    [{idx}] {desc}", Fore.YELLOW)
        cprint()

    info_msg(f"已选择: {iface_label(matched[0][1])}")
    return matched


# ============ 数据包发送 ============

# 接口名 -> [已提示过的发送错误原因]
_send_error_reported = {}


def report_send_error(iface, err):
    """
    发送失败时提示原因 (同一接口相同原因不重复提示，每个接口最多提示 3 种原因)
    """
    name = iface_name(iface)
    reason = str(err)
    reported = _send_error_reported.setdefault(name, [])
    if reason in reported or len(reported) >= 3:
        return
    reported.append(reason)

    hint = ''
    if IS_LINUX and isinstance(err, OSError):
        if err.errno == errno.ENETDOWN:
            hint = f" (接口未启用，请执行: sudo ip link set {name} up)"
        elif err.errno in (errno.EPERM, errno.EACCES):
            hint = " (权限不足，请使用 sudo 运行)"
    clear_line()
    warning_msg(f"{iface_label(iface)} 发送失败: {reason}{hint}")


def check_send_permission():
    """
    检查是否有收发原始数据包的权限
    Linux 下需要 root 或 CAP_NET_RAW，否则收发都会失败
    """
    if not IS_LINUX:
        return

    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.close()
    except PermissionError:
        cprint()
        error_msg("权限不足: Linux 下需要以 root 权限运行")
        # 用当前解释器的完整路径，保证 sudo 下用的还是同一套 Python 环境
        cprint(f"  请重新运行: {Style.BRIGHT}sudo {sys.executable} {os.path.abspath(sys.argv[0])}{Style.RESET_ALL}")
        cprint()
        sys.exit(1)
    except OSError:
        # 其他错误交给后续流程处理
        pass


def check_interfaces_up(interfaces):
    """
    Linux 下接口必须处于启用 (up) 状态才能收发数据包，未启用时给出提示
    """
    for _, iface in interfaces:
        flags = iface_flags(iface)
        if flags and not flags & IFF_UP:
            name = iface_name(iface)
            warning_msg(f"接口 {name} 未启用 (down)，无法收发数据包")
            cprint(f"    请先执行: {Style.BRIGHT}sudo ip link set {name} up{Style.RESET_ALL}", Fore.WHITE)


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
    except Exception as e:
        # 链路不通时可能失败，提示原因后继续重试
        report_send_error(iface, e)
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
    返回: (AsyncSniffer 对象, 抓包 socket)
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

    # 抓包 socket 在当前线程同步创建，保证监听线程启动前就已经在收包
    # (AsyncSniffer 默认是在监听线程里才创建 socket 的)
    sock = conf.L2listen(iface=iface, filter=bpf_filter)
    sniffer = AsyncSniffer(
        opened_socket=sock,
        prn=process_packet,
        store=False
    )
    return sniffer, sock


def start_listeners(interfaces):
    """
    启动回复监听，同时使用:
    1. AsyncSniffer 后台监听
    2. 原始 UDP socket 轮询

    U-Boot 收到探测包后会立即回复且只回复一次，所以必须先启动监听再发送。

    返回: [[(AsyncSniffer, 抓包 socket), ...], UDP socket]
    """
    global success, received_reply_ip

    success = False
    received_reply_ip = None
    received_event.clear()

    sniffer_list = []
    for _, iface in interfaces:
        try:
            sniffer, sock = create_sniff_listener(iface)
            sniffer.start()
        except Exception:
            # 接口监听不了时只依赖 UDP socket
            continue
        sniffer_list.append((sniffer, sock))

    return [sniffer_list, create_raw_listener()]


def stop_listeners(listener):
    """停止回复监听"""
    for s, sock in listener[0]:
        try:
            s.stop()
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass
    listener[0] = []

    if listener[1] is not None:
        listener[1].close()
        listener[1] = None


def wait_for_reply(listener, timeout=1.0):
    """
    等待 U-Boot 的回复，只要任一监听方式收到回复就返回 True。
    """
    global received_reply_ip

    start_time = time.time()
    while time.time() - start_time < timeout:
        # AsyncSniffer 收到回复后会设置事件标志
        if received_event.is_set():
            return True

        # 原始 socket 轮询
        if listener[1] is not None:
            try:
                data, addr = listener[1].recvfrom(2048)
                if data == MAGIC_REPLY:
                    received_reply_ip = addr[0]
                    received_event.set()
                    return True
            except socket.timeout:
                pass
            except OSError:
                # socket 出错时关闭，后续只依赖 AsyncSniffer
                listener[1].close()
                listener[1] = None

    return received_event.is_set()


# ============ 发送循环 ============

def sender_single_interface(idx, iface):
    """单网卡模式"""
    global running

    count = 0
    elapsed = 0.0
    start_time = time.time()

    # 先启动监听，再发送
    listener = start_listeners([(idx, iface)])
    try:
        while running:
            # 等待期间可能已收到回复
            if received_event.is_set():
                return count, elapsed, True

            count += 1
            elapsed = time.time() - start_time

            result = send_uboot_packet(iface)

            status = f"{Fore.GREEN}↑{Style.RESET_ALL}" if result else f"{Fore.RED}×{Style.RESET_ALL}"
            progress = f"[{Style.BRIGHT}{count:>3}{Style.RESET_ALL}, {elapsed:5.1f}s] {status}"
            cprint(f"\r{progress}  监听中...", end='')

            # 发送后等待回复
            if wait_for_reply(listener, timeout=0.6):
                return count, elapsed, True

            # 等待后重试
            time.sleep(INTERVAL)

        return count, elapsed, False
    finally:
        stop_listeners(listener)


def sender_all_interfaces(interfaces):
    """
    多网卡模式：向所有物理网卡发送
    """
    global running

    count = 0
    elapsed = 0.0
    start_time = time.time()

    # 先启动监听，再发送
    listener = start_listeners(interfaces)
    try:
        while running:
            # 等待期间可能已收到回复
            if received_event.is_set():
                return count, elapsed, True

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

            # 发送后等待回复
            if wait_for_reply(listener, timeout=0.8):
                return count, elapsed, True

            time.sleep(INTERVAL)

        return count, elapsed, False
    finally:
        stop_listeners(listener)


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


def _open_browser_as_user(url):
    """
    Linux 下以 root 运行时，用 sudo 的原用户身份打开浏览器
    (root 访问不到原用户的图形会话)。返回发起打开的用户名，失败返回 None
    """
    user = os.environ.get('SUDO_USER', '')
    if not user or user == 'root' or shutil.which('xdg-open') is None:
        return None

    try:
        import pwd
        pw = pwd.getpwnam(user)
    except (ImportError, KeyError):
        return None

    runtime_dir = f"/run/user/{pw.pw_uid}"
    if not os.path.isdir(runtime_dir):
        return None

    # 浏览器需要在原用户的图形会话环境中启动
    env = {
        'HOME': pw.pw_dir,
        'USER': user,
        'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin'),
        'XDG_RUNTIME_DIR': runtime_dir,
        'DBUS_SESSION_BUS_ADDRESS': f'unix:path={runtime_dir}/bus',
        'DISPLAY': os.environ.get('DISPLAY', ':0'),
    }
    for key in ('WAYLAND_DISPLAY', 'XAUTHORITY', 'XDG_SESSION_TYPE', 'LANG'):
        if os.environ.get(key):
            env[key] = os.environ[key]

    try:
        subprocess.Popen(
            ['sudo', '-u', user, '--', 'env'] + [f'{k}={v}' for k, v in env.items()] + ['xdg-open', url],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
    except OSError:
        return None
    return user


def open_browser(url):
    """打开系统默认浏览器"""
    cprint(f"\n  正在打开浏览器...", Fore.CYAN)
    time.sleep(0.5)

    # root 访问不到原用户的图形会话，改用 sudo 的原用户身份打开
    if IS_LINUX and os.geteuid() == 0:
        user = _open_browser_as_user(url)
        if user:
            info_msg(f"已请求以用户 {Style.BRIGHT}{user}{Style.RESET_ALL} 的身份打开浏览器")
            cprint(f"  {Fore.CYAN}  若浏览器未自动打开，请手动访问: {Style.BRIGHT}{url}{Style.RESET_ALL}")
            return

    try:
        opened = webbrowser.open(url, new=2)
    except Exception as e:
        opened = False
        warning_msg(f"无法自动打开浏览器: {e}")

    if opened:
        success_msg(f"浏览器已打开: {Style.BRIGHT}{url}{Style.RESET_ALL}")
    else:
        warning_msg("无法自动打开浏览器")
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

    # Linux 下需要 root 权限才能收发数据包 (list 不需要)
    check_send_permission()

    # 解析接口
    interfaces = resolve_interfaces(interface_arg)
    check_interfaces_up(interfaces)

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
            desc = iface_label(iface)
            cprint(f"    [{idx}] {desc}", Fore.WHITE)
    else:
        idx, iface = interfaces[0]
        desc = iface_label(iface)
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
