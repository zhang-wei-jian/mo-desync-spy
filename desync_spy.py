# -*- coding: utf-8 -*-
r"""
RA2 / 心灵终结  不同步嫌疑人抓取器   (纯只读，不写游戏一个字节)

原理
----
Ares 在弹「不同步」框的瞬间，自己会写一份报告：
    <游戏目录>\debug\snapshot-<时间>\SYNC0.TXT
里面有一行 "Offending event: ... ID: N" —— N 是报告标记的玩家内部编号，
内部编号从 0 数（房主 = 0）。它不能单独证明谁导致了崩溃。名字从游戏目录
spawn.ini 的 [Settings] Name= / [OtherN] Name= 里取。

为什么不用读进程内存了
--------------------
之前靠猜内存地址（包队列、CRC 环）来比对，地址和字段偏移是猜的，
实测跟真实数据差 9 帧（MaxAhead=9），一堆误报。游戏自己写的报告才是权威。

用法
----
  双击 启动.bat                     # 自动模式：等游戏 -> 盯 debug 目录 -> 出声
  python desync_spy.py --history    # 历史上每次不同步都是谁干的
  python desync_spy.py --parse "E:\mo\Mental Omega\debug\snapshot-xxx\SYNC0.TXT"
  python desync_spy.py --selftest   # 自测，不需要游戏
  python desync_spy.py --mem        # 老路子（读内存，实验性，别当结论）

编号说明
--------
  游戏内部 0 = 房主（你自己），1 = 第 2 个人，2 = 第 3 个人 ……
  工具显示时一律换成从 1 数的人话，并且带上名字。
"""

import argparse
import ctypes
import ctypes.wintypes as wt
import os
import re
import shutil
import struct
import sys
import time

# 打包成 EXE 后 __file__ 在临时目录，要用 EXE 所在目录
APP_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))

# ============================ 彩色输出 ============================
# Windows 控制台默认不认 ANSI，要先打开 VT 处理；打不开（老系统/管道）就自动退回无色。
RESET, BOLD, DIM = "\x1b[0m", "\x1b[1m", "\x1b[2m"
RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN, WHITE, GREY = (
    "\x1b[91m", "\x1b[92m", "\x1b[93m", "\x1b[94m",
    "\x1b[95m", "\x1b[96m", "\x1b[97m", "\x1b[90m")
PALETTE = [CYAN, YELLOW, MAGENTA, GREEN, BLUE, WHITE, RED, GREY]   # 按玩家序号取色

_ANSI = None


def ansi_ok():
    """能不能用 ANSI 颜色。第一次调用时打开 Windows 的 VT 处理。"""
    global _ANSI
    if _ANSI is not None:
        return _ANSI
    _ANSI = False
    try:
        if os.name != "nt":
            _ANSI = bool(getattr(sys.stdout, "isatty", lambda: False)())
            return _ANSI
        k32 = ctypes.windll.kernel32
        h = k32.GetStdHandle(-11)          # STD_OUTPUT_HANDLE
        mode = wt.DWORD(0)
        if not k32.GetConsoleMode(h, ctypes.byref(mode)):
            return _ANSI                    # 输出被重定向 / 不是控制台
        if not (mode.value & 0x0004):       # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            if not k32.SetConsoleMode(h, mode.value | 0x0004):
                return _ANSI
        _ANSI = True
    except Exception:
        _ANSI = False
    return _ANSI


def paint(text, *codes):
    """给一段文字上色；不支持颜色时原样返回"""
    if not codes or not ansi_ok():
        return text
    return "".join(codes) + text + RESET


# ============================ 地址常量 ============================
# 零售版 gamemd.exe（基址 0x400000，DYNAMICBASE=false），地址为绝对地址
ADDR_RING      = 0x8B4204   # 网络事件环形队列
RING_SLOTS     = 16384
RING_STRIDE    = 111        # 每条记录 111 字节
OFF_TYPE       = 0          # +0  类型
OFF_SENDER     = 2          # +2  发送者ID (u8)
OFF_FRAME      = 3          # +3  帧号 (u32)
OFF_CRC        = 7          # +7  他的CRC (u32)
OFF_DELAY      = 13         # +13 提前帧数 (u8)
PKT_FRAMESYNC  = 28         # 帧同步包的类型号

ADDR_MYCRC     = 0xB04474   # 本地 CRC 环 256 x u32，索引 = 帧号 & 0xFF
MYCRC_SLOTS    = 256

ADDR_CURFRAME  = 0xA8ED84   # 当前逻辑帧计数 (u32)
ADDR_SNAPSHOT  = 0xAC6660   # 帧快照环（找玩家名字用）
SNAP_STRIDE    = 828

# 调试期：自动把关键内存块存盘，事后离线分析真实结构
DUMP_DIR   = os.path.join(APP_DIR, "dumps")
DUMP_SLOTS = 3

# ============================ Win32 ============================
PROCESS_VM_READ            = 0x0010
PROCESS_QUERY_INFORMATION  = 0x0400

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE  = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010

MAX_PATH = 260


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize",              wt.DWORD),
        ("cntUsage",            wt.DWORD),
        ("th32ProcessID",       wt.DWORD),
        ("th32DefaultHeapID",   ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID",        wt.DWORD),
        ("cntThreads",          wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase",      ctypes.c_long),
        ("dwFlags",             wt.DWORD),
        ("szExeFile",           wt.WCHAR * MAX_PATH),
    ]


class MODULEENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize",        wt.DWORD),
        ("th32ModuleID",  wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("GlblcntUsage",  wt.DWORD),
        ("ProccntUsage",  wt.DWORD),
        ("modBaseAddr",   ctypes.c_void_p),
        ("modBaseSize",   wt.DWORD),
        ("hModule",       wt.HMODULE),
        ("szModule",      wt.WCHAR * 256),
        ("szExePath",     wt.WCHAR * MAX_PATH),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


def find_pid(exe_name):
    """按 exe 名字找进程 PID"""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return None
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == exe_name.lower():
                return entry.th32ProcessID
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return None


def list_pids(exe_name):
    """所有同名进程的 PID"""
    out = []
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return out
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            if entry.szExeFile.lower() == exe_name.lower():
                out.append(entry.th32ProcessID)
            ok = kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snap)
    return out


def proc_start_time(pid):
    """进程启动时间（epoch 秒），拿不到返回 None"""
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        c, e, k, u = wt.FILETIME(), wt.FILETIME(), wt.FILETIME(), wt.FILETIME()
        if not k32.GetProcessTimes(h, ctypes.byref(c), ctypes.byref(e),
                                   ctypes.byref(k), ctypes.byref(u)):
            return None
        t = (c.dwHighDateTime << 32) | c.dwLowDateTime
        return t / 1e7 - 11644473600
    finally:
        k32.CloseHandle(h)


WNDENUMPROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)


def window_info(pid):
    """这个进程的可见顶层窗口：[(标题, 宽, 高), ...]"""
    res = []

    def cb(hwnd, lp):
        p = wt.DWORD(0)
        ctypes.windll.user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid and ctypes.windll.user32.IsWindowVisible(hwnd):
            n = ctypes.windll.user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            ctypes.windll.user32.GetWindowTextW(hwnd, buf, n + 1)
            r = wt.RECT()
            if ctypes.windll.user32.GetWindowRect(hwnd, ctypes.byref(r)):
                w = r.right - r.left
                h = r.bottom - r.top
                if w > 0 and h > 0:
                    res.append((buf.value, w, h))
        return True

    try:
        ctypes.windll.user32.EnumWindows(WNDENUMPROC(cb), 0)
    except Exception:
        return res
    return res


def debug_log_age(game_dir):
    """debug\\debug.log 多久没更新了（秒）；没有这个文件返回 None"""
    if not game_dir:
        return None
    p = os.path.join(game_dir, "debug", "debug.log")
    try:
        return time.time() - os.path.getmtime(p)
    except OSError:
        return None


def session_is_live(pid, game_dir, max_idle=20.0):
    """是不是真的有一局在跑。
    对局中引擎每帧都在写 debug\\debug.log，所以「日志还在更新」= 真在玩。
    没有日志功能时退而求其次看窗口大小（崩溃报错框是小窗口，会被排除）。"""
    age = debug_log_age(game_dir)
    if age is not None:
        return age <= max_idle, f"debug.log {age:.0f} 秒前写过"
    for title, w, h in window_info(pid):
        if w >= 640 and h >= 480 and "error" not in title.lower() and "错误" not in title:
            return True, f"窗口 {w}x{h}"
    return False, "没有对局迹象"


def module_base(pid):
    """取主模块（exe）的加载基址，正常是 0x400000"""
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snap == -1:
        return None
    try:
        entry = MODULEENTRY32W()
        entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
        if kernel32.Module32FirstW(snap, ctypes.byref(entry)):
            return int(entry.modBaseAddr or 0)
    finally:
        kernel32.CloseHandle(snap)
    return None


class MemReader:
    def __init__(self, pid):
        self.pid = pid
        self.h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not self.h:
            err = ctypes.get_last_error()
            raise PermissionError(err)

    def read(self, addr, size):
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            self.h, ctypes.c_void_p(addr), buf, ctypes.c_size_t(size), ctypes.byref(got)
        )
        if not ok:
            raise OSError(ctypes.get_last_error())
        return buf.raw[: got.value]

    def u32(self, addr):
        return struct.unpack("<I", self.read(addr, 4))[0]

    def close(self):
        if self.h:
            kernel32.CloseHandle(self.h)
            self.h = None


# ============================ 内存快照（调试/校准用） ============================
def dump_state(mem, slot, note="", full_window=True):
    """把关键内存块存成文件，供离线分析真实结构。失败就算了，不影响监视。

    格式: b'DSPY' + N(u32) + N*(addr(u32), len(u32)) + 各块原始字节
    """
    blocks = []

    def grab(addr, size):
        try:
            b = mem.read(addr, size)
        except OSError:
            return None
        return b if len(b) == size else None

    ring_len = RING_SLOTS * RING_STRIDE
    b = grab(ADDR_RING, ring_len)
    if b is None:
        return None
    blocks.append((ADDR_RING, b))

    for addr, size in (
        (ADDR_MYCRC, MYCRC_SLOTS * 4),
        (ADDR_CURFRAME, 4),
        (ADDR_SNAPSHOT, 32 * SNAP_STRIDE),
    ):
        b = grab(addr, size)
        if b:
            blocks.append((addr, b))

    if full_window:
        # 0x400000..0xC00000 里能读的每 64KB 都存下来（这才是能离线定结构的关键）
        for a in range(0x400000, 0xC00000, 0x10000):
            if a < ADDR_RING + ring_len and a + 0x10000 > ADDR_RING:
                continue          # 和队列重叠，已经有整块了
            b = grab(a, 0x10000)
            if b:
                blocks.append((a, b))

    try:
        os.makedirs(DUMP_DIR, exist_ok=True)
        path = os.path.join(DUMP_DIR, f"state_{slot}.bin")
        hdr = [b"DSPY", struct.pack("<I", len(blocks))]
        hdr += [struct.pack("<II", a, len(b)) for a, b in blocks]
        with open(path, "wb") as f:
            for h in hdr:
                f.write(h)
            for _a, b in blocks:
                f.write(b)
        cur = None
        for a, b in blocks:
            if a == ADDR_CURFRAME:
                cur = struct.unpack("<I", b)[0]
        with open(os.path.join(DUMP_DIR, f"state_{slot}.txt"), "w", encoding="utf-8") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  帧={cur}  {note}  "
                    f"块数={len(blocks)} 总字节={sum(len(b) for _a, b in blocks)}\n")
        return path
    except Exception:
        return None


def load_dump(path):
    """读回 dump_state 写的文件 -> (块列表, 按地址查字节的函数)"""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"DSPY":
        raise ValueError("不是本工具的快照文件")
    n = struct.unpack_from("<I", data, 4)[0]
    pos = 8
    index = []
    for _ in range(n):
        a, ln = struct.unpack_from("<II", data, pos)
        pos += 8
        index.append((a, ln))
    blocks = []
    for a, ln in index:
        blocks.append((a, data[pos: pos + ln]))
        pos += ln

    def region(addr, size):
        """从任意地址取 size 字节，可跨块；取不到返回 None"""
        out = bytearray()
        cur = addr
        while len(out) < size:
            blk = next((b for a, b in blocks if a <= cur < a + len(b)), None)
            if blk is None:
                return None
            a = next(a for a, b in blocks if a <= cur < a + len(b))
            start = cur - a
            take = min(size - len(out), len(blk) - start)
            out += blk[start: start + take]
            cur += take
        return bytes(out)

    return blocks, region


def analyze_dump(path):
    """离线分析：看真实字节里到底藏着什么，用来校正结构"""
    blocks, region = load_dump(path)
    print(f"文件: {path}")
    print(f"块数 {len(blocks)}，总字节 {sum(len(b) for _a, b in blocks)}")
    print("块范围: " + ", ".join(f"0x{a:X}+{len(b):#x}" for a, b in blocks[:6]) + (" ..." if len(blocks) > 6 else ""))

    cur_b = region(ADDR_CURFRAME, 4)
    cur = struct.unpack("<I", cur_b)[0] if cur_b else None
    print(f"\n当前帧计数器 (0x{ADDR_CURFRAME:X}) = {cur}")

    ring = region(ADDR_RING, RING_SLOTS * RING_STRIDE)
    if not ring:
        print(f"! 读不到队列区 0x{ADDR_RING:X}")
        return 1
    n = len(ring) // RING_STRIDE
    print(f"队列 0x{ADDR_RING:X}: {len(ring)} 字节 / {n} 槽 x {RING_STRIDE}")

    print(f"\n--- 按首字节分类（前 8 多） ---")
    by_type = {}
    for i in range(n):
        t = ring[i * RING_STRIDE]
        by_type[t] = by_type.get(t, 0) + 1
    for t, c in sorted(by_type.items(), key=lambda kv: -kv[1])[:8]:
        print(f"  type={t:3d}: {c} 槽")

    print(f"\n--- type=={PKT_FRAMESYNC} 的记录 ---")
    ids, frames, samples = {}, [], []
    for i in range(n):
        b = i * RING_STRIDE
        if ring[b] != PKT_FRAMESYNC:
            continue
        ids[ring[b + OFF_SENDER]] = ids.get(ring[b + OFF_SENDER], 0) + 1
        f = struct.unpack_from("<I", ring, b + OFF_FRAME)[0]
        if 0 < f < 60_000_000:
            frames.append(f)
        if len(samples) < 8:
            samples.append((i, ring[b: b + 32]))
    print(f"  条数: {sum(ids.values())}")
    print(f"  +2 字节分布: {sorted(ids.items())[:12]}")
    if frames:
        print(f"  帧号: {min(frames)} .. {max(frames)}  (当前帧={cur})")
    for i, raw in samples:
        print(f"  槽{i:5d}: {raw.hex(' ')}")

    crc = region(ADDR_MYCRC, MYCRC_SLOTS * 4)
    if crc:
        vals = struct.unpack("<256I", crc)
        nz = sum(1 for v in vals if v)
        print(f"\n我的CRC环 0x{ADDR_MYCRC:X}: 非零 {nz}/256")
        print(f"  样本: {[hex(v) for v in vals[:6]]}")
    return 0


# ============================ 解析逻辑（纯函数，可自测） ============================
def parse_ring(buf, max_frame=60_000_000):
    """把环形队列原始字节解析成 {(关键帧, 发送者ID): CRC}

    关键帧 = 包里的帧号 - 提前帧数（延迟抵消后才是真正对应的那一帧）
    """
    out = {}
    n = len(buf) // RING_STRIDE
    for i in range(n):
        b = i * RING_STRIDE
        if buf[b + OFF_TYPE] != PKT_FRAMESYNC:
            continue
        sender = buf[b + OFF_SENDER]
        if sender > 63:                      # 合理的玩家槽位 0..7，留余量
            continue
        frame = struct.unpack_from("<I", buf, b + OFF_FRAME)[0]
        if frame == 0 or frame > max_frame:   # 垃圾过滤
            continue
        crc = struct.unpack_from("<I", buf, b + OFF_CRC)[0]
        if crc == 0:                         # 还没算出来的空槽
            continue
        delay = buf[b + OFF_DELAY]
        key = frame - delay
        if key <= 0:
            continue
        out[(key, sender)] = crc
    return out


def verify_ring_shape(buf):
    """诊断用：返回 (帧同步包数, 帧号最小, 帧号最大, 发送者集合)"""
    recs = parse_ring(buf)
    if not recs:
        return 0, None, None, set()
    frames = [k for (k, s) in recs]
    senders = sorted({s for (k, s) in recs})
    return len(recs), min(frames), max(frames), senders


def judge(records, my_crc, cur_frame, window=256):
    """对每一个可判定帧做一致性分析。

    records : {(关键帧, 发送者ID): CRC}
    my_crc  : callable(帧) -> 我的CRC 或 None
    返回 [(帧, {发送者ID: 布尔(一致)}, 判定说明)]
    """
    by_key = {}
    for (key, sender), crc in records.items():
        if not (cur_frame - window <= key <= cur_frame):
            continue
        by_key.setdefault(key, {})[sender] = crc

    results = []
    for key in sorted(by_key, reverse=True):
        senders = by_key[key]
        mine = my_crc(key)
        if mine is None:
            continue

        groups = {}
        for s, c in senders.items():
            groups.setdefault(c, []).append(s)

        # 所有人（含我）都一致
        if all(c == mine for c in senders.values()):
            results.append((key, {s: True for s in senders}, "全部一致"))
            continue

        groups.setdefault(mine, []).append("我")
        sizes = sorted(((len(v), crc_, v) for crc_, v in groups.items()),
                       key=lambda t: -t[0])

        if len(sizes) == 1:
            verdict = "全部一致"
        elif len(senders) == 1:
            # 只有一个人在对局里报了帧校验，没法投票 —— 但「不符」这个事实成立
            only = next(iter(senders))
            verdict = f"{only}号 跟你不同步"
        elif sizes[0][0] == sizes[1][0]:
            # 最大两组一样大：只有两方对峙，分不出谁错
            verdict = "无法判定（两方平票，你自己没改内存的话就是他）"
        else:
            # 多数派之外的都算少数派（我自己可能就在里面）
            minority = [s for (_n, _c, g) in sizes[1:] for s in g]
            if "我" in minority:
                verdict = "!! 你自己是少数派（可能是你这边的问题，或真 bug）"
            else:
                culprits = [s for s in minority if s != "我"]
                verdict = "嫌疑人 = " + ", ".join(str(x) for x in sorted(culprits)) + " 号"
        results.append((key, {s: (c == mine) for s, c in senders.items()}, verdict))
    return results


# ============================ 自测 ============================
def selftest():
    print("=== 自测解析 / 判定逻辑（不需要游戏） ===")

    def build(records):
        buf = bytearray(RING_SLOTS * RING_STRIDE)
        for i, (sender, frame, crc, delay) in enumerate(records):
            b = i * RING_STRIDE
            buf[b + OFF_TYPE] = PKT_FRAMESYNC
            buf[b + OFF_SENDER] = sender
            struct.pack_into("<I", buf, b + OFF_FRAME, frame)
            struct.pack_into("<I", buf, b + OFF_CRC, crc)
            buf[b + OFF_DELAY] = delay
        return bytes(buf)

    ok = True

    # 1) 基本解析
    buf = build([(1, 1000, 0xAAAA, 0), (2, 1000, 0xBBBB, 0), (3, 1001, 0xCCCC, 0)])
    recs = parse_ring(buf)
    exp = {(1000, 1): 0xAAAA, (1000, 2): 0xBBBB, (1001, 3): 0xCCCC}
    r1 = recs == exp
    print(f"  [{'OK' if r1 else 'FAIL'}] 解析环形队列  -> {recs}")
    ok &= r1

    # 2) 延迟抵消：帧号 1010 提前 10 帧，关键帧应为 1000
    buf = build([(1, 1010, 0x1234, 10)])
    recs = parse_ring(buf)
    r2 = recs == {(1000, 1): 0x1234}
    print(f"  [{'OK' if r2 else 'FAIL'}] 延迟抵消(1010-10=1000) -> {recs}")
    ok &= r2

    # 3) 垃圾过滤：CRC=0 / 帧号 0 / 类型不对，都应被丢掉
    bad = bytearray(RING_SLOTS * RING_STRIDE)
    for i, (t, s, f, c) in enumerate([(28, 1, 500, 0), (28, 1, 0, 0x9), (7, 1, 500, 0x9)]):
        b = i * RING_STRIDE
        bad[b] = t
        bad[b + OFF_SENDER] = s
        struct.pack_into("<I", bad, b + OFF_FRAME, f)
        struct.pack_into("<I", bad, b + OFF_CRC, c)
    r3 = parse_ring(bytes(bad)) == {}
    print(f"  [{'OK' if r3 else 'FAIL'}] 垃圾数据过滤 -> {parse_ring(bytes(bad))}")
    ok &= r3

    # 4) 多数票：3人局，2号是少数派
    buf = build([(1, 2000, 0x11, 0), (2, 2000, 0x99, 0), (3, 2000, 0x11, 0)])
    recs = parse_ring(buf)
    mine = {2000: 0x11}
    res = judge(recs, lambda f: mine.get(f), cur_frame=2000)
    v = res[0][2] if res else ""
    r4 = "2" in v and "嫌疑人" in v
    print(f"  [{'OK' if r4 else 'FAIL'}] 3人局多数票 -> {v}")
    ok &= r4

    # 5) 只有一个人报包：不能投票，但要点明是谁跟你不同步
    buf = build([(1, 3000, 0x22, 0)])
    recs = parse_ring(buf)
    res = judge(recs, lambda f: 0x33, cur_frame=3000)
    v = res[0][2] if res else ""
    r5 = "1号" in v and "不同步" in v
    print(f"  [{'OK' if r5 else 'FAIL'}] 单人局不同步 -> {v}")
    ok &= r5

    # 6) 我自己是少数派
    buf = build([(1, 4000, 0x55, 0), (2, 4000, 0x55, 0), (3, 4000, 0x55, 0)])
    recs = parse_ring(buf)
    res = judge(recs, lambda f: 0xAA, cur_frame=4000)
    v = res[0][2] if res else ""
    r6 = "你自己" in v
    print(f"  [{'OK' if r6 else 'FAIL'}] 自己是少数派 -> {v}")
    ok &= r6

    print("\n自测结果:", "全部通过" if ok else "有失败项")
    return 0 if ok else 1


# ============================ 三种运行模式 ============================
def connect():
    pid = find_pid("gamemd.exe")
    if not pid:
        print("没找到 gamemd.exe，先把游戏开起来。")
        return None, None
    base = module_base(pid) or 0
    print(f"进程 PID = {pid}   模块基址 = 0x{base:X}")
    if base and base != 0x400000:
        print(f"  ! 基址不是 0x400000，本工具地址表按 0x400000 写死，暂不支持。")
        return None, None
    try:
        mem = MemReader(pid)
    except PermissionError as e:
        print(f"\n打不开进程（Win32 错误 {e.args[0]}）。")
        print("游戏是管理员权限跑的，你也必须以【管理员身份】运行命令行：")
        print("  右键 Windows 终端 / cmd  ->  以管理员身份运行")
        return None, None
    return mem, pid


def mode_check(mem):
    print("\n=== 诊断 ===")
    hdr = mem.read(0x400000, 2)
    print(f"PE 头 0x400000 = {hdr!r}   ({'正常 MZ' if hdr[:2] == b'MZ' else '!!! 基址不对'})")

    try:
        cur = mem.u32(ADDR_CURFRAME)
    except OSError:
        cur = None
    print(f"当前逻辑帧 {ADDR_CURFRAME:#x} = {cur}")

    try:
        buf = mem.read(ADDR_RING, RING_SLOTS * RING_STRIDE)
    except OSError as e:
        print(f"读环形队列失败: {e}")
        return 1
    n, lo, hi, senders = verify_ring_shape(buf)
    print(f"环形队列 {ADDR_RING:#x}: 有效同步包 {n} 条")
    if n:
        print(f"  帧号范围 {lo} .. {hi}")
        print(f"  出现过的发送者ID: {senders}")
    else:
        print("  队列里没有同步包 —— 正常，只有联机对局中才会有。单机/大厅时不出现。")

    try:
        crc = struct.unpack("<256I", mem.read(ADDR_MYCRC, MYCRC_SLOTS * 4))
        nz = sum(1 for x in crc if x)
        print(f"本地CRC环 {ADDR_MYCRC:#x}: 256 槽中非零 {nz} 个"
              f"（对局中应接近 256，说明引擎在持续写入）")
        if nz:
            print(f"  样例: [{crc[(cur or 0) & 0xFF]:#010x}] <- 当前帧那一格")
    except OSError as e:
        print(f"读CRC环失败: {e}")
        return 1

    print("\n结论: 地址能读通、数据形状合理 → 可以开始 --watch。" if n or nz
          else "\n结论: 能读通，但没数据。进一局联机再跑本诊断。")
    return 0


def mode_snapshot(mem):
    """在整个帧快照环里按出现频率找玩家名字。

    名字在每一帧的快照里都存一份，256 帧环 → 真名字的出现次数会顶到几百。
    所以「出现最多的可读串」基本就是人名，比猜结构稳。
    """
    print("\n=== 找玩家名字（按出现频率扫） ===")
    total = SNAP_STRIDE * 256
    buf = bytearray()
    got = 0
    try:
        while got < total:
            n = min(65536, total - got)
            buf += mem.read(ADDR_SNAPSHOT + got, n)
            got += n
    except OSError as e:
        print(f"读取失败: {e}")
        return 1

    data = bytes(buf)
    print(f"扫了 {len(data)} 字节（{ADDR_SNAPSHOT:#x} 起）")

    import re
    from collections import Counter

    cnt = Counter(m.group().decode("ascii") for m in re.finditer(rb"[\x21-\x7e]{3,20}", data))

    def looks_name(s):
        if len(set(s)) <= 1:            # aaaaa
            return False
        if not any(c.isalpha() for c in s):
            return False
        return True

    cands = sorted(((c, s) for s, c in cnt.items() if looks_name(s)), reverse=True)
    if not cands:
        print("\n没找到任何可读字符串 —— 这块地址多半不对。")
        print("先按 1 诊断，把结果给我，别按 3 了。")
        return 0

    print("\n出现次数最多的前 20 个串（真名字会排在最前面）：")
    for c, s in cands[:20]:
        print(f"  {c:6d} 次   {s}")
    print("\n认出哪个是玩家名，就按游戏里 0-7 号的顺序对一下。")
    return 0


def mode_watch(mem, interval=0.3):
    print("\n=== 监视中（Ctrl+C 退出） ===")
    print("准备就绪。进联机对局后，出现不同步时会打印嫌疑人。\n")

    log_path = os.path.join(APP_DIR, "desync_log.txt")
    logf = open(log_path, "a", encoding="utf-8", buffering=1)
    logf.write(f"\n===== {time.strftime('%Y-%m-%d %H:%M:%S')} 开始监视 PID={mem.pid} =====\n")
    print(f"每条命中都同时写进: {log_path}")
    print("弹窗盖住窗口、或者游戏崩了，事后看这个文件就行。")
    print("!! 当前是校准模式：下面的结论还没用真实数据验证过，先别当真。")
    print("!! 每 30 秒自动存一份内存快照到 dumps\\ ，不用你操作。\n")

    seen = set()
    last_state = {}
    fails = 0
    hits = 0
    dump_slot = 0
    dump_every = 30.0
    last_dump = time.time()
    try:
        while True:
            try:
                cur = mem.u32(ADDR_CURFRAME)
                buf = mem.read(ADDR_RING, RING_SLOTS * RING_STRIDE)
                crc_raw = mem.read(ADDR_MYCRC, MYCRC_SLOTS * 4)
            except OSError as e:
                # 299 = PARTIAL_COPY，切换地图/读盘/进程退出时会出现，先重试别急着退
                fails += 1
                if fails >= 6:
                    print(f"\n连续 {fails} 次读取失败（错误 {e}），游戏应该已经退出或换了进程。")
                    print(f"已记录的 {hits} 条都在: {log_path}")
                    return 1
                time.sleep(0.5)
                continue
            fails = 0

            crc_ring = struct.unpack("<256I", crc_raw)

            def my_crc(frame):
                v = crc_ring[frame & 0xFF]
                return v or None

            recs = parse_ring(buf)
            if recs:
                for key, agree, verdict in judge(recs, my_crc, cur):
                    if verdict == "全部一致":
                        continue
                    sig = (key, verdict)
                    if sig in seen or last_state.get(key) == verdict:
                        continue
                    seen.add(sig)
                    last_state[key] = verdict
                    hits += 1
                    mark = " ".join(
                        f"{s}号={'>一致' if a else 'X不符'}" for s, a in sorted(agree.items())
                    )
                    line = f"[帧 {key}] {mark}   ->  {verdict}"
                    print(line, flush=True)
                    logf.write(f"[{time.strftime('%H:%M:%S')}] {line}\n")
                    # 命中那一刻额外存一份，方便对真实数据
                    dump_state(mem, dump_slot, f"命中 帧{key} {verdict}")
                    dump_slot = (dump_slot + 1) % DUMP_SLOTS

            now = time.time()
            if now - last_dump >= dump_every:
                last_dump = now
                dump_state(mem, dump_slot, "定时")
                dump_slot = (dump_slot + 1) % DUMP_SLOTS

            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n已退出。本次共记录 {hits} 条。")
        print(f"记录文件: {log_path}")
        return 0
    finally:
        try:
            logf.close()
        except Exception:
            pass


# ============ 从游戏自己写的不同步报告里读被标记的玩家（不用猜内存） ===
# Ares 在弹框那一刻会把 SYNC*.TXT 写进 debug\snapshot-*\，里面直接写着
#   "Offending event: ... ID: N"
# N = 报告标记的玩家内部编号，从 0 数（房主是 0）。名字在 spawn.ini 里。
# 这条路不用管理员权限、不用猜地址。

GAME_DIRS = [r"E:\mo\Mental Omega", r"E:\AnLink\Mental Omega"]   # 最后的备选
GAME_DIR_OVERRIDE = None   # --game-dir 指定的目录
SAVED_DIR_FILE = os.path.join(APP_DIR, "game_dir.txt")


def load_saved_dir():
    try:
        with open(SAVED_DIR_FILE, encoding="utf-8") as f:
            d = f.read().strip()
        return d or None
    except OSError:
        return None


def save_game_dir(d):
    """自动找到游戏目录后记下来，换电脑也不用改代码"""
    if not d or d == load_saved_dir():
        return
    try:
        with open(SAVED_DIR_FILE, "w", encoding="utf-8") as f:
            f.write(d)
    except OSError:
        pass


def candidate_dirs():
    """优先级：--game-dir > game_dir.txt > 写死的备选；只留真的有 gamemd.exe 的，去重"""
    out = []
    for d in [GAME_DIR_OVERRIDE, load_saved_dir()] + GAME_DIRS:
        if d and d not in out and os.path.isfile(os.path.join(d, "gamemd.exe")):
            out.append(d)
    return out


def exe_dir(pid):
    """取进程 exe 所在目录（只要 QUERY_LIMITED_INFORMATION，不需要提权）"""
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x1000, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wt.DWORD(1024)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return os.path.dirname(buf.value)
        return None
    finally:
        k32.CloseHandle(h)


def guess_game_dir():
    c = candidate_dirs()
    return c[0] if c else None


def read_player_names(game_dir):
    """spawn.ini：[Settings] Name=房主 -> 0 号；[Other1] Name=xx -> 1 号"""
    names = {}
    path = os.path.join(game_dir, "spawn.ini")
    try:
        with open(path, encoding="latin-1", errors="replace") as f:
            raw = f.read()
    except OSError:
        return names
    cur = None
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("[") and s.endswith("]"):
            cur = s[1:-1].strip().lower()
            continue
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        if k.strip().lower() != "name":
            continue
        v = v.strip()
        if not v:
            continue
        if cur == "settings":
            names[0] = v
        elif cur and cur.startswith("other"):
            try:
                names[int(cur[5:])] = v
            except ValueError:
                pass
    return names


def newest_sync(game_dir):
    """最新的 SYNC*.TXT，返回 (mtime, 路径)"""
    best = None
    dbg = os.path.join(game_dir, "debug")
    try:
        subs = os.listdir(dbg)
    except OSError:
        return None
    for d in subs:
        if not d.lower().startswith("snapshot"):
            continue
        sub = os.path.join(dbg, d)
        if not os.path.isdir(sub):
            continue
        try:
            files = os.listdir(sub)
        except OSError:
            continue
        for f in files:
            fu = f.upper()
            if not (fu.startswith("SYNC") and fu.endswith(".TXT")):
                continue
            p = os.path.join(sub, f)
            try:
                m = os.path.getmtime(p)
            except OSError:
                continue
            if best is None or m > best[0]:
                best = (m, p)
    return best


def parse_sync(path):
    """只读文件头部（后面是几万个单位的清单，别读）"""
    info = {}
    try:
        with open(path, encoding="latin-1", errors="replace") as f:
            text = f.read(120000)
    except OSError:
        return info
    m = re.search(r"Player Name:\s*(.+)", text)
    if m:
        info["me"] = m.group(1).strip()
    m = re.search(r"My Frame:\s*([0-9A-Fa-f]+)", text)
    if m:
        info["frame"] = int(m.group(1), 16)
    idx = text.find("Offending event:")
    if idx >= 0:
        blk = text[idx:idx + 400]

        def grab(pat, base=10):
            mm = re.search(pat, blk)
            if not mm:
                return None
            try:
                return int(mm.group(1), base)
            except ValueError:
                return None

        info["ev_type"] = grab(r"Type:\s*([0-9A-Fa-f]+)", 16)
        info["ev_frame"] = grab(r"Frame:\s*([0-9A-Fa-f]+)", 16)
        info["ev_id"] = grab(r"ID:\s*(\d+)")
        info["ev_count"] = grab(r"CommandCount:\s*(\d+)")
        info["ev_delay"] = grab(r"Delay:\s*(\d+)")
        mm = re.search(r"CRC:\s*([0-9A-Fa-f]+)", blk)
        info["ev_crc"] = mm.group(1).upper() if mm else None
    return info


def last_game_players(txt):
    """debug.log 会残留前几局的 Player 行，只取最后一次 'Player 0,' 开始的那一组 = 最新一局"""
    i = txt.rfind("Player 0, Name:")
    if i >= 0:
        txt = txt[i:]
    return re.findall(r"Player (\d+), Name: (.*?), ID (\d+)", txt)


def read_id_map(sync_path, game_dir=None):
    """debug.log 里 'Player N, Name: X, ID M'：报告编号(House ID) M -> (spawn.ini 第 N 个, 首字母 X)。
    游戏开局会重新分配内部编号，所以不能直接拿 spawn.ini 的顺序当编号。"""
    cands = [os.path.join(os.path.dirname(os.path.abspath(sync_path)), "debug.log")]
    if game_dir:
        cands.append(os.path.join(game_dir, "debug", "debug.log"))
    for p in cands:
        try:
            with open(p, encoding="latin-1", errors="replace") as f:
                txt = f.read()
        except OSError:
            continue
        found = last_game_players(txt)
        if found:
            mp = {}
            # SYNC 报告里的 ID = 行尾的 ID M（House ID）。
            # 已用 23:45 那局按阵营核对：House ID 0 = Russia = kiuki(Side=3)。
            for slot, ini, iid in found:   # 后出现的覆盖前面的
                mp[int(iid)] = (int(slot), ini.strip())
            return mp, p
    return {}, None


def resolve_player(evid, sync_path, names, game_dir=None):
    """返回 (显示文字, 用到的 debug.log 路径或 None)"""
    mp, src = read_id_map(sync_path, game_dir)
    if not mp:
        return (f"无法确定（内部编号 {evid}，但读不到编号对照表 debug.log，"
                f"不能按 spawn.ini 顺序瞎套）"), None
    if evid not in mp:
        return f"无法确定（内部编号 {evid} 不在对照表里）", src
    slot, initial = mp[evid]
    nm = names.get(slot)
    if nm is None:
        return f"spawn.ini 第 {slot + 1} 个人（名字首字母 {initial}，spawn.ini 里没这个人）", src
    if initial and not nm.startswith(initial):
        return (f"无法确定（对照表说是 spawn.ini 第 {slot + 1} 个人，首字母 {initial}，"
                f"但 spawn.ini 里那个人叫 {nm}，对不上）"), src
    return f"玩家{slot + 1}  {nm}", src


def guess_names_for(sync_path):
    """从 SYNC 文件的位置倒推游戏目录，读 spawn.ini 里的名字"""
    d = os.path.dirname(os.path.abspath(sync_path))
    for _ in range(4):
        if os.path.isfile(os.path.join(d, "spawn.ini")) or \
           os.path.isfile(os.path.join(d, "gamemd.exe")):
            return read_player_names(d)
        nd = os.path.dirname(d)
        if nd == d:
            break
        d = nd
    return {}


def snapshot_names(sync_path, game_dir=None):
    """出报告那一刻把 spawn.ini 存进快照目录，名字以这份副本为准（不用启动时的旧名单）"""
    snap = os.path.dirname(os.path.abspath(sync_path))
    copy = os.path.join(snap, "spawn.ini")
    if game_dir and not os.path.isfile(copy):
        try:
            shutil.copy2(os.path.join(game_dir, "spawn.ini"), copy)
        except OSError:
            pass
    if os.path.isfile(copy):
        return read_player_names(snap)
    return read_player_names(game_dir) if game_dir else {}


def live_roster(game_dir):
    """当前 debug.log 里真正进了这局的人（Player N 行），配上 spawn.ini 全名。
    还没进游戏时返回 None。"""
    p = os.path.join(game_dir, "debug", "debug.log")
    try:
        with open(p, encoding="latin-1", errors="replace") as f:
            txt = f.read()
    except OSError:
        return None
    found = last_game_players(txt)
    if not found:
        return None
    names = read_player_names(game_dir)
    cur = {}
    for slot, ini, iid in found:   # 后出现的覆盖前面的 = 最新一局
        cur[int(slot)] = (ini.strip(), int(iid))
    out = []
    for slot in sorted(cur):
        ini, iid = cur[slot]
        nm = names.get(slot)
        if nm is None or (ini and not nm.startswith(ini)):
            nm = f"?(首字母{ini})"
        out.append(f"玩家{slot + 1}={nm}[ID{iid}]")
    return "  |  ".join(out)


def roster_colored(s):
    """把 live_roster 的一行按玩家上色；无色模式下原样返回"""
    if not s or not ansi_ok():
        return s
    out = []
    for part in s.split("  |  "):
        m = re.match(r"玩家(\d+)=(.+?)\[ID(\d+)\]$", part)
        if not m:
            out.append(part)
            continue
        col = PALETTE[(int(m.group(1)) - 1) % len(PALETTE)]
        out.append(f"{col}{BOLD}玩家{m.group(1)}{RESET}{col} {m.group(2)}{RESET}"
                   f"{DIM}[ID{m.group(3)}]{RESET}")
    return "  |  ".join(out)


def report_desync(sync_path, names, logf=None, note="", game_dir=None):
    names = snapshot_names(sync_path, game_dir) or names
    info = parse_sync(sync_path)
    evid = info.get("ev_id")
    L = []          # (纯文本, 彩色文本)；纯文本给日志文件，彩色给屏幕

    def add(plain, colored=None):
        L.append((plain, plain if colored is None else colored))

    bar = "─" * 48
    top = "╔══════════════════════════════════════════════╗"
    mid = "║              检测到不同步                    ║"
    bot = "╚══════════════════════════════════════════════╝"
    add(top, paint(top, RED, BOLD))
    add(mid, paint(mid, RED, BOLD))
    add(bot, paint(bot, RED, BOLD))
    if note:
        add(f"状态：{note}")
    if evid is None:
        add("玩家：无法识别（报告中没有有效的事件 ID）",
            f"玩家：{paint('无法识别（报告中没有有效的事件 ID）', RED)}")
    else:
        who, src = resolve_player(evid, sync_path, names, game_dir)
        # 「玩家N 名字」整行当重点，名字加粗高亮
        m = re.match(r"玩家(\d+)\s+(.+)$", who)
        if m:
            col = PALETTE[(int(m.group(1)) - 1) % len(PALETTE)]
            add(f"玩家：{who}",
                paint("玩家：", GREY) + paint(f"玩家{m.group(1)}", RED, BOLD)
                + "  " + paint(m.group(2), col, BOLD))
        else:
            add(f"玩家：{who}", paint("玩家：", GREY) + paint(who, RED, BOLD))
        add(f"报告 ID：{evid}（游戏内部编号，不是 spawn.ini 顺序）",
            paint(f"报告 ID：{evid}", YELLOW) + paint("（游戏内部编号，不是 spawn.ini 顺序）", DIM))
        add(f"编号对照表：{src or '没读到'}", paint(f"编号对照表：{src or '没读到'}", DIM))
    fr = info.get("ev_frame")
    if fr is None:
        fr = info.get("frame")
    if fr is not None:
        add(f"帧号：{fr}", paint("帧号：", GREY) + paint(str(fr), CYAN, BOLD))
    et = info.get("ev_type")
    if et is not None:
        kind = {
            0x1C: "帧同步包 (FRAMESYNC)：他报的校验值跟你算出来的对不上",
            0x21: "执行包 (EXECUTE)：同一帧他执行的指令跟你不一样",
        }.get(et, "类型 0x%02X" % et)
        add(f"事件：{kind}")
    if info.get("ev_count") is not None:
        add(f"指令数：{info['ev_count']}    延迟：{info.get('ev_delay', '?')}")
    if info.get("ev_crc"):
        add(f"校验值：{info['ev_crc']}", paint(f"校验值：{info['ev_crc']}", YELLOW))
    if game_dir:
        add(f"玩家名单：{os.path.join(game_dir, 'spawn.ini')}", paint(f"玩家名单：{os.path.join(game_dir, 'spawn.ini')}", DIM))
    add(f"报告文件：{sync_path}", paint(f"报告文件：{sync_path}", DIM))
    add(bar, paint(bar, GREY))

    text = "\n".join(p for p, _ in L)
    print("\n" + "\n".join(c for _, c in L) + "\n", flush=True)
    if logf:
        logf.write(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}]\n{text}\n")
    return info


def mode_history():
    """把历史上所有 SYNC 报告过一遍：哪一局、谁干的"""
    rows = []
    for gd in candidate_dirs():
        dbg = os.path.join(gd, "debug")
        if not os.path.isdir(dbg):
            continue
        for d in sorted(os.listdir(dbg)):
            sub = os.path.join(dbg, d)
            if not (d.lower().startswith("snapshot") and os.path.isdir(sub)):
                continue
            try:
                files = [f for f in os.listdir(sub)
                         if f.upper().startswith("SYNC") and f.upper().endswith(".TXT")]
            except OSError:
                continue
            for f in sorted(files):
                p = os.path.join(sub, f)
                info = parse_sync(p)
                eid = info.get("ev_id")
                info["who"] = "未知" if eid is None else resolve_player(eid, p, guess_names_for(p), gd)[0]
                rows.append((d, f, info))
    if not rows:
        print("没找到任何 SYNC 报告（游戏目录里 debug\\snapshot-*\\SYNC*.TXT 都没有）")
        return 0
    print(f"{'时间(快照目录)':<28} {'报告玩家ID':<12} {'内部编号':<10} 出事帧")
    print("-" * 66)
    for d, f, info in rows:
        eid = info.get("ev_id")
        fr = info.get("ev_frame")
        print(f"{d:<28} {f:<10} {('未知' if eid is None else str(eid)):<12} "
              f"{('?' if fr is None else fr)}   {info.get('who')}")
    print("-" * 66)
    print("内部编号由游戏开局重新分配，靠快照里的 debug.log 对照到人。")
    print("注意：名字取自当前的 spawn.ini，老局的玩家可能已经换了。")
    return 0


def _spinner_wait(filename, poll=1.5):
    """原地刷新「等待游戏启动」，直到出现一个真的在对局的 gamemd.exe，返回 (PID, 游戏目录)"""
    dots = 0
    skip = {}   # 已提示过的残留进程，别每轮都刷屏
    while True:
        sys.stdout.write("\r等待游戏启动" + "." * dots + "        ")
        sys.stdout.flush()
        pids = list_pids(filename)
        if pids:
            pids.sort(key=lambda p: proc_start_time(p) or 0, reverse=True)  # 新的优先
            busy = False
            for pid in pids:
                gd = exe_dir(pid) or guess_game_dir()
                live, why = session_is_live(pid, gd)
                if live:
                    sys.stdout.write("\r" + " " * 40 + "\r")
                    sys.stdout.flush()
                    return pid, gd, why
                busy = True
                if pid not in skip:
                    skip[pid] = True
                    st = proc_start_time(pid)
                    when = time.strftime("%H:%M:%S", time.localtime(st)) if st else "?"
                    print(f"\n发现一个 gamemd.exe（PID={pid}，启动于 {when}），"
                          f"但它没在对局（{why}）——应该是上次崩溃留下的残骸，不管它，继续等。")
            if busy:
                dots = (dots + 1) % 4
        time.sleep(poll)
        dots = (dots + 1) % 4


def mode_auto(filename="gamemd.exe", interval=1.5, poll=1.5):
    """全自动：等游戏 -> 盯着 debug 目录 -> 一出不同步就报出是谁。不用按任何键。"""
    print("=== 不同步抓人器（自动模式） ===")
    print(paint("GitHub: ", GREY) + paint("https://github.com/zhang-wei-jian/mo-desync-spy", BLUE, BOLD))
    print("打开就行，什么都不用按。关掉窗口 = 退出。")
    print("游戏没开也没关系，它会在这儿等。\n")
    here = APP_DIR
    log_path = os.path.join(here, "desync_log.txt")
    logf = open(log_path, "a", encoding="utf-8", buffering=1)
    print(f"每抓到一次都同时写进: {log_path}\n")
    try:
        while True:
            pid, gd, why = _spinner_wait(filename, poll)
            print(f"发现游戏 PID={pid}（{why}）")
            if not gd:
                print("! 找不到游戏目录，看不到不同步报告。")
                print("  用 --game-dir \"你的游戏目录\" 启动一次就行，之后会记住。")
                return 2
            save_game_dir(gd)
            print(f"游戏目录: {gd}")
            print("读取：")
            for lab, p in [("玩家名单", os.path.join(gd, "spawn.ini")),
                           ("引擎日志", os.path.join(gd, "debug", "debug.log")),
                           ("不同步报告", os.path.join(gd, "debug", "snapshot-*", "SYNC*.TXT"))]:
                ok = "" if "*" in p or os.path.exists(p) else "   ← 不存在！"
                print(f"  {lab}: {p}{ok}")
            print("  编号对照: 每个快照目录里的 debug.log（Player N, Name, ID 行）")
            print(f"写入：\n  结果记录: {logf.name if logf else '无'}")
            names = read_player_names(gd)
            print("本局玩家：等游戏载入后以 debug.log 实际进场的人为准（会自动刷新）")
            print("\n正在监视本局不同步报告……\n")
            last_roster = None
            # 只认这一个进程启动后生成的报告，避免把上局刚写入的快照
            # 在 5 秒窗口内误算到新一局。拿不到启动时间时才退回短窗口。
            start = proc_start_time(pid)
            if start is None:
                start = time.time() - 5
            reported = set()
            while pid in list_pids(filename):
                r = live_roster(gd) if (debug_log_age(gd) or 0) < 30 else None
                if r and r != last_roster:
                    last_roster = r
                    print(paint("本局玩家（实际进场）：", GREEN, BOLD) + roster_colored(r), flush=True)
                s = newest_sync(gd)
                if s and s[0] >= start and s[1] not in reported:
                    reported.add(s[1])
                    report_desync(s[1], names, logf, game_dir=gd)
                age = debug_log_age(gd)
                if reported and age is not None and age > 60:
                    # 报过之后引擎一分钟没写日志了：卡在崩溃框上或者已经退出了
                    break
                time.sleep(interval)
            # 游戏退出后再补一刀，别漏掉最后一刻才写出来的文件
            time.sleep(1.0)
            s = newest_sync(gd)
            if s and s[0] >= start and s[1] not in reported:
                reported.add(s[1])
                report_desync(s[1], names, logf, note="游戏退出前写的", game_dir=gd)
            if not reported:
                print("本局未发现不同步报告。\n")
            print("等待下一局……\n")
    except KeyboardInterrupt:
        print("\n已退出。")
        return 0
    finally:
        try:
            logf.close()
        except Exception:
            pass


def mode_mem_auto(filename="gamemd.exe", interval=0.3, poll=1.5):
    """老路子（读进程内存）——留着备查，准确度未验证，别当结论用。"""
    print("=== 内存监视模式（实验性，结论不可靠） ===\n")
    while True:
        pid, _gd, _why = _spinner_wait(filename, poll)
        print(f"发现游戏 PID={pid}，已连上。")
        try:
            mem = MemReader(pid)
        except PermissionError as e:
            print(f"\n! 打不开进程（错误 {e.args[0]}）。需要管理员权限。")
            return 2
        try:
            mode_watch(mem, interval)
        finally:
            mem.close()
        print("\n游戏退出了。继续等下一局...\n")


def main():
    ap = argparse.ArgumentParser(
        description="RA2/MO 不同步报告查看器（只读）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    ap.add_argument("--history", action="store_true", help="列出历史报告中的玩家 ID")
    ap.add_argument("--mem", action="store_true", help="老路子：读进程内存猜（实验性，不可靠）")
    ap.add_argument("--parse", metavar="SYNC_TXT", help="解析一份 SYNC*.TXT，查看报告标记的玩家")
    ap.add_argument("--check", action="store_true", help="诊断内存地址是否可用")
    ap.add_argument("--snapshot", action="store_true", help="打印快照区字符串，找玩家名字")
    ap.add_argument("--selftest", action="store_true", help="自测解析逻辑（不需要游戏）")
    ap.add_argument("--auto", action="store_true", help="自动模式（默认）：等游戏、盯着 debug 目录")
    ap.add_argument("--analyze", metavar="FILE", help="离线分析一份 dumps\\state_N.bin")
    ap.add_argument("--interval", type=float, default=1.5, help="轮询间隔秒，默认 1.5")
    ap.add_argument("--game-dir", metavar="DIR", help="手动指定游戏目录（含 gamemd.exe），会记到 game_dir.txt")
    args = ap.parse_args()
    if args.game_dir:
        global GAME_DIR_OVERRIDE
        GAME_DIR_OVERRIDE = os.path.abspath(args.game_dir)
        if os.path.isfile(os.path.join(GAME_DIR_OVERRIDE, "gamemd.exe")):
            save_game_dir(GAME_DIR_OVERRIDE)
        else:
            print(f"! {GAME_DIR_OVERRIDE} 里没有 gamemd.exe，忽略这个参数")

    if args.history:
        return mode_history()

    if args.parse:
        report_desync(args.parse, guess_names_for(args.parse))
        return 0

    if args.analyze:
        return analyze_dump(args.analyze)

    if args.selftest:
        return selftest()

    # 诊断 / 找名字：一次性的手动模式
    if args.check or args.snapshot:
        mem, _ = connect()
        if not mem:
            return 2
        try:
            if args.check:
                return mode_check(mem)
            return mode_snapshot(mem)
        finally:
            mem.close()

    if args.mem:
        return mode_mem_auto(interval=args.interval)

    # 默认走自动模式：不用按任何键
    return mode_auto(interval=args.interval)


if __name__ == "__main__":
    sys.exit(main())
