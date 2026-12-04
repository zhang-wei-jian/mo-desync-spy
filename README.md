# 不同步抓人器（RA2 / 心灵终结）

联机弹「不同步」时，把游戏自己写出来的报告翻译成人话：**这一局你的电脑跟谁对不上、在哪一帧、当时在处理谁的消息。**

不读内存、不注入、不改游戏、不需要管理员权限。唯一的输入是游戏自己生成的文件。

**下载**：[最新版 Release](https://github.com/zhang-wei-jian/mo-desync-spy/releases/latest) → `desync_spy.exe`，双击即用（Windows，不用装 Python）。

---

## 1. 它是怎么工作的

### 1.1 数据源：游戏自己写的报告

Ares 在弹「不同步」框的那一刻，会把一份完整报告写进：

```
<游戏目录>\debug\snapshot-<日期-时间>\
    SYNC<N>.TXT          同步报告（真正要看的东西）
    debug.log            这一局的引擎日志（里面有玩家编号对照）
    extcrashdump.dmp     700MB 左右的完整内存转储（工具不读，可删）
    syringe.log          加载器日志
```

文件名里的 `N` 是**写这份报告那台机器的内部编号**，不是元凶编号。你电脑上发生不同步，写出来的可能是 SYNC0、SYNC1、SYNC3……取决于你自己那一局被分到几号。

`SYNC*.TXT` 的结构（工具只读头部 120KB，后面几万行是单位清单）：

```
CRC[00] .. CRC[FF]     本机最近 256 帧的校验值环（索引 = 帧号 & 0xFF）
My Frame:              当前帧（十六进制）
Player Name: Hermes    这份报告是谁写的（永远是本机）
Rules/Art/AI checksum  规则、美术、AI 的校验值（文件版本对不对）
Offending event:
    Type:         1C        事件类型（1C = 帧同步包 FRAMESYNC）
    Frame:        128E      出事帧（十六进制！）
    ID:           0         对不上的那一方 —— House ID
    CRC:          61E1C396  他报的校验值
    CommandCount: 56        那批指令的数量
    Delay:        6         提前帧数
Checksums for [Houses] (4)
    #00000: ... ColorScheme: Teal; ID: 0; HouseType: Russia; ...
Checksums for [Infantry] / [Units] / [Aircraft] / [Buildings] / [Logics] / 地图层 / [Abstracts] ...
```

### 1.2 关键点：`ID` 是 House ID，每局都会重新分配

`Offending event: ID` 用的是**游戏内部给每个玩家分的编号（House ID）**，它跟 `spawn.ini` 里的顺序**没有固定关系**，开局时重排。实测过的三局（同一个房间、同一批人）：

| 局 | Hermes | kiuki | nvidia | Inheritor |
|---|---|---|---|---|
| 23:41 | 1 | 3 | 0 | 2 |
| 23:43 | 2 | 1 | 3 | 0 |
| 23:45 | 1 | 0 | 2 | 3 |

所以**绝对不能**拿 `spawn.ini` 的第几个人直接当 ID 用。这是本项目历史上错得最久的地方。

### 1.3 怎么把 ID 换成名字（现在的做法）

游戏在 `debug.log` 里记录了对照关系：

```
Player 0, Name: H, ID 1     ← spawn.ini 里第 1 个人，叫 H…，内部编号 1
Player 1, Name: k, ID 0
Player 2, Name: I, ID 2
Player 3, Name: n, ID 3
```

名字只有首字母（游戏自己截断的）。所以完整流程是：

1. 从快照目录的 `debug.log` 读 `Player N, Name: X, ID M`，建立 **House ID M → spawn.ini 第 N 个** 的对照表；
2. 用 `SYNC*.TXT` 里的 `ID` 查表得到 N；
3. 到 `spawn.ini` 取第 N 个人的全名，**核对首字母是否一致**；
4. 三个条件有一个对不上，就输出「无法确定」，绝不瞎猜。

交叉验证手段：报告里 `Checksums for [Houses]` 段写着每个 House ID 的阵营和颜色：

```
#00000: ...; ColorScheme: Teal; ID: 0; HouseType: Russia;
```

而 `spawn.ini` 里有每个人的 `Side=` / `Color=`。两边一对，就能确认 ID 到底是谁。

> 例：23:45 那局报告 `ID: 0` → Houses 段 ID 0 = Russia/Teal → spawn.ini 里 `Side=3`（Russia）、`Color=0`（青）的是 kiuki。三条记录互相对上，确定为 kiuki。

### 1.4 每局名单为什么要重新读

`spawn.ini` 由客户端在**点开始游戏那一刻**写入，内容是这局所有槽位：

```ini
[Settings]      Name=Hermes     ← 槽位 1（房主）
[Other1]        Name=kiuki      ← 槽位 2
[Other2]        Name=Inheritor  ← 槽位 3
```

坑在于：

- 程序如果**开局前**就读 `spawn.ini`，拿到的是上一局的名单（曾经因此多显示一个已经不在的人）；
- 房间里有人准备了又退出，槽位顺序会和实际进场的人对不上；
- `debug.log` 里也可能出现「登记了但没真打」的人（实测 00:09 那局登记 6 人，实际 5 人）。

因此程序现在的策略：

- **报人时**：以那一局快照目录里的 `debug.log` 为准（只取最后一次 `Player 0, Name:` 之后的那一组，避免混进上几局残留）；
- **显示「本局玩家」**：对局中每轮读一次 `debug.log`，名单有变化就自动刷新，不用重启程序；
- **每局出报告时**：把当时的 `spawn.ini` 复制一份进快照目录（`snapshot-xxx\spawn.ini`）。以后翻历史，用的就是**那一局**的名单，不会被后来的局覆盖。

---

## 2. 怎么用

### 2.1 日常使用（推荐）

双击 `dist\desync_spy.exe`（或者项目根目录的 `启动.bat`，它会优先用 EXE）。先开它，再开游戏。什么都不用按，关窗口就是退出。

- 游戏没开 → `等待游戏启动...`
- 检测到真的在对局 → 打印游戏目录、读了哪些文件、写到哪，以及实际进场的玩家
- 出现不同步 → 立刻打印报告框（见下）
- 游戏结束 → 自动回到等待，下一局接着盯

输出样例：

```
发现游戏 PID=20864（debug.log 0 秒前写过）
游戏目录: E:\mo\Mental Omega
读取：
  玩家名单: E:\mo\Mental Omega\spawn.ini
  引擎日志: E:\mo\Mental Omega\debug\debug.log
  不同步报告: E:\mo\Mental Omega\debug\snapshot-*\SYNC*.TXT
  编号对照: 每个快照目录里的 debug.log（Player N, Name, ID 行）
写入：
  结果记录: C:\...\ra2-desync-spy\desync_log.txt
本局玩家：等游戏载入后以 debug.log 实际进场的人为准（会自动刷新）
正在监视本局不同步报告……

本局玩家（实际进场）：玩家1=Hermes[ID0] | 玩家2=kiuki[ID2] | 玩家3=Inheritor[ID4] | 玩家4=ZZL_[ID3] | 玩家5=weff[ID1]

╔══════════════════════════════════════════════╗
║              检测到不同步                    ║
╚══════════════════════════════════════════════╝
玩家：玩家2  kiuki
报告 ID：0（游戏内部编号，不是 spawn.ini 顺序）
编号对照表：E:\mo\Mental Omega\debug\snapshot-20261204-234537\debug.log
帧号：256
事件：帧同步包 (FRAMESYNC)：他报的校验值跟你算出来的对不上
指令数：4    延迟：12
校验值：BBFD44FE
玩家名单：E:\mo\Mental Omega\spawn.ini
报告文件：E:\mo\Mental Omega\debug\snapshot-20261204-234537\SYNC1.TXT
────────────────────────────────────────────────
```

### 2.2 彩色输出

屏幕上的输出带颜色，方便一眼扫到重点：

- **框头「检测到不同步」**：红色加粗
- **`玩家：玩家N  名字`**：玩家编号红色加粗，名字按玩家序号取一个专属颜色（青/黄/紫/绿/蓝/白/红/灰循环），加粗
- **`报告 ID`**、**`校验值`**：黄色
- **`帧号`**：青色加粗
- **`本局玩家（实际进场）`**：标题绿色加粗，每个玩家一个颜色，`[IDn]` 灰色
- 路径类信息（编号对照表、玩家名单、报告文件）：灰色，不抢注意力

实现方式：程序启动后自动调用 `SetConsoleMode` 打开 Windows 控制台的 ANSI（VT）支持。如果打不开（老系统、输出被重定向到文件、被管道接走），会自动退回无色纯文本，**不会出现乱码或 `[0m` 之类的东西**。

`desync_log.txt` 里存的**永远是纯文本**（不含颜色转义码），方便记事本、grep 和直接发给别人。

想加/改颜色 → 改文件开头的 `PALETTE` 和各颜色常量，或者 `report_desync` 里 `add(纯文本, 彩色文本)` 的第二个参数。新增颜色要点必须同时给纯文本版，否则日志文件里会混进转义码。

### 2.3 命令行

```bash
desync_spy.exe                                  # 自动模式（默认）
desync_spy.exe --history                        # 翻所有历史报告：每局是谁
desync_spy.exe --parse "<SYNC0.TXT 路径>"        # 只解析一份报告
desync_spy.exe --game-dir "D:\MO\Mental Omega"  # 手动指定游戏目录，会记下来
desync_spy.exe --interval 1.0                   # 轮询间隔（秒），默认 1.5
desync_spy.exe --selftest                       # 自测解析逻辑，不需要游戏
desync_spy.exe --mem                            # 老路子（读内存），实验性，会误报
```

---

## 3. 路径处理（换电脑能不能直接用）

**能。** 路径查找顺序：

1. `--game-dir` 指定的目录；
2. 程序旁边的 `game_dir.txt`（每次自动找到游戏目录后会写进去）；
3. 代码里 `GAME_DIRS` 的备选（出厂是 `E:\mo\Mental Omega`、`E:\AnLink\Mental Omega`，只在这两个目录真的存在 `gamemd.exe` 时才用）。

实时模式还会直接从正在运行的 `gamemd.exe` 进程取它所在目录，所以游戏装在哪个盘都能找到，跟写死的备选无关。

程序自己产生的文件都放在 **EXE 旁边**（`APP_DIR`）：

| 文件 | 作用 |
|---|---|
| `game_dir.txt` | 记住游戏目录 |
| `desync_log.txt` | 每次抓到不同步的结果记录（带时间戳和证据路径） |
| `dumps\` | 老内存模式的调试转储（新流程不用） |

> 打包成 EXE 后 `__file__` 会指向临时解压目录，所以代码里统一用 `APP_DIR`（打包后 = `sys.executable` 的目录），不要再用 `os.path.dirname(__file__)`。

**换电脑步骤**：把 `desync_spy.exe` 拷过去，双击即可，新电脑不需要装 Python。如果提示找不到游戏目录，用 `desync_spy.exe --game-dir "你的游戏目录"` 跑一次。

---

## 4. 项目结构

| 路径 | 说明 |
|---|---|
| `desync_spy.py` | 主程序（约 1300 行，单文件，只用标准库） |
| `README.md` | 本文档 |
| `启动.bat` | 双击启动，优先用 `dist\desync_spy.exe`，没有就退回 python |
| `dist\desync_spy.exe` | 打包好的单文件程序（给人用的就是这个） |
| `desync_spy.spec` | PyInstaller 打包配置（自动生成） |
| `build\` | 打包中间产物，可删 |
| `desync_log.txt` | 运行后生成的结果记录 |
| `game_dir.txt` | 运行后生成的游戏目录记忆 |

### 代码地图（要改哪里看这里）

| 函数 / 区段 | 作用 |
|---|---|
| `APP_DIR`（文件开头） | 程序自身目录，打包兼容 |
| `ansi_ok` / `paint` / `roster_colored` | 彩色输出（自动开 VT，不支持就退回无色） |
| 地址常量段（`ADDR_*`） | **历史遗留**，老内存模式用，见第 7 节 |
| `list_pids` / `proc_start_time` / `window_info` | 找进程、进程启动时间、枚举窗口 |
| `debug_log_age` / `session_is_live` | 判断「是不是真有一局在跑」（防崩溃残留进程） |
| `candidate_dirs` / `load_saved_dir` / `save_game_dir` | 游戏目录查找与记忆 |
| `read_player_names` | 解析 `spawn.ini` → `{槽位: 名字}` |
| `newest_sync` | 找最新的 `SYNC*.TXT` |
| `parse_sync` | **解析报告头部**（`Offending event`、`Player Name`、帧号、CRC） |
| `last_game_players` | 从 `debug.log` 取最后一组 `Player N, Name, ID`（防混入上几局） |
| `read_id_map` | **House ID → spawn.ini 槽位** 对照表 |
| `resolve_player` | **ID → 人话**（含首字母核对与「无法确定」） |
| `snapshot_names` | 出报告时把 `spawn.ini` 存进快照目录 |
| `live_roster` | 对局中实时名单（来自 `debug.log`） |
| `report_desync` | 打印/写盘那个报告框 |
| `mode_history` | `--history` 翻历史 |
| `_spinner_wait` | 等游戏启动（含残骸进程过滤） |
| `mode_auto` | **主循环**：等游戏 → 盯报告 → 报人 → 等下一局 |
| `mode_mem_auto` + `parse_ring` / `judge` | 老内存模式，留档 |

**常见改动位置**

- 改报告框的文案/字段 → `report_desync`
- 改 ID 对应规则 → `read_id_map` + `resolve_player`（改完务必用历史快照回测，见第 5 节）
- 改名单显示 → `live_roster`
- 支持别的游戏版本/别的 mod → `parse_sync` 的正则，以及 `GAME_DIRS` 备选

### 重新打包 EXE

```bash
python -m pip install -U pyinstaller
python -m PyInstaller --onefile --console --noconfirm --name desync_spy desync_spy.py
```

产物在 `dist\desync_spy.exe`。**改了 .py 必须重新打包，EXE 才会更新。**

---

## 5. 改了规则怎么验证（务必做）

不要凭一局改规则。用历史快照回测：

```bash
python desync_spy.py --history
```

或者直接打印对照表（更详细）：

```python
import glob, desync_spy as d
g = r"E:\mo\Mental Omega"
for s in sorted(glob.glob(g + r"\debug\snapshot-*\SYNC*.TXT")):
    i = d.parse_sync(s)
    mp, src = d.read_id_map(s, g)
    print(s.split("\\")[-2], "ID", i.get("ev_id"), "对照", dict(sorted(mp.items())),
          "->", d.resolve_player(i.get("ev_id"), s, d.read_player_names(g), g)[0])
```

判据：

- 对照表里的人数 = 那一局实际人数；
- 报出的人名首字母 = 报告里的首字母；
- 再用报告 `Checksums for [Houses]` 的 `HouseType` 和 `ColorScheme` 跟 `spawn.ini` 的 `Side` / `Color` 对一遍。

**老局会显示「无法确定」是正常的**：那些局是在「每局存 spawn.ini」功能加入之前产生的，快照里没有当时的名单，而现在的 `spawn.ini` 早已被后来的局覆盖。

---

## 6. 边界：它能证明什么，不能证明什么

**能可靠给出：**

- 这一局确实不同步了（有报告文件）；
- 出事在第几帧、事件类型、指令数、延迟、对方报的校验值；
- 报告里的 `ID` 对应**哪个玩家**（本机视角）。

**不能给出：**

- **谁在作弊。** 报告只说明「你的校验值和他不一样」，分不清是他的问题还是你的问题。他的电脑上同样会写一份报告，指向你。
- **弹框的人是谁。** 不同步是全员弹框；报告是谁写的就是谁弹的，而本机只能读到本机写的报告，所以这一项永远是「你自己」。
- **只在他本地生效的作弊**（开全图、本地改钱）：不会发出任何异常数据，你的电脑收不到，抓不到。

**想分清谁对谁错**，需要至少一种补充手段：

1. **多人对报告**：让其他人也把 `SYNC*.TXT` 发出来，谁跟大多数人对不上，谁就是异常的（3 人以上可行，2 人局从原理上分不出）；
2. **看录像**：控制别人基地这类操作画面上一眼能看出来；
3. **钩子 DLL**（未做，见第 8 节）。

---

## 7. 老内存模式（已废弃，代码保留）

早期版本试图直接读 `gamemd.exe` 进程内存自己比对校验值，目标是拿到**每个人**的校验值。常量如下，来源见本节末：

| 常量 | 地址 | 含义 |
|---|---|---|
| `ADDR_RING` | `0x8B4204` | 网络事件环形队列，16384 槽 × 111 字节/条 |
| | 每槽偏移 | `+0` 类型、`+2` 发送者、`+3` 帧号(u32)、`+7` 对方CRC(u32)、`+13` 提前帧数 |
| `PKT_FRAMESYNC` | `28` | 帧同步包的类型号（`0x1C`） |
| `ADDR_MYCRC` | `0xB04474` | 本机 CRC 环，256 × u32，索引 = 帧号 & 0xFF |
| `ADDR_CURFRAME` | `0xA8ED84` | 当前逻辑帧计数 |
| `ADDR_SNAPSHOT` | `0xAC6660` | 帧快照环（曾用来搜玩家名字），步长 828 |

**校验过的事实**：

- `0xB04474` 的 256 个值跟 `SYNC*.TXT` 里 `CRC[00..FF]` **256/256 完全一致**，说明地址和索引方式是对的；
- 但环形队列里的包 CRC 跟本地环**差 9 帧**（对应报告里的 `Delay: 9` / `MaxAhead`），导致「同一帧直接比」永远对不上 → 满屏误报，真弹窗时反而说不清是谁。

结论：这条路的地址是对的，但**对齐关系复杂、误报太多**，所以默认流程改成读游戏自己写的报告。`--mem` 保留只为备查，结论不可当证据。

### 地址是从哪来的（换了环境要重新核）

这些常量不是猜的，来自开源逆向工程：

- **RA2YR_ReSource** — https://github.com/Ritanlisa/RA2YR_ReSource
  把 `gamemd.exe`（MSVC 6.0 编译，19059 个函数、1120 个类）完整反编译重建的 C++ 工程。上面那些全局变量就是它源码里的 `dword_8B4204`、`byte_8B4204` 一类符号，配合 IDA 地址注释（例如 `/*0x64c536*/`）读出来的；`src/e4/Network_e4.cpp` 是网络与不同步检测的主要文件（`aTxtOutOfSync` 之类字符串也在里面）。
- **YRpp** — https://github.com/Ares-Developers/YRpp
  尤里的复仇头文件库，Ares/Phobos 系列 mod 的标准 SDK，用来交叉核对类布局和全局地址。
- 本机环境：`gamemd.exe` = 尤里复仇 1.001，`Ares.dll` 3.0（20.333.289），`Syringe.exe` 0.7.3.0 mo，另加载 `cncnet5.dll`、`cncnet5mo.dll`。

想在新版本/别的 mod 上用内存模式，必须拿对应的反编译工程重新核对地址，**不能照抄**。

---

## 8. 将来要做的（如果还想抓得更准）

只装在自己电脑上，也有办法拿到**每个人**的校验值和每条指令的归属：

**Syringe 钩子 DLL**

- MO 本来就通过 Syringe 加载插件（见 `debug\snapshot-*\syringe.log`），写一个 `.dll` 放游戏目录就会被加载；
- 在游戏处理收到的网络包的地方挂钩，记录「帧号、发送者、类型、目标单位属于谁」；
- 于是能做的事：
  1. 记下每个人的校验值 → 本机就能做多数表决，3 人以上可定人；
  2. 抓到「kiuki 的消息在操作 Hermes 的建筑」这类越权指令 —— 这是硬证据，且不依赖是否弹框。
- 代价：要写 C++、要按 RA2YR_ReSource 核对函数地址、要实测几局；对战平台可能不允许额外 DLL（先小号测，做成纯只读不改数据）。

---

## 9. 排错

| 现象 | 原因 / 处理 |
|---|---|
| 一直「等待游戏启动」 | 游戏没开；或者开着的那个 `gamemd.exe` 没有对局（程序会提示「残骸，继续等」） |
| 提示「发现一个 gamemd.exe…没在对局」 | 上次崩溃留下的僵死进程，程序会忽略它，不用管；嫌烦可以任务管理器结束 |
| 显示「无法确定」 | 快照里没有 `debug.log`，或首字母对不上 `spawn.ini`（多半是老局/名单已变）。看报告框里的「编号对照表」路径确认 |
| 「本局玩家」人数比实际多 | 游戏自己登记了没真打的人（`debug.log` 里确实有他）。不影响报人 |
| 中文乱码 | 只在管道/重定向输出时出现；直接双击 EXE 打开窗口是正常的 |
| 杀毒软件报毒 | PyInstaller 打包的常见误报，加信任即可 |
| 找不到游戏目录 | `desync_spy.exe --game-dir "游戏目录"` 跑一次，之后记住 |
| 报告里 `extcrashdump.dmp` 巨大 | 不同步时的完整内存转储，700MB+，不影响使用，可定期删 |
