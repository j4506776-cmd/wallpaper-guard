# Wallpaper Guard · 壁纸引擎木马检查器

针对 **Wallpaper Engine（壁纸引擎，Steam AppID 431960）** 创意工坊壁纸的安全体检工具：
把订阅的壁纸包拆开看清楚里面到底有什么，并判断它像不像木马、释放器或窃密程序。

- 纯本地运行，**不主动上传**任何文件或哈希；扫描本身只读，删除必须经你确认；
- 静态特征 + PE 结构分析 + **Windows Defender 病毒库联动**三重判断；
- 输出可筛选、可搜索的中文 HTML 报告和机器可读的 JSON；
- 检出后可以一键**隔离 / 恢复**（移动而非删除）。

> 它不是杀毒软件，也不能保证 100% 查出免杀木马；它的价值是把「壁纸包里不该出现的东西」和「木马常见行为」摆到你面前。

---

## 快速开始

### 方式一：双击（推荐）

双击 **`扫描壁纸.bat`**（源码方式）或发布包里的 **`wallpaper-guard.exe`**。程序会自动找到 Steam 工坊目录，逐个壁纸扫描；结束后自动在浏览器打开 HTML 报告，控制台窗口会停留，按回车关闭。

### 方式二：命令行

```bat
:: 自动定位 Steam 库并扫描（默认带 Defender，会先联网更新病毒库）
py -3 scan.py

:: 只做静态分析，速度快很多（5GB 壁纸约 20 秒）
py -3 scan.py --defender off -j 8

:: 只查某几个条目
py -3 scan.py --only 2305210687,3799257251

:: 检查单个下载下来的壁纸目录（订阅前先验货）
py -3 scan.py "D:\下载\wallpaper_123456"

:: 打开报告
py -3 scan.py --open
```

要求：Windows 10/11 + Python 3.9 以上（`py -3` 或 `python`）。不需要安装任何第三方库。

可选：安装成命令行工具（之后任意目录可用 `wallpaper-guard`）：

```bat
pipx install .
:: 或
py -3 -m pip install .
```

### 启动时自动更新病毒库

默认**每次启动都会先联网更新 Windows Defender 病毒库**（调用 `MpCmdRun.exe -SignatureUpdate`，走微软更新源）：

```
 正在联网更新 Windows Defender 病毒库（首次可能约 1 分钟，可用 --no-update 跳过）…
 病毒库：1.465.39.0 已是最新（5s）
```

- 首次或距离上次更新较久时可能要 30~60 秒；病毒库已是最新时通常几秒完成。
- 更新失败或超时**不会中断扫描**，会提示并继续用现有病毒库，报告里也会写明原因。
- `--no-update` 跳过更新直接扫描；`--update-timeout 300` 调整超时。
- `--defender off` 时不做更新（因为本次不用病毒库）。
- 报告顶部记录「更新前版本 / 更新后版本 / 是否成功 / 耗时」。

### 扫描后询问是否查杀

检出恶意 / 可疑条目后，程序会列出「可清除文件」清单，然后询问：

```
 检出以下可清除文件（高危及以上）：
   [严重] C:\...\431960\1003\index.html:6
         条目 1003 ｜ 命中 base64-payload, js-eval-atob ｜ SHA256 a7eb1d...
   [严重] C:\...\431960\1004\wallpaper.exe
         条目 1004 ｜ 命中 suspicious-file-type, pe-overlay-exe ｜ SHA256 071bb7...

 是否删除上述文件并重新扫描？删除不可恢复（不进回收站）。[y/N]
```

- 回答 **y / yes / 是**：删除这些文件 → 立即复扫受影响的条目 → 生成 `report-*-after.html`，显示删除前后对比和残余风险。
- 回答 **n / 直接回车 / 非交互环境**：不删除，输出**病毒文件坐标**（完整路径、行号、命中规则、SHA256、所属条目），同时写进 `reports/virus-files-<时间>.txt`。
- `--clean` 跳过询问直接删（危险，建议先看报告）；`--no-prompt` 永不删、只给坐标（适合脚本）。
- 只删「工坊目录内、命中高危及以上结论」的单个文件；`project.json` 只有在「严重」结论（入口指向绝对路径或跳出目录）时才会删。
- 像 `application` 类型这种“配置本身可疑”的条目，删掉 exe 后复扫仍会提示，建议直接取消订阅。
- 删除是永久的，不进回收站；删前请核对路径列表。

![清理后复扫报告](docs/cleanup.png)

---

## 它到底查什么

| 类别 | 具体检测 | 严重度 |
| --- | --- | --- |
| **伪装** | 扩展名与实际内容不符（`.mp4`/`.jpg` 实为 exe）、双扩展名（`a.jpg.exe`）、文件名 RLO 控制字符、隐藏属性 | 严重 |
| **夹带** | 图片/视频/场景包里内嵌 PE 头、尾部夹带 ZIP/RAR/7z、PE overlay 里再藏一个 exe | 严重 |
| **执行** | `application` 型壁纸、包内出现 exe/dll/scr/lnk/hta/脚本、PowerShell 编码命令、certutil/mshta/regsvr32/rundll32 滥用、`cmd /c` | 严重~中危 |
| **混淆** | `eval(atob(...))`、`fromCharCode` 长数组、`_0x` 混淆器特征、Base64 长串**解码后复扫**、PowerShell `[char]` 拼接 | 严重~中危 |
| **持久化** | 注册表 Run 键、计划任务、系统服务、启动目录 | 严重~高危 |
| **对抗** | 关闭 Defender/防火墙、删卷影/日志、AMSI/ETW 绕过、进程注入 API、键盘记录 API | 严重 |
| **窃密** | 钱包文件、浏览器 `Login Data`/`Cookies`、Discord Webhook、Telegram Bot、屏幕截图 API | 严重~高危 |
| **外联** | 裸 IP 地址、暗网 `.onion`、pastebin/transfer.sh/ngrok/duckdns 等匿名通道、短链、明文 HTTP | 高危~低危 |
| **二进制** | PE 解析：未签名、敏感导入函数、加壳节名、编译时间异常、overlay、节表异常 | 严重~中危 |
| **病毒库** | Windows Defender `MpCmdRun.exe` 逐条目扫描（**只报告不隔离**） | 严重 |
| **结构** | `project.json` 缺失/损坏、未知类型、入口指向绝对路径或 `../` 越界、可疑字段（arguments/command） | 严重~低危 |

### 判定标准

评分 = 命中规则权重累加（封顶 100）：严重 60 / 高危 24 / 中危 9 / 低危 3。

| 结论 | 条件 |
| --- | --- |
| **恶意 / 木马** | 出现任一「严重」项，或 Defender 检出 |
| **高度可疑** | 出现任一「高危」项 |
| **轻微异常** | 只有中危项 |
| **未见异常** | 无中危及以上项 |

退出码：`0` 干净 / `2` 发现恶意 / `3` 可疑 / `1` 出错。方便接到计划任务或其他脚本里。

---

## 报告长什么样

![报告预览](docs/report.png)

- `reports\report-时间戳.html`：深色中文报告，顶部统计卡片，可按结论筛选、按标题/ID/规则搜索；每个条目列出风险徽章、评分、命中原因、证据片段（带行号）、完整文件清单（大小/类型/熵/SHA256）。
- `reports\report-latest.html`：最近一次报告的固定副本，双击 exe 时会自动在浏览器打开它。
- `reports\report-时间戳.json`：同样的数据，便于二次处理或提交 VirusTotal。
- 想先看效果：`demo\` 下有一套合成样本，运行 `py -3 scan.py demo\steamapps\workshop\content\431960 --defender off --no-prompt` 即可生成示例报告。

报告顶部会写明扫描时间、目录、Defender 引擎、病毒库版本和本次联网更新结果（更新前 → 更新后 / 已是最新 / 失败原因）。把可疑文件的 SHA256 复制到 [VirusTotal](https://www.virustotal.com/) 可以获得 70+ 引擎的交叉验证。

---

## 常用参数

```
path / --path        指定工坊目录、content 目录，或单个壁纸条目
--deep               自动定位失败时，扫描所有盘符下的常见 Steam 库路径
--only / --exclude   按条目 ID 过滤
--limit N            只扫前 N 个（调试）
-j N                 单条目内并行分析文件数，默认 4
--defender item      逐条目调 Defender（默认，最准）
--defender batch     整个目录扫一次（快，但问题文件归属可能不准）
--defender off       纯静态分析，最快（不更新病毒库）
--no-update          启动时不联网更新 Defender 病毒库
--update-timeout N   病毒库更新超时秒数，默认 180
--iocs file.json     加载已知恶意 SHA256 列表，命中直接判恶意
--out DIR            报告目录，默认 reports
--host NAME          覆盖报告里的主机名（分享报告前脱敏用）
--json-only          只写 JSON
--all                终端里也列出干净条目
--quarantine         把恶意/可疑条目移到隔离区（保留清单，可恢复）
--clean              检出后不询问，直接删除病毒文件并复扫
--no-prompt          不询问也不删除，只输出病毒文件坐标
--restore DIR        恢复某个隔离批次
--open               完成后自动打开 HTML 报告
```

---

## 隔离与恢复

默认**不会自动改动**工坊内容：扫描阶段只读；只有你在询问里回答 `y`（或显式加 `--clean`）时才会删除文件。`--quarantine` 则是把结论为「恶意/高度可疑」的整个条目移动到：

```
reports\quarantine\<时间戳>\<条目ID>\
reports\quarantine\<时间戳>\manifest.json
```

安全设计：

- 只移动、不删除；
- 移动前校验源路径确实位于工坊目录内，且目录名是纯数字；
- 每个批次有 `manifest.json`，用 `py -3 scan.py --restore <该批次目录>` 原样搬回；
- 干净条目不会被移动。

确认要清理时，更彻底的做法是先在 Steam 里取消订阅，再删掉 `steamapps\workshop\content\431960\<ID>`。

---

## 工作原理（简版）

1. **定位目录**：读注册表 `HKCU\Software\Valve\Steam\SteamPath` 和 `steamapps\libraryfolders.vdf`，找到所有 Steam 库中的 `steamapps\workshop\content\431960`。
2. **解析条目**：读取 `project.json`（兼容 UTF-8/GBK/UTF-16 编码和尾逗号），检查类型、入口文件、路径越界和可疑字段。
3. **逐文件静态分析**：
   - SHA256（流式，不载入内存）、信息熵、魔数 vs 扩展名；
   - 文本/脚本/网页按行跑近 60 条正则规则，带行号与上下文；
   - 长 Base64 串解码后再跑一遍高危规则（检出「编码载荷」）；
   - 二进制抽样头尾查找内嵌 PE、ZIP/RAR/7z；
   - PE 解析：机器类型、节表、导入表、签名目录、overlay、加壳节名、时间戳。
4. **更新病毒库**：调用 `MpCmdRun.exe -SignatureUpdate` 联网更新 Defender 定义（可用 `--no-update` 跳过；失败自动降级）。
5. **Defender 联动**：调用 `MpCmdRun.exe -Scan -ScanType 3 -File <条目> -DisableRemediation`，解析 `Found <威胁> in <文件>`。
6. **评分与报告**：按严重度加权，生成 HTML/JSON，终端打印摘要。

### 为什么用 `-DisableRemediation`

没有这个参数时，Defender 检出后会直接隔离/删除文件——用户订阅的壁纸会凭空消失，甚至可能删掉不该删的东西。本工具只读取扫描结论，处置权交给你。

---

## 局限与误报

- **启发式不等于杀毒**：经过免杀处理、只在运行时从网络下载载荷、或把恶意代码藏在加密 `scene.pkg` 内部的项目，静态规则可能漏掉。
- **Defender 未启用时**只剩静态规则，检出率会下降；`--defender off` 适合快速体检，正式检查建议用默认的 `item` 模式。
- **`application` 型壁纸天然高危**：它本来就会运行包内程序。开源/知名作者的这类壁纸也可能被判「高度可疑」，请结合报告里的导入函数、签名、外联一起看。
- **大文件只采样头尾**（各 2MB）做特征查找，不逐字节扫描几 GB 的视频。
- **网页壁纸的联网行为**（fetch/XHR）会记中危：少数正常壁纸会拉取在线资源，单凭这一条不会判恶意。
- 报告包含本机绝对路径和文件名，分享前请自行脱敏。

---

## 扩展规则

规则集中在 `wallpaper_guard/rules.py`：

```python
Rule(
    "my-rule-id",              # 唯一 ID，报告里会显示
    "规则标题",
    Severity.HIGH,
    r"正则表达式",              # 默认忽略大小写，按行匹配
    "为什么这条可疑（写给用户看）",
    ("execution", "persistence"),  # 标签
    scope="web",               # any / web / script
)
```

- `TEXT_RULE_SPECS`：文本、脚本、网页规则；
- `STRING_RULE_SPECS`：二进制里的敏感字符串；
- `PE_DANGEROUS_IMPORTS`（`analysis.py`）：PE 导入函数 → 严重度；
- `BAD_HOSTS` / `SHORTENER_HOSTS`：外联域名信誉。

改完跑一遍 `py -3 -m unittest discover -s tests`，确保合成样本的结论没被破坏。

---

## 测试

```bat
cd wallpaper-guard
py -3 -m unittest discover -s tests -v
```

`tests/samples.py` 会生成 9 个**惰性**合成样本（全部是不可执行的文本/占位字节，不含真实恶意代码）：

| 条目 | 内容 | 期望结论 |
| --- | --- | --- |
| 1001 | 普通视频壁纸 | 干净 |
| 1002 | 场景壁纸，高熵 `scene.pkg`（验证不误报） | 干净 |
| 1003 | 网页壁纸：Base64 加载器 + 远程脚本 + 裸 IP | 恶意 |
| 1004 | application 型 + 未签名 exe + overlay 藏 PE | 恶意 |
| 1005 | 伪装成 mp4 的 exe | 恶意 |
| 1006 | 场景壁纸里夹带 PowerShell 脚本 | 可疑 |
| 1007 | 正常 canvas 网页壁纸（验证不误报） | 干净 |
| 1008 | PNG 尾部夹带 ZIP | 轻微 |
| 1009 | Base64 风格文件名（验证不误报） | 干净 |

另外覆盖：PE 解析、双扩展名、内嵌 PE、规则作用域、Defender 输出解析、`-DisableRemediation` 必带、Defender 检出→恶意、路径归一化、CLI 端到端、隔离/恢复、HTML 转义。

---

## 目录结构

```
wallpaper-guard/
├─ scan.py                    启动器
├─ 扫描壁纸.bat               双击运行
├─ pyproject.toml             pip 安装配置（可选）
├─ wallpaper_guard/
│  ├─ cli.py                  参数、流程、隔离/恢复
│  ├─ cleanup.py              病毒文件收集、删除、坐标、清理后复扫
│  ├─ item.py                 条目级分析 + 评分
│  ├─ analysis.py             文件级分析（哈希/熵/文本/二进制/PE）
│  ├─ pe.py                   极简 PE 解析器
│  ├─ rules.py                检测规则
│  ├─ defender.py             Defender 联动 + 病毒库更新
│  ├─ steampaths.py           Steam 库定位
│  ├─ report.py               HTML / JSON / 终端输出
│  └─ model.py                数据模型
├─ tests/                     合成样本 + 36 个单元测试
├─ demo/                      报告用的合成工坊目录（惰性样本，可删）
├─ docs/                      报告截图
├─ .github/workflows/tests.yml  CI：Windows 上跑单元测试
├─ iocs/known_bad_hashes.json 已知恶意哈希列表示例
└─ reports/                   扫描报告输出（已 gitignore）
```

---

## 安全与隐私

- 扫描过程**只读**；删除只在询问确认后发生，且只删工坊目录内命中高危结论的单个文件（`--quarantine` 只移动，可恢复）。
- 不联网、不上传：没有遥测，没有云查询（只有病毒库更新会访问微软更新源）。
- Defender 调用带 `-DisableRemediation`，不会被自动隔离。
- 隔离目录里保留原始文件，随时可恢复。

发现可疑项目后的处置建议见报告底部「检出后怎么办」。

---

## 免责声明

- 本项目是**静态体检 + Defender 联动**的辅助工具，**不能替代杀毒软件**，也不保证检出所有木马（免杀、运行时下载、加密载荷都可能绕过）。
- 删除文件是不可恢复操作（不进回收站），是否删除由你确认；请先核对报告和路径。使用本工具造成的任何数据丢失或系统问题，由使用者自行承担。
- 与 Valve、Wallpaper Engine、微软均无关联；Windows Defender 是微软的产品，本工具只是调用它的命令行接口。
- 报告包含本机路径、文件名和主机名，分享前建议用 `--host` 脱敏并自行检查内容。

## 许可证

[MIT](LICENSE) © 2026 熬夜的冰糖
