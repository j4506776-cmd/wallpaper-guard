"""检测规则库。

规则分三类：
* TEXT_RULES    —— 在文本 / 脚本 / 网页里按正则匹配，带行号；
* STRING_RULES  —— 在二进制（PE、媒体、未知文件）里找敏感字符串；
* 文件名 / 结构类规则写在 analysis 模块里（需要上下文）。

每条规则的 severity 决定它对最终评分的贡献，detail 用中文解释“为什么这条可疑”。
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .model import Severity


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    pattern: str
    detail: str
    tags: tuple[str, ...] = ()
    scope: str = "any"  # any / script / web
    max_hits: int = 3
    flags: int = re.IGNORECASE

    def compile(self) -> re.Pattern[str]:
        return re.compile(self.pattern, self.flags)


TEXT_RULE_SPECS: tuple[Rule, ...] = (
    # ---------- 命令执行 / LOLBin 滥用 ----------
    Rule(
        "ps-encoded-command",
        "PowerShell 编码命令（-enc / -EncodedCommand）",
        Severity.CRITICAL,
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,160}?\s-(?:enc|enco|encod|encode|encodedcommand)\b"
        r"|-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{32,}",
        "把整段脚本转成 Base64 再交给 PowerShell 执行，是恶意壁纸最常用的“无文件”落地方式，正常壁纸不需要它。",
        ("execution", "obfuscation"),
        max_hits=2,
    ),
    Rule(
        "ps-hidden-window",
        "PowerShell 隐藏窗口 / 无配置文件参数",
        Severity.HIGH,
        r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,160}?-(?:w|windowstyle)\s+hidden"
        r"|-(?:nop|noprofile)\b",
        "隐藏窗口运行脚本，典型目的是不让用户看到命令行窗口。",
        ("execution", "stealth"),
    ),
    Rule(
        "ps-executionpolicy-bypass",
        "绕过 PowerShell 执行策略",
        Severity.HIGH,
        r"-executionpolicy\s+(?:bypass|unrestricted)\b",
        "绕过系统脚本执行限制，正常壁纸不需要修改执行策略。",
        ("execution",),
    ),
    Rule(
        "ps-invoke-expression",
        "Invoke-Expression / iex 动态执行",
        Severity.HIGH,
        r"\b(?:invoke-expression|iex)\b",
        "把字符串当代码执行，配合下载或解码就是典型的加载器。",
        ("execution",),
    ),
    Rule(
        "ps-download-cradle",
        "PowerShell 下载执行（download cradle）",
        Severity.CRITICAL,
        r"(?:iex|invoke-expression)[^\r\n]{0,160}(?:new-object\s+(?:system\.)?net\.webclient|invoke-webrequest|downloadstring|downloadfile)"
        r"|(?:new-object\s+(?:system\.)?net\.webclient)[^\r\n]{0,160}(?:downloadstring|downloadfile)",
        "从网络下载代码后立刻执行，是木马下载器的标准写法。",
        ("execution", "download"),
    ),
    Rule(
        "download-api",
        "脚本内下载文件（WebClient / DownloadString / 下载命令）",
        Severity.HIGH,
        r"\b(?:downloadstring|downloadfile|downloaddata)\b|\bnet\.webclient\b"
        r"|\b(?:invoke-webrequest|invoke-restmethod|start-bitstransfer)\b"
        r"|\b(?:curl|wget)\s+(?:-[a-z]+\s+)*https?://",
        "脚本具备联网下载能力，壁纸本身通常不需要下载任何文件。",
        ("download",),
    ),
    Rule(
        "certutil-decode",
        "certutil 下载 / 解码文件",
        Severity.CRITICAL,
        r"\bcertutil(?:\.exe)?\b[^\r\n]{0,120}-(?:urlcache|decode|decodehex)\b",
        "certutil 是系统自带程序，常被木马用来下载文件或把 Base64 还原成 exe，属于典型 LOLBin 滥用。",
        ("execution", "lolbin"),
    ),
    Rule(
        "mshta-remote",
        "mshta 执行远程 / 脚本内容",
        Severity.CRITICAL,
        r"\bmshta(?:\.exe)?\b[^\r\n]{0,160}(?:https?://|javascript:|vbscript:)",
        "mshta 直接执行远程 HTA 或脚本，是常见的免杀执行链。",
        ("execution", "lolbin"),
    ),
    Rule(
        "regsvr32-sct",
        "regsvr32 远程脚本组件（Squiblydoo）",
        Severity.CRITICAL,
        r"\bregsvr32(?:\.exe)?\b[^\r\n]{0,160}(?:/i:https?:|scrobj\.dll)",
        "regsvr32 加载远程 .sct 脚本，绕过程序白名单执行代码。",
        ("execution", "lolbin"),
    ),
    Rule(
        "rundll32-remote",
        "rundll32 执行远程 / 脚本内容",
        Severity.HIGH,
        r"\brundll32(?:\.exe)?\b[^\r\n]{0,160}(?:javascript:|url\.dll|https?://)",
        "rundll32 被用来执行远程内容或脚本，正常壁纸不会调用。",
        ("execution", "lolbin"),
    ),
    Rule(
        "bitsadmin-transfer",
        "bitsadmin 后台下载",
        Severity.HIGH,
        r"\bbitsadmin(?:\.exe)?\b[^\r\n]{0,80}/transfer\b",
        "BITS 后台传输常被用于静默下载载荷。",
        ("download", "lolbin"),
    ),
    Rule(
        "wmic-process-create",
        "WMIC 创建进程",
        Severity.HIGH,
        r"\bwmic\b[^\r\n]{0,100}process\s+call\s+create\b",
        "WMIC 远程/静默拉起进程，常出现在无文件攻击链里。",
        ("execution",),
    ),
    Rule(
        "cmd-shell",
        "调用 cmd.exe /c 执行命令",
        Severity.MEDIUM,
        r"\bcmd(?:\.exe)?\s*/[ck]\b",
        "壁纸包内出现命令行调用，通常意味着它在尝试执行额外程序。",
        ("execution",),
    ),
    Rule(
        "shell-run",
        "脚本宿主 Run / Exec 调用",
        Severity.HIGH,
        r"\b(?:WScript\.Shell|Shell\.Application|ActiveXObject)\b",
        "调用 Windows 脚本宿主对象可直接启动程序或读写文件，网页壁纸完全不需要。",
        ("execution",),
    ),

    # ---------- 混淆 / 编码 ----------
    Rule(
        "base64-decode",
        "Base64 解码代码",
        Severity.MEDIUM,
        r"\bfrombase64string\b|\[convert\]::frombase64",
        "先解码再执行是隐藏载荷的常见手法，需结合上下文判断。",
        ("obfuscation",),
    ),
    Rule(
        "js-eval-atob",
        "eval + atob 混淆执行",
        Severity.HIGH,
        r"\beval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(",
        "把 Base64 解码结果直接当代码执行，是网页木马的标准入口。",
        ("obfuscation", "execution"),
        scope="web",
    ),
    Rule(
        "js-atob",
        "atob 解码（Base64）",
        Severity.LOW,
        r"\batob\s*\(",
        "网页里出现 Base64 解码，常见于正常库，也可能是混淆载荷；单独不构成结论。",
        ("obfuscation",),
        scope="web",
    ),
    Rule(
        "js-charcode-array",
        "fromCharCode 长数组混淆",
        Severity.HIGH,
        r"string\.fromcharcode\s*\(\s*\d+(?:\s*,\s*\d+){12,}",
        "用大量字符编码拼出代码，正常壁纸不会这样写。",
        ("obfuscation",),
        scope="web",
    ),
    Rule(
        "ps-char-array",
        "PowerShell [char] 拼接混淆",
        Severity.HIGH,
        r"(?:\[char\]\s*\d+\s*(?:,\s*|\+\s*)){4,}",
        "逐字符拼接字符串以绕过关键字检测。",
        ("obfuscation",),
        scope="script",
    ),
    Rule(
        "js-obfuscator-identifiers",
        "JavaScript 混淆器特征（_0x 变量名）",
        Severity.MEDIUM,
        r"(?:_0x[a-f0-9]{4,}\s*=\s*){5,}|_0x[a-f0-9]{5,}\s*\(",
        "代码被 javascript-obfuscator 一类工具处理过，壁纸作者通常无需混淆源码。",
        ("obfuscation",),
        scope="web",
    ),
    Rule(
        "js-document-write-unescape",
        "document.write(unescape(...)) 注入脚本",
        Severity.HIGH,
        r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(",
        "运行时拼接并写入脚本标签，常见于挂马页面。",
        ("obfuscation",),
        scope="web",
    ),
    Rule(
        "js-new-function",
        "new Function 动态编译代码",
        Severity.MEDIUM,
        r"\bnew\s+Function\s*\(",
        "动态编译字符串代码，可绕过静态检查。",
        ("obfuscation",),
        scope="web",
    ),
    Rule(
        "string-encrypt",
        "脚本内加密 API（AES / CryptoJS）",
        Severity.MEDIUM,
        r"\bCryptoJS\.|\bAES\.(?:encrypt|decrypt)\b|\bRijndael\b",
        "壁纸无需加密数据；出现加密代码通常是为了隐藏通信内容或载荷。",
        ("obfuscation", "crypto"),
    ),

    # ---------- 持久化 / 提权 / 防御规避 ----------
    Rule(
        "registry-run-key",
        "写入开机自启注册表 Run 键",
        Severity.CRITICAL,
        r"currentversion\\+run(?:once)?\b|\breg(?:\.exe)?\s+add\b[^\r\n]{0,160}\\run\b",
        "把自己加到开机启动项，是持久化最直接的方式，正常壁纸绝不会做。",
        ("persistence",),
    ),
    Rule(
        "schtasks-create",
        "创建计划任务",
        Severity.HIGH,
        r"\bschtasks(?:\.exe)?\b[^\r\n]{0,120}/create\b",
        "创建计划任务用于定时拉起或持久化。",
        ("persistence",),
    ),
    Rule(
        "service-create",
        "创建系统服务",
        Severity.HIGH,
        r"\bsc(?:\.exe)?\s+create\b|\bnew-service\b",
        "注册系统服务以获得开机运行和更高权限。",
        ("persistence", "privilege"),
    ),
    Rule(
        "startup-folder",
        "写入启动目录",
        Severity.HIGH,
        r"\\start menu\\programs\\startup\b|shell:startup\b",
        "把文件放进启动文件夹，实现开机自动运行。",
        ("persistence",),
    ),
    Rule(
        "defense-evasion",
        "关闭杀毒 / 防火墙、删除日志或卷影",
        Severity.CRITICAL,
        r"add-mppreference[^\r\n]{0,160}-exclusionpath|set-mppreference[^\r\n]{0,160}-disablerealtimemonitoring"
        r"|netsh\s+advfirewall\s+set\b[^\r\n]{0,120}\sstate\s+off|vssadmin(?:\.exe)?\s+delete\s+shadows"
        r"|bcdedit[^\r\n]{0,120}recoveryenabled\s+no|wevtutil(?:\.exe)?\s+cl\b",
        "主动关闭安全防护或清除痕迹，这是恶意软件的强指标。",
        ("evasion",),
    ),
    Rule(
        "amsi-bypass",
        "AMSI / ETW 绕过代码",
        Severity.CRITICAL,
        r"\bamsi(?:utils|scanbuffer|\.dll)\b|\betweventwrite\b|\bamsiinitfailed\b",
        "针对杀毒扫描接口（AMSI）或日志（ETW）做绕过，正常程序不会这么做。",
        ("evasion",),
    ),
    Rule(
        "process-injection",
        "进程注入 API",
        Severity.CRITICAL,
        r"\bvirtualallocex\b|\bwriteprocessmemory\b|\bcreateremotethread\b|\bntunmapviewofsection\b|\bqueueuserapc\b",
        "把代码注入其他进程运行，是木马常用技术。",
        ("injection",),
    ),
    Rule(
        "keylogger-api",
        "键盘记录 API",
        Severity.CRITICAL,
        r"\bgetasynckeystate\b|\bsetwindowshookex\b[^\r\n]{0,80}wh_keyboard|\bgetkeyboardstate\b",
        "记录键盘输入（账号密码）的典型 API。",
        ("stealer", "keylogger"),
    ),
    Rule(
        "screen-capture-api",
        "屏幕截图 API",
        Severity.MEDIUM,
        r"\bbitblt\b|\bcopyfromscreen\b|\bgetdc\s*\(",
        "具备截屏能力，常见于窃密木马；部分正常程序也会用。",
        ("stealer",),
    ),

    # ---------- 窃密 ----------
    Rule(
        "stealer-targets",
        "读取钱包 / 浏览器凭据",
        Severity.CRITICAL,
        r"wallet\.dat\b|metamask|exodus\\|electrum|\\login data\b|\\web data\b|key[34]\.db\b|logins\.json\b|\blocal state\b",
        "指向加密货币钱包或浏览器保存的密码，是窃密木马的明确目标。",
        ("stealer",),
    ),
    Rule(
        "discord-webhook",
        "Discord Webhook 外传通道",
        Severity.CRITICAL,
        r"discord(?:app)?\.com/api/webhooks/",
        "把窃取的数据或状态发到 Discord 频道，是近年木马最常用的免费外传通道。",
        ("exfil",),
    ),
    Rule(
        "telegram-bot-api",
        "Telegram Bot 外传通道",
        Severity.HIGH,
        r"api\.telegram\.org/bot\d{6,}:",
        "通过 Telegram 机器人接收数据或指令。",
        ("exfil",),
    ),
    Rule(
        "suspicious-hosting",
        "匿名文件托管 / 动态域名",
        Severity.HIGH,
        r"(?:pastebin\.com|paste\.ee|transfer\.sh|anonfiles|gofile\.io|mediafire\.com|mega\.nz|ngrok\.(?:io|free\.app)|duckdns\.org|no-ip\.(?:org|biz|info)|hopto\.org|zapto\.org|sytes\.net)",
        "使用匿名托管或动态域名存放载荷/接收数据，逃避追踪。",
        ("exfil", "c2"),
    ),
    Rule(
        "onion-address",
        "Tor 暗网地址",
        Severity.HIGH,
        r"https?://[a-z2-7]{16}\.onion",
        "壁纸里出现暗网地址，目的几乎不可能是正常功能。",
        ("c2",),
    ),

    # ---------- 网页壁纸的联网行为 ----------
    Rule(
        "js-network-request",
        "网页发起网络请求",
        Severity.MEDIUM,
        r"\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\s*\(|\bEventSource\s*\(|navigator\.sendbeacon",
        "壁纸通常只用本地素材；联网请求可能是在拉取远程载荷或上报信息。",
        ("network",),
        scope="web",
        max_hits=2,
    ),
    Rule(
        "js-remote-script",
        "加载远程脚本",
        Severity.HIGH,
        r"<script[^>]+src\s*=\s*[\"']?https?://",
        "从外部域名加载 JS，等于把执行权交给第三方，是挂马的主要方式。",
        ("network", "execution"),
        scope="web",
    ),
    Rule(
        "js-remote-iframe",
        "嵌入远程页面 / iframe",
        Severity.MEDIUM,
        r"<iframe[^>]+src\s*=\s*[\"']?https?://",
        "嵌入外部网页可被用来加载广告、钓鱼或恶意内容。",
        ("network",),
        scope="web",
    ),
    Rule(
        "js-cookie-access",
        "读取 cookie / 本地存储",
        Severity.LOW,
        r"document\.cookie|\blocalstorage\b|\bsessionstorage\b",
        "壁纸读取浏览器存储一般没有正当理由，可能是信息收集。",
        ("stealer",),
        scope="web",
    ),
    Rule(
        "js-clipboard",
        "操作剪贴板",
        Severity.MEDIUM,
        r"navigator\.clipboard|execcommand\s*\(\s*[\"']copy",
        "替换剪贴板内容（例如把钱包地址换成攻击者的）是常见盗币手法。",
        ("stealer",),
        scope="web",
    ),
    Rule(
        "js-webrtc",
        "WebRTC 连接",
        Severity.LOW,
        r"\brtcpeerconnection\b",
        "WebRTC 可绕过代理暴露真实 IP。",
        ("network", "privacy"),
        scope="web",
    ),
    Rule(
        "web-miner",
        "网页挖矿脚本",
        Severity.CRITICAL,
        r"coinhive|coin-hive|cryptonight|cryptoloot|webminer|minero\.cc|deepminer",
        "在后台消耗显卡/CPU 挖矿，属于恶意行为。",
        ("miner",),
        scope="web",
    ),

    # ---------- 提权 / 其他 ----------
    Rule(
        "net-user-add",
        "创建/修改系统账户",
        Severity.HIGH,
        r"\bnet\s+(?:user|localgroup)\b[^\r\n]{0,120}(?:/add|administrators)",
        "添加账户或提权到管理员组，正常壁纸不可能需要。",
        ("privilege",),
    ),
    Rule(
        "uac-bypass",
        "UAC 绕过迹象",
        Severity.HIGH,
        r"eventvwr(?:\.exe)?\s*\.msc|fodhelper(?:\.exe)?|computerdefaults(?:\.exe)?|sdclt(?:\.exe)?",
        "利用系统程序的自动提权特性绕过 UAC。",
        ("privilege", "evasion"),
    ),
    Rule(
        "hta-application",
        "HTA 应用标记",
        Severity.MEDIUM,
        r"<hta:application",
        "HTA 是可执行网页，常被用来投放脚本。",
        ("execution",),
    ),
    Rule(
        "file-system-write",
        "脚本写入文件（ADODB / FileSystemObject）",
        Severity.MEDIUM,
        r"\badodb\.stream\b|\bscripting\.filesystemobject\b[^\r\n]{0,160}\.(?:write|createfolder|deletefile)\b",
        "脚本具备落盘能力，可能释放后续载荷。",
        ("dropper",),
    ),
    Rule(
        "path-traversal",
        "路径穿越（../..）",
        Severity.LOW,
        r"(?:\.\./){2,}|(?:\.\.\\){2,}",
        "访问壁纸目录之外的文件，可能在读取或覆盖系统文件。",
        ("dropper",),
        scope="script",
    ),
)

# 二进制文件里搜索的敏感字符串（ASCII 与 UTF-16LE 都会找）
STRING_RULE_SPECS: tuple[Rule, ...] = (
    Rule("bin-download-api", "二进制含下载函数", Severity.HIGH, r"URLDownloadToFile|InternetOpenUrl|WinHttpOpen|WinHttpSendRequest", "程序具备从网络下载文件的能力。", ("download",)),
    Rule("bin-injection", "二进制含进程注入函数", Severity.CRITICAL, r"VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection", "程序具备把代码注入其他进程的能力。", ("injection",)),
    Rule("bin-keylogger", "二进制含键盘记录函数", Severity.CRITICAL, r"GetAsyncKeyState|SetWindowsHookEx", "程序具备记录键盘输入的能力。", ("keylogger",)),
    Rule("bin-persistence", "二进制含自启动注册表路径", Severity.HIGH, r"CurrentVersion\\Run|CurrentVersion\\RunOnce", "程序会写入开机自启动项。", ("persistence",)),
    Rule("bin-av-tamper", "二进制含关闭杀毒相关字符串", Severity.CRITICAL, r"DisableRealtimeMonitoring|Add-MpPreference|ExclusionPath|vssadmin delete shadows", "程序尝试关闭或绕过安全防护。", ("evasion",)),
    Rule("bin-shell", "二进制含 ShellExecute / WinExec", Severity.MEDIUM, r"ShellExecute[AW]?|WinExec", "程序会启动其他程序。", ("execution",)),
    Rule("bin-wallet", "二进制含钱包/浏览器凭据路径", Severity.HIGH, r"wallet\.dat|Login Data|key[34]\.db|MetaMask", "程序在寻找钱包或浏览器密码文件。", ("stealer",)),
    Rule("bin-ps", "二进制含 PowerShell 调用", Severity.MEDIUM, r"powershell(?:\.exe)?", "程序会调用 PowerShell，需结合上下文判断。", ("execution",)),
    Rule("bin-cmd", "二进制含 cmd.exe 调用", Severity.MEDIUM, r"cmd\.exe", "程序会调用命令行。", ("execution",)),
    Rule("bin-crypto", "二进制含加密 API", Severity.LOW, r"CryptEncrypt|CryptGenKey|BCryptEncrypt", "程序具备加密数据的能力（勒索/外传前加密常见）。", ("crypto",)),
)

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]+", re.IGNORECASE)
IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d{2,5})?", re.IGNORECASE)
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")

# 扩展名分类
TEXT_EXT = {
    "js", "mjs", "cjs", "html", "htm", "xhtml", "css", "json", "txt", "xml", "svg",
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "wsf", "wsh", "hta", "reg", "inf",
    "ini", "cfg", "conf", "yaml", "yml", "lua", "py", "ahk", "au3", "sh", "php",
    "jsp", "aspx", "cs", "java", "md", "log", "url", "desktop",
}
SCRIPT_EXT = {
    "js", "mjs", "cjs", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "wsf", "wsh",
    "hta", "py", "ahk", "au3", "sh", "lua", "php", "jsp", "aspx", "reg",
}
WEB_EXT = {"html", "htm", "xhtml", "js", "mjs", "cjs", "css", "svg"}
MEDIA_EXT = {
    "mp4", "webm", "mkv", "avi", "mov", "m4v", "flv", "wmv", "mpg", "mpeg",
    "mp3", "ogg", "wav", "flac", "m4a", "aac", "opus",
}
IMAGE_EXT = {"jpg", "jpeg", "png", "gif", "webp", "bmp", "tga", "dds", "psd", "ico", "apng"}
FONT_EXT = {"ttf", "otf", "woff", "woff2"}
# 壁纸引擎自己的容器/资源格式：本来就是压缩或加密的，不能因为熵高就报毒
WE_PACKAGE_EXT = {"pkg", "tex", "wep", "mpkg", "bin", "dat"}

HIGH_RISK_EXT = {
    "exe", "dll", "scr", "com", "pif", "cpl", "ocx", "sys", "drv", "msi", "msp",
    "msix", "appx", "lnk", "hta", "vbs", "vbe", "js", "jse", "wsf", "wsh", "bat",
    "cmd", "ps1", "psm1", "reg", "jar",
}

# 正常壁纸包里允许出现的根文件名（小写）
EXPECTED_NAMES = {
    "project.json", "preview.jpg", "preview.png", "preview.gif", "preview.webp",
    "scene.pkg", "scene.json", "we.pkg", "preview.jpeg",
}

WE_TYPES = {"video", "web", "scene", "application", "preset", "webpage"}

# 主机信誉：高 = 常被滥用，中 = 短链/网盘
BAD_HOSTS = {
    "pastebin.com", "paste.ee", "transfer.sh", "anonfiles.com", "gofile.io",
    "mediafire.com", "mega.nz", "ngrok.io", "ngrok-free.app", "duckdns.org",
    "no-ip.org", "no-ip.biz", "hopto.org", "zapto.org", "sytes.net",
    "discord.com", "discordapp.com", "api.telegram.org", "t.me",
}
SHORTENER_HOSTS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "shorturl.at"}


def compile_text_rules() -> list[tuple[Rule, re.Pattern[str]]]:
    return [(rule, rule.compile()) for rule in TEXT_RULE_SPECS]


def compile_string_rules() -> list[tuple[Rule, re.Pattern[str]]]:
    return [(rule, re.compile(rule.pattern, re.IGNORECASE)) for rule in STRING_RULE_SPECS]
