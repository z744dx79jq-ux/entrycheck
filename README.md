# EntryCheck 2.4.1 · iPhone 节点检测面板

在 **a-Shell mini 或 a-Shell** 中点快捷指令，先打开面板，再粘贴订阅或节点。检测进度、取消、筛选和导出都在同一页。Python 3.9+，仅用标准库，运行只需要 `entrycheck.py`。无需 Xcode、额外侧载或手动创建目录。

**TCP+TLS 通的是节点入口，不等于代理本身可用。结果只代表当前网络环境。** 只检查自己有权使用的订阅与节点。报告和导出内容含节点凭据，请勿上传或转发。

v2.4.1 把「纯净度检测」和「媒体解锁检测」移到面板首页，可直接运行。直连基准仍在「检测设置」中。报告页可展开协议列表并一键切换延迟升序或降序，保留 Loon 和 Sub-Store 快捷入口。首页绿点表示本机服务已连接。

## 先用手上的文件，一次设置后点按启动

1. 安装 a-Shell mini 或完整版。在 iOS「设置 → 通用 → 键盘」关闭「智能标点」。弯引号和长破折号会破坏命令，尤其要保留 `--panel` 与 `--ashell` 前的两个短横线。
2. 把收到的 `entrycheck.py` 存入 iPhone「文件」。新建快捷指令「入口检测」，添加「文件」操作，选定这个文件。添加 a-Shell mini 的 **Put File**，输入选上一步的文件，允许覆盖。若使用完整版，两个 a-Shell 操作都选完整版。
3. 加入同一 App 的 **Execute Command（执行指令）**，命令只填下方一行。在「显示更多」中把 **打开应用程序执行命令设为「是 / In App」**，关闭「出错时继续」。后台执行无法可靠显示面板。Put File 与执行指令共用快捷指令目录。
4. 点运行，以后直接点这条快捷指令即可。第一次出现权限提示时，按需要允许读取选定文件和打开 App。

```sh
python3 entrycheck.py --ashell --panel
```

手上已有文件时可以直接用上述方法，无需等待发布。Mac 在文件所在目录运行 `python3 entrycheck.py --panel`，会在默认浏览器打开本机页面。

## 在 iPhone 上全屏使用

快捷指令仍然运行 `python3 entrycheck.py --ashell --panel`。让 a-Shell 保持前台。若旧面板还在运行，请先结束旧服务，否则新命令可能在终端排队。

- **全屏 WKWebView** 直接覆盖 a-Shell 的当前窗口。程序收到全屏页面的初始化请求、返回响应并确认视图仍在窗口上后，才会在终端显示启动成功。输入框会随键盘和旋转调整。查看报告时在空白处右滑返回，回到面板后左滑可再次查看本次报告。编辑文字、使用控件、检测中或导出框打开时不会切页。
- 全屏时，点首页「开始检测」下方的 **结束服务，返回终端** 即可退出。报告页先点「返回面板」。检测中可先取消并保留结果。页面卡住时，用两根手指同时按住页面约 1.5 秒，视图会移除，后台按中断流程收尾。在启动期间这样退出也不会重新打开浏览器。空闲超时和 Ctrl+C 也会撤下视图。
- **internalbrowser** 是备用方式。窗口或系统接口不可用、加载失败，或约 8 秒仍未收到全屏初始化请求时，程序会撤下自建视图，用内置浏览器打开同一个本机地址。终端会打印回退原因和导航栏状态。
- 内置浏览器收到自己的初始化响应后，程序才会尝试隐藏导航栏。隐藏和恢复前都会核对本次完整网址、前台窗口、可见页面及其导航栏。若已切到其他页面、无法确认归属或缺少 ctypes，程序不会修改该页面。**退出时先点「结束服务」，再点导航栏的终端图标返回 a-Shell**。这样可以避免向其他窗口发送关闭通知。
- Mac 的 `--panel` 仍用默认浏览器。`--no-open` 不创建视图，静态报告的打开方法不变。没有额外安装项。桥接用 Python 标准库 ctypes 调用系统 Objective-C、UIKit 和 WebKit，仅在 a-Shell 内尝试。界面思路参考 [BariStore 运行说明](https://github.com/barismd/BariStore/blob/main/docs/how-it-works.md#the-store-page)，实现独立编写。

## 在面板中检测节点入口

1. **先手动关闭 Loon**，点快捷指令。检测期间请留在 a-Shell 当前页面，不要切到 Safari、锁屏或换网络。
2. 点「从剪贴板粘贴」或长按输入框粘贴。每行一条 HTTPS 链接、节点 URI 或完整 Base64 订阅，可以混合。多份换行的 Base64 之间请留空行。面板输入总量最多 8 MiB。无需输入结束符。
3. 「填入常用」把保存的链接追加到输入框。只有打开「明文保存并替换常用链接」才会替换本机链接列表，原文不存为常用链接。订阅地址可能含访问令牌。已保存链接时，「开始检测」下方会出现「删除常用」，确认后只清除已保存的链接。
4. 默认超时 4 秒、并发 30、两轮最大差值 150 ms、开启直连基准。面板自动记住这四项。缓存默认 300 秒，换网络时关闭「使用缓存」可清空缓存并重测。「复测待复活名单」只读上次失败名单，忽略输入框。
5. 点「开始检测」。页面约每 350 毫秒更新一次，显示拉取状态、批次、已测、待测总数、可用、未测、缓存和失败分类。已测含缓存，待测总数不含未测协议和无效行。点「取消并保留已测结果」可提前生成报告。正在拉取订阅或测量基准时，可能需要等当前网络调用返回。
6. 报告自动显示。要检查出口，请先保留面板，按下节步骤操作。只看入口时，可直接筛选、复制或导出。点「返回面板」可继续编辑原输入。完成后，全屏时点「结束服务，返回终端」，内置浏览器和 Mac 点「结束服务」。内置浏览器还需点终端图标返回。最近一份静态报告仍保存在本机。

混合粘贴时逐行分类。只有无节点标记的 HTTPS 链接才会进入订阅队列，重复链接只拉取一次。HTTP 行、含账号、`security`、`sni` 或 `#节点名` 的 HTTPS 行，以及只写主机和显式端口的 HTTPS 行都按节点解析。可识别协议冒号前的反斜线、网页复制的 `&amp;` 分隔符和含斜线的 Base64 账号段。带节点标记的行即使解析失败，也不会回退为订阅下载。

拉取失败会保留输入并标明第几条订阅失败。全部链接失败且没有其他输入时，保留上次报告。部分失败时继续检测其余来源。若关掉 Loon 后无法拉取，请先备好节点原文，再关闭 Loon 回到面板粘贴。

## 在面板首页检测当前出口

**只测出口时，在 Loon 开启 VPN 并选好节点，回到面板首页直接点「纯净度检测」或「媒体解锁检测」。** 无需输入订阅或先生成报告。进度、结果、遮掩 IP 开关和重新获取结果都在首页「出口检测」卡片里。静态 `report.html` 仍是离线模式。

1. 若刚测完入口，可在报告右上角点 **打开 Loon**。确认后使用 [官方 URL Scheme](https://nsloon.app/docs/Scheme/) `loon://on` 请求开启 VPN。不会替你选择节点或修改分流规则。若没有跳转，请手动打开 Loon。回到 a-Shell 后点「返回面板」即可看到出口检测按钮。
2. **请在 Loon 中检查 VPN 已连接、选中了目标节点，且相关流量走该节点**。如果某个域名走直连，站点看到的可能是本地网络的公网 IP。面板无法读取 Loon 的运行状态或策略。切回 a-Shell 后，点 **纯净度检测** 或 **媒体解锁检测**，每次都要确认。检测期间请保持前台，不要切换节点或网络。
3. 测的是此时各站看到的网络出口。勾选节点只影响导出，不会逐个代理测试。两组结果分别标注开始时间。切换节点后请重测相应项目。入口检测和出口检测不能同时进行，通过面板打开 Loon 或做过出口检测后，再测入口会提醒先关 Loon。
4. 每站独立限时 8 秒。纯净度分两轮，先获取出口再查询指定地址，最长约 16 秒。媒体各站并行，最长约 8 秒。某站超时、要求验证或格式变化只影响该站。面板暂时断开可点「重新获取出口结果」，不会重新请求第三方。

### 打开 Sub-Store

点右上角的 **打开 Sub-Store**。第一次会弹出设置，填写自己的完整网页地址，点「保存」，再点按钮打开。点旁边的齿轮即可修改，或点「清空并删除已存链接」。支持 HTTPS 和 HTTP，推荐 HTTPS。地址里不要放用户名和密码。设置时不会联网验证地址。

链接仅以明文写入本机 `settings.json` 的 `sub_store` 字段。仅在你点打开时交给系统浏览器或关联应用，打开后对方服务和浏览器历史可能会记录它。不会自动附带订阅、节点或面板地址。删除常用订阅和 `--forget` 都不清空此项。

### 纯净度怎么看

**IPFinal** 单独置顶。各站按原始指标展示，能取得时同时列出风险等级、地区、ASN、组织和住宅或机房等类型。各站数据源和算法不同，不求平均，也不把缺失的字段当作零分。

| 站点 | 读取内容 | 分数方向 |
| --- | --- | --- |
| IPFinal | 官方 IP 信息卡中的纯净度和风险标签 | 高分较好 |
| IPPure | 当前 IP 的风险系数 `fraudScore` | 低分较好 |
| cdnping | 纯净度 `quality` | 高分较好 |
| ping123、CheckMyIP | 风险分 `risk.score` | 低分较好 |
| Net.Coffee | 信任分 `trust_score` | 高分较好 |
| CleanIP | 公开页面的 `data-score` | 高分较好，未公开则标为失败 |

IPFinal、IPPure、cdnping、ping123 分别回显访问出口。若出口不同，会以「出口 1」「出口 2」区分，可能是分流或 IPv4 / IPv6 路径不同。CheckMyIP、Net.Coffee、CleanIP 只查询同一个已取得的公网地址，按上述四站顺序优先选用 IPFinal，并标注对应的「查询」编号。四站都未取得地址时，后三项会说明原因。

「遮掩 IP」默认开启，仅控制出口卡片的显示。新一轮检测、返回面板或切到后台会重新开启遮掩。**遮掩不影响请求，不能隐藏入口详情、节点凭据或导出内容。**

### 媒体解锁怎么看

只读取未登录的公开页面。**解锁** 表示观察到了下表中的可用信号。**受限** 表示有明确地区限制或样本片目不可用。**失败** 表示超时、遇到验证、仅有普通首页或证据不足。单独的 HTTP 200 或 403 不能决定地区是否受限。

| 服务 | 本次检测依据 |
| --- | --- |
| Netflix | 非自制样本片目 81280792 的可用标记或地区提示，只代表该片目 |
| YouTube Premium | 地区与公开订阅或试用方案 |
| ChatGPT | 带地区的未登录访客入口 |
| Claude | 公开登录页提供的具体登录选项 |
| Gemini | 公开对话入口，只有登录提示时无法判断 |
| Disney+ | 公开订阅套餐或价格 |
| TikTok | 探索页可用分类或内容列表 |

这些信号不能保证特定账号能登录、付费、播放或发起对话。媒体站点可能按不同策略分流，不会沿用纯净度检测得到的地区来推断解锁。

## 服务与隐私

服务仅监听本机回环地址 `127.0.0.1` 的随机端口，使用每次启动独有的随机页面路径。不要分享面板地址。面板不加载第三方资源，运行检测时 Python 会访问你提交的订阅、直连基准和待测入口。服务不监听局域网。面板空闲 15 分钟后自动退出，运行中的检测不受这个计时限制。发生连接中断时先点「重新连接」。服务已退出时重新运行快捷指令，未提交的输入不会恢复。

仅在你点按并确认出口检测后，Python 才会向对应的固定 HTTPS 站点发起独立 GET 请求。站点可以看到请求 IP，指定地址查询还会发送前述选定的出口 IP。请求不带订阅、节点配置、Sub-Store 链接、浏览器 Cookie 或面板来源。仅跟随同一主机的 HTTPS 跳转。出口结果只在本轮面板的内存中保留，刷新可恢复，重测入口或关闭服务后清除。结果和 Sub-Store 链接均不写入静态报告、待复活名单、入口缓存或任何节点导出。

此前已在 iPhone 15 Plus 的 a-Shell mini 上用独立探针验证本机页面通信、无顶栏、键盘、旋转、横滑和退出。此前的启动和回退测试使用 Mac 上的 WebKit，窗口与手势使用模拟的 UIKit 对象。v2.4.1 的首页出口操作、协议筛选、排序和勾选在 Mac 上用离线 Chrome 验证，尚未在 iPhone 真机上复测。

## 发布后改为快捷指令自动更新

本节用于仓库 `z744dx79jq-ux/entrycheck` **发布 v2.4.1 标签之后**。请先把本次主文件原样放到仓库根目录，再创建固定版本标签。当前交付没有代为发布。若标签不存在或 jsDelivr 还没同步，请继续使用上面的本地文件方式。

1. 将快捷指令里的「文件」操作替换为「文本」，原样粘贴下方整段 Python。添加「设定名称」，命名为 `entrycheck-start.txt`。把 **Put File** 的输入改成这份已命名的文本，允许覆盖。
2. **Execute Command** 仍选「是 / In App」，命令改成单独一行 `python3 entrycheck-start.txt`。不追加第二条执行旧文件的命令。不要拼接 `&&`，也无需使用 curl。
3. 启动器通过 jsDelivr 下载，自动建目录，核对下载和落盘两次 SHA-256，再原子替换并打开面板。任一步失败都会停止，不执行旧版或半截文件。下载时若需要 Loon，可先保持开启，等面板出现后再关闭，回到 a-Shell 开始检测。

```python
import hashlib, os, re, runpy, sys, tempfile, time
from pathlib import Path
from urllib.request import urlopen

repo = "z744dx79jq-ux/entrycheck"
tag = "v2.4.1"
expected = "20b74912f76820e5a529503d52520d92a3f2037656e87992b9c21c2395566df2"
if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
    sys.exit("请先填入可信的 64 位 SHA-256，未启动。")

dst = Path.home() / "Documents" / "bin" / "entrycheck.py"
url = f"https://cdn.jsdelivr.net/gh/{repo}@{tag}/entrycheck.py?t={int(time.time())}"
tmp = None
try:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.is_dir():
        sys.exit("entrycheck.py 是文件夹。请先在「文件」中将该文件夹改名，再重试。")
    with urlopen(url, timeout=30) as response:
        data = response.read(2 * 1024 * 1024 + 1)
    if not data or len(data) > 2 * 1024 * 1024:
        sys.exit("下载为空或超过 2 MiB，未启动。")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected.lower():
        sys.exit("SHA-256 不匹配，未启动。实际值 " + actual)
    compile(data, str(dst), "exec")
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as f:
        tmp = Path(f.name)
        f.write(data)
    if hashlib.sha256(tmp.read_bytes()).hexdigest() != actual:
        sys.exit("写入后校验失败，未启动。")
    os.replace(tmp, dst)
except Exception as exc:
    sys.exit("更新失败，未启动。请检查网络、版本和可用空间。 " + str(exc))
finally:
    if tmp is not None:
        tmp.unlink(missing_ok=True)
print("已校验", len(data), tag, actual)
sys.argv = [str(dst), "--ashell", "--panel"]
runpy.run_path(str(dst), run_name="__main__")
```

升级时在可信机器上运行 `shasum -a 256 entrycheck.py`，同步替换启动器的标签和预期哈希。换行、编码或内容变化都会改变哈希。请勿直接把下载报错中的实际值当成可信哈希。遇到同名文件夹时，请在「文件 → 我的 iPhone → a-Shell mini → bin」中确认内容并改名，程序不会删除它。

## 保留的命令行模式

不带 `--panel` 时沿用 v1 流程。有常用订阅时自动恢复，否则进入终端粘贴模式。每行一项，以单独一行英文句点 `.` 结束。面板与命令行共用数据目录。下列 `~/Documents/bin` 路径对应自动更新安装的位置。

### 参数与本机数据

| 参数 | 用法及默认值 |
| --- | --- |
| `--panel` | 打开图形面板。来源、保存和复测都在页面内操作。配合 `--no-open` 时仅打印本机网址。 |
| `--paste` | 忽略常用链接，进入粘贴模式，以单独一行 `.` 结束。可与显式来源合用。 |
| `--url URL` | HTTPS 订阅，可重复。优先用粘贴，避免链接出现在命令历史中。 |
| `--file PATH` | 读 UTF-8 节点原文或 Base64 文件，可重复。`--file -` 从标准输入读。每个下载或文件最多 8 MiB。 |
| `--remember` / `--forget` | 用本次 HTTPS 地址替换常用列表，或清除常用列表并退出。没有显式来源时恢复已保存的链接。 |
| `--timeout 4` | 0.1–60 秒，DNS 及每个 IP 每轮的 TCP + TLS 分别限时。拉订阅的网络超时至少 10 秒。 |
| `-j 30` / `--workers 30` | 同时检测的节点数，1–60。首次默认 30，资源紧时用 `-j 1` 或 `-j 4`。超时和并发下次自动恢复。 |
| `--jitter 150` | 两次延迟之差超过该毫秒数时剔除此 IP，范围 0–60000。 |
| `--baseline HOST:PORT` | 默认直连 `www.apple.com:443` 做两次 TLS 握手。可改为自己的 HTTPS 主机，IPv6 写作 `[地址]:端口`，`off` 关闭。 |
| `--filter REGEX` | 以不区分大小写的 Python 正则替换内置名称过滤规则。默认过滤官网、剩余流量、到期、公告及高倍率等。`--filter ''` 禁用。 |
| `--cache 300` | 本地结果缓存秒数，范围 0–86400。`--cache 0` 清空并禁用本轮缓存。换网络请用 0 重测。 |
| `--retry` | 只读「待复活」名单并绕过缓存，默认不做名称过滤。不能与新来源或 `--remember` 合用。 |
| `--data-dir DIR` | 指定独立目录，默认 `~/Documents/EntryCheck`。 |
| `--ashell` / `--no-open` | 指定 a-Shell 启动方式，或关闭自动打开。桌面端默认用系统浏览器。 |
| `--help` / `--version` / `--self-test` | 查看帮助、版本或运行离线自测。 |

例如，下列命令依次展示低并发检测、自定义过滤及单独复测失败名单。前两条都需要先准备输入。

```sh
python3 ~/Documents/bin/entrycheck.py --ashell --paste --timeout 5 -j 2 --cache 0
python3 ~/Documents/bin/entrycheck.py --ashell --file ~/Documents/nodes.txt --filter '官网|过期|游戏专线|[3-9]倍'
python3 ~/Documents/bin/entrycheck.py --ashell --retry
```

数据目录中的文件会按用途更新。

- `report.html` 是最近一次静态报告，包含导出所需的节点凭据。不要放在公开目录。iOS「文件」快速预览可能禁用 JavaScript，请优先用 `internalbrowser`。
- `待复活.txt` 保存本轮失败节点的原始 URI。常规检测会更新名单，复测会移除已恢复的节点。复测中取消会保留尚未完成的条目。无效行和未测协议不进失败名单。
- `settings.json` 保存超时、并发、面板抖动阈值、基准开关、主动保存的订阅及单独确认保存的 Sub-Store 链接。`--forget` 不清除报告与名单。
- `cache.json` 以连接参数摘要为键，存测量时间、IP、延迟及失败原因。缓存包括成功和失败，超时、抖动阈值或版本变更会使对应缓存失效。要彻底移除本机数据，删除整个数据目录并按需清理命令历史与剪贴板。

## 检测口径

支持逐行节点原文和整份 Base64 订阅，兼容 URL-safe 和省略补位。输入不解析 Clash 配置文件、网页或压缩包。多个来源按连接参数去重，忽略名称差异。地区根据名称中的旗帜、地名或地区代码推断，未知时标为 🌐，不查询外部地理库。

| 协议与别名 | 入口检测 | 可选导出格式 |
| --- | --- | --- |
| VLESS、VMess（含 Base64 JSON）、Trojan、SS（含 SIP002 和旧式 Base64） | TCP，启用 TLS 时再验证 TLS 握手 | 节点原文、Base64、Loon、Clash YAML、sing-box，视传输和参数而定 |
| HTTP | TCP 后发起 CONNECT，要求 2xx 响应 | 同上 |
| HTTPS、启用 TLS 的 HTTP | 验证 TLS 握手后发起 CONNECT，要求 2xx 响应 | 同上 |
| SOCKS5、SOCKS、SOCKS5H | 协商无认证方法并请求连接目标，两步均须成功 | 同上 |
| Hysteria、Hysteria2（HY2）、TUIC | UDP/QUIC 未测 | 节点原文、Base64 |
| AnyTLS | 仅解析，未测 | 节点原文、Base64 |

其他使用 UDP、QUIC、KCP、mKCP 或仅声明 HTTP/3 的 TLS 入口也标为未测。转换格式不支持所选协议或参数时，报告会列出跳过数量和原因。

- 常规检测按每批 100 个入口提交，逐批显示进度。先测直连基准，再对每个节点的 DNS 结果逐 IP 建连。只复测第一轮成功的 IP，剔除失败和超阈值的候选，取两轮均值最低的稳定 IP。DNS 时间不计入延迟。净开销是节点均值减直连均值，可能为负。基准失败时仍测节点，净开销不显示。纯 TCP 与 TLS 的握手步骤不同，净开销仅供参考。
- 测量 TLS 入口时优先使用指定 SNI，否则用节点域名。IP 字面量没有域名 SNI。始终验证证书和主机名，原配置允许跳过验证也不会降低检测要求。自签证书、缺失根证书和不匹配的名称都可能导致 TLS 失败。
- HTTP(S) 和 SOCKS5 检测不发送代理账号密码，需要认证的代理可能显示失败。请求连接的目标为直连基准地址，关闭基准时为 `example.com:443`。直连基准本身只做 TLS 握手。入口检测不验证出口 IP、带宽、WebSocket 升级、gRPC 服务或 REALITY 专用握手。失败按节点计数，多 IP 全部失败时显示最后一个失败原因。
- 在命令行网络检测中按一次 **Ctrl+C** 保存已完成结果。强制结束 App、系统杀进程或输入阶段退出无法保证生成报告。系统 DNS 调用无法强制打断，检测等待有超时，正在执行的系统解析可能稍晚才结束。

## 查看与导出

**识别**按过滤、去重前成功解析的节点行数统计，包含随后过滤、去重或未测的行。**未识别**是解析失败的行数。订阅链接本身、空行、注释和拉取失败不计入这两项，订阅内容和 Base64 按解码后的节点行统计。

| 报告指标 | 计算方式 |
| --- | --- |
| 总数 | 识别 − 过滤 − 去重 + 未识别，等于可用 + 已剔除 + 未测 |
| 可用 | 通过两轮检测且抖动符合阈值的入口，含有效的成功缓存 |
| 已剔除 | 检测失败的入口数（含抖动超限）加未识别行数 |
| 未测 | 未检测的协议或传输，以及取消时尚未完成的入口，均不计入可用或已剔除 |

- 流量来自订阅的 `Subscription-Userinfo` 响应头，按总量减上传及下载计算。到期时间用设备本地时间显示，缺失字段标为未知。
- 点「全部协议」展开本次报告实际包含的协议，点选立即筛选。再选「全部协议」恢复。可叠加搜索和「只看可用」。点「延迟升序」切到降序，再点切回。默认对整个列表排序，勾选「按地区分组」后在每组内排序。两种方向都将无延迟的未测、失败项放在末尾。
- 默认勾选全部可用节点。延迟低于 200 ms 为绿色，200 至不足 500 ms 为黄色，其他为红色。按平均延迟加两轮差值从小到大推荐前 5 个。点开行查看原名、主机、端口、TLS、两轮结果和错误原因，也可单独复制。
- **未测节点默认不勾选**。可逐个勾选，或点「仅选当前未测」替换已有选择。选「节点原文」或「Base64」再点「导出勾选项」，可保留未测节点原地址、名称和参数，不附加延迟。失败节点不可勾选。
- 搜索和切换筛选会保留勾选，底栏分别显示已选可用数、未测数和隐藏数。「仅选当前可用」会替换已有选择。**复制可用订阅**只将已选的可用节点编码为 Base64。**复制失败名单**独立复制全部可复测失败 URI，忽略筛选与勾选。
- 「导出勾选项」生成可复制文本或文件，支持 Base64、节点原文、Loon 单节点列表、Clash YAML 的 `proxies` 列表（使用 YAML 兼容的 JSON 行内对象）及 sing-box 的 `outbounds`。后两种是配置片段，需合入现有配置。VLESS 等请用支持对应协议的 mihomo 内核。
- 可用节点会改用最佳 IP，保留原 SNI 和适用的 Host，名称加延迟及检测日期。固定 IP 可能随网络或 CDN 调度变化而失效。建议保留来源，换网络后重测。跨客户端转换以常用 TCP、WS、gRPC 为主，部分插件、指纹、扩展或专有参数不能无损映射。页面会提示已识别的不支持项并跳过，特殊配置优先选原文或 Base64，再在目标客户端核对。
- 静态报告的交互由本地 JavaScript 完成，报告不会连接面板或自动读取剪贴板。只有单独打开静态文件时才显示「检查剪贴板中的订阅链接」。需要重新检测时请回到面板。iOS 可能限制剪贴板或下载，自动复制失败时长按文本框全选复制。

## 本地测试

在项目目录运行下列两条命令。自测用自造数据和模拟延迟，不访问网络，不读取个人订阅。

```sh
python3 entrycheck.py --version
python3 entrycheck.py --self-test
```

预期显示 `EntryCheck 2.4.1`、`Ran 58 tests` 和 `OK`。覆盖协议解析、Base64、过滤与去重、流量头、IP 优选、超时、抖动、缓存、取消、导出、报告转义、面板启动与回退、首页独立出口检测、报告筛选控件和离线报告隔离。

混合粘贴回归用例动态拼接 49 行 HTTPS 节点，包含网页转义分隔符和带斜线的 Base64 账号段，再混入其他协议、Base64、坏行和两条相同的订阅链接。模拟下载器应只收到 1 次订阅请求，报告显示识别 56 行、未识别 1 行、未测 4 个。另一组只含节点标记的样本应触发 0 次下载。两组都不访问网络。

如需离线查看未测报告，在 Mac 的项目目录运行下方命令。它用保留域名 `example.com`、占位账号 `user1` 和端口 `1080` 拼接三行未测节点，关闭直连基准，报告写入独立测试目录。

```sh
python3 - <<'PY' | python3 entrycheck.py --file - --baseline off --data-dir ~/Documents/EntryCheckDemo --no-open
host, user, port = "example.com", "user1", "1080"
for scheme in ("hy2", "anytls", "hy2"):
    print("".join((scheme, "://", user, "@", host, ":", port, "#HK")))
PY
```

打开 `~/Documents/EntryCheckDemo/report.html`，预期识别 3 行、未识别 0 行、去重 1、总数 2、可用 0、未测 2。点「仅选当前未测」后，原文与 Base64 均可导出 2 项，「复制可用订阅」仍不可用。选择 Loon、Clash YAML 或 sing-box 时应提示跳过 2 项。

要重开最近的实际检测报告，在 a-Shell 里运行 `internalbrowser ~/Documents/EntryCheck/report.html`。

## 格式与运行环境参考

- [a-Shell 与快捷指令](https://github.com/holzschu/a-shell) · [siboot 的 a-Shell 启动方式](https://github.com/FrizzleM/siboot/blob/main/ashell/README.md) · [jsDelivr](https://www.jsdelivr.com/)
- [Loon URL Scheme](https://nsloon.app/docs/Scheme/) · [IPFinal 信息卡](https://ipfinal.com/card) · [IPPure 公开接口](https://ippure.com/MyIP-Info-API.html)
- 功能与接口思路参考 [IP 检测工具箱 Pro 的四个脚本](https://github.com/RikkaSaiko1/clash_config/tree/HEAD/Loon/Script)，本工具独立实现，运行时不加载插件。
- [Loon 节点配置](https://nsloon.app/docs/Node/) · [Loon 示例字段](https://github.com/Loon0x00/LoonExampleConfig/blob/master/Nodes/ExampleNodes.list)
- [Sub-Store 格式](https://sub-store-org.github.io/doc/reference/formats) · [订阅转换](https://sub-store-org.github.io/doc/subscription/conversion) · [SIP002](https://shadowsocks.org/doc/sip002.html)
- [sing-box Outbound](https://sing-box.sagernet.org/en/docs/configuration/outbound/) · [mihomo 代理协议](https://wiki.metacubex.one/config/proxies/) · [Clash Meta 配置](https://clashx.tech/en/clash-meta-config-tutorial)
