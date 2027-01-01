# EntryCheck 1.0.0 · iOS 节点入口检测

在 iPhone 的 a-Shell 前台用 Python 3.9+ 检测，结束后打开本地静态 HTML。只需 `entrycheck.py`，使用 Python 标准库，报告模板已内嵌。无需额外侧载、安装依赖或启动本地服务器。

**TCP+TLS 通的是节点入口，不等于代理本身可用。结果只代表当前网络环境。** 只检查自己有权使用的订阅与节点。检测期间不要锁屏、切出 a-Shell 或切换网络。报告和导出内容含节点凭据，请勿上传或转发。

## 拿到文件后直接运行

1. 安装带 Python 的 a-Shell，在「文件 → 我的 iPhone → a-Shell」内新建 `bin`，把 `entrycheck.py` 放进去。对应路径为 `~/Documents/bin/entrycheck.py`。
2. 先在 a-Shell 运行前两条命令做离线检查。准备好订阅或节点原文，**手动关闭 Loon**，再运行第三条。
3. 每行粘贴一个 HTTPS 订阅链接或节点 URI，最后另起一行输入英文句点 `.` 并回车。也可单独粘贴整份 Base64 订阅。直连拉取失败时，先在有网络时备好原文，再关 Loon 用 `--paste` 粘贴。
4. 等到终端显示「检测结束」，查看静态报告，再**手动开回 Loon**。自动打开失败时使用下方的 `internalbrowser` 命令。

```sh
python3 ~/Documents/bin/entrycheck.py --version
python3 ~/Documents/bin/entrycheck.py --self-test
python3 ~/Documents/bin/entrycheck.py --ashell --paste
```

若希望下次一键运行，首次用下面的命令粘贴常用订阅。只保存输入的 HTTPS 链接，不保存粘贴的原文为常用订阅。链接可能含访问令牌，选择保存后会以**明文**留在本机。

```sh
python3 ~/Documents/bin/entrycheck.py --ashell --paste --remember
```

日常运行及手动重开报告分别用下面两条命令。

```sh
python3 ~/Documents/bin/entrycheck.py --ashell
internalbrowser ~/Documents/EntryCheck/report.html
```

## 快捷指令一键拉取、核验和运行

### 发布前待填

仓库 https://github.com/z744dx79jq-ux/entrycheck ，版本标签 `v1.0.0`，下面的仓库、标签和 SHA-256 已填好，可直接使用。

在可信的发布机上对最终字节计算 SHA-256。macOS 可运行 `shasum -a 256 entrycheck.py`，取输出开头的 64 位十六进制值。用可信渠道把它填入快捷指令。换行符或编码变化都会改变哈希。升级时同步更换版本标签和预期哈希，不要从同一个未验证的下载响应里取预期值。

### 在「快捷指令」里搭建

1. 新建快捷指令「检测入口」。第一步加「显示提醒」，提示自己在开始前关闭 Loon。请先手动关闭，再启动快捷指令。
2. 添加「文本」，粘贴下面整个拉取脚本，关掉智能引号替换，仓库、版本和哈希已填好。这段文字是快捷指令的启动步骤，不需要在仓库额外发布启动文件。
3. 添加「设定名称」，把这段文本命名为 `entrycheck-start.txt`。添加 a-Shell 的 **Put File**，文件选上一步结果，允许覆盖。它会把启动文本放在 a-Shell 的快捷指令共享目录中。
4. 添加 a-Shell 的 **Execute Command**，命令仅填 `python3 entrycheck-start.txt`。在「显示更多」中将「打开 App 执行命令」设为**是 / In App**，关闭「出错时继续」。该操作从共享目录启动。不要再追加第二条启动旧文件的命令。
5. 运行后保持 a-Shell 在前台。首次没有已保存订阅时会提示输入，也可先按上节保存。检测结束自动打开静态页，之后手动开回 Loon。更新失败会报错并停止，当次不会运行已有版本。若更新时就失败，也请自行恢复 Loon。

```python
import hashlib, os, re, runpy, sys, tempfile, time
from pathlib import Path
from urllib.request import urlopen

repo = "z744dx79jq-ux/entrycheck"
tag = "v1.0.0"
expected = "bedb5816a800ae84ffc3b8c48efaa044bfd2a3477ed8583169d319f32996e98d"
if not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
    sys.exit("请先填入 GitHub 仓库和可信的 64 位 SHA-256，未启动。")

dst = Path.home() / "Documents" / "bin" / "entrycheck.py"
url = f"https://cdn.jsdelivr.net/gh/{repo}@{tag}/entrycheck.py?t={int(time.time())}"
tmp = None
try:
    dst.parent.mkdir(parents=True, exist_ok=True)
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
print("已校验", tag, actual)
sys.argv = [str(dst), "--ashell"]
runpy.run_path(str(dst), run_name="__main__")
```

拉取走 jsDelivr 的 GitHub 路径，固定标签并带时间戳，避免复用旧分支缓存。只有内存和落盘两次哈希都通过才替换文件。失败时保留磁盘上的已有版本供排查，启动步骤直接退出。运行时不依赖 GitHub raw。快捷指令里的启动文本可以保留在共享目录，日常手动运行只需主文件。

## 参数与本机数据

| 参数 | 用法及默认值 |
| --- | --- |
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
| `--ashell` / `--no-open` | 指定 a-Shell 内置浏览器，或只生成报告。桌面端默认用系统浏览器。 |
| `--help` / `--version` / `--self-test` | 查看帮助、版本或运行离线自测。 |

例如，下列命令依次展示低并发检测、自定义过滤及单独复测失败名单。前两条都需要先准备输入。

```sh
python3 ~/Documents/bin/entrycheck.py --ashell --paste --timeout 5 -j 2 --cache 0
python3 ~/Documents/bin/entrycheck.py --ashell --file ~/Documents/nodes.txt --filter '官网|过期|游戏专线|[3-9]倍'
python3 ~/Documents/bin/entrycheck.py --ashell --retry
```

数据目录中的文件会按用途更新。

- `report.html` 是最近一次静态报告，包含导出所需的节点凭据。不要放在公开目录。iOS「文件」快速预览可能禁用 JavaScript，请优先用 `internalbrowser`。
- `待复活.txt` 保存本轮失败节点的原始 URI。常规检测会更新名单，复测会移除已恢复的节点。复测中取消会保留尚未完成的条目。无效行和 UDP 未测节点不进失败名单。
- `settings.json` 保存超时、并发及主动保存的链接。`--forget` 不清除报告与名单。
- `cache.json` 以连接参数摘要为键，存测量时间、IP、延迟及失败原因。缓存包括成功和失败，超时、抖动阈值或版本变更会使对应缓存失效。要彻底移除本机数据，删除整个数据目录并按需清理命令历史与剪贴板。

## 检测口径

- 接受 VLESS、VMess（含 Base64 JSON）、Trojan、SS（含 SIP002 和旧式 Base64）分享 URI。支持行式原文、整份 Base64、URL-safe 和缺省补位。输入不解析 Clash 配置文件、网页或压缩包。可合并多个来源，按连接参数去重，忽略名称差异。用名称中的旗帜、地名或地区代码推断地区，统一为「旗帜 地区 编号」，未知时标为 🌐，不查询外部地理库。
- 常规检测按每批 100 个入口提交，逐批显示进度。先测直连基准，再对每个节点的 DNS 结果逐 IP 建连。只复测第一轮成功的 IP，剔除失败和超阈值的候选，取两轮均值最低的稳定 IP。DNS 时间不计入延迟。净开销是节点均值减直连均值，可能为负。基准失败时仍测节点，净开销不显示。纯 TCP 与 TLS 的握手步骤不同，净开销仅供参考。
- 启用 TLS 的入口在 TCP 连接后发起真实 TLS 握手，优先使用指定 SNI，否则用节点域名。IP 字面量没有域名 SNI。始终验证证书和主机名，原配置允许跳过验证也不会降低检测要求。自签证书、缺失根证书和不匹配的名称都可能导致 TLS 失败。明文 SS 等只测 TCP。**HY2、TUIC 等 UDP/QUIC 入口未测，不计入可用数。**
- 不验证代理认证、出口 IP、带宽、WebSocket 升级、gRPC 服务或 REALITY 专用握手。检测只发起连接，不向节点提交代理凭据。失败按节点计数，包括 DNS 失败、连接拒绝、超时、TLS 失败、抖动过大等；多 IP 全部失败时显示最后一个失败原因。解析失败按行另计。
- 网络检测中按一次 **Ctrl+C** 保存已完成结果。强制结束 App、系统杀进程或输入阶段退出无法保证生成报告。系统 DNS 调用无法强制打断，检测等待有超时，正在执行的系统解析可能稍晚才结束。

## 查看与导出

- 总数是去重、过滤后的入口数加解析失败行数。已剔除包含连接失败、抖动过大和解析失败，未测单列。流量来自订阅的 `Subscription-Userinfo` 响应头，按总量减上传及下载计算。到期时间用设备本地时间显示，缺失字段标为未知。
- 默认勾选全部可用节点。地区内可按均值、名称或协议排序。延迟低于 200 ms 为绿色，200 至不足 500 ms 为黄色，其他为红色。按平均延迟加两轮差值从小到大推荐前 5 个。点开行查看原名、主机、端口、TLS、两轮结果和错误原因，也可单独复制。
- 搜索和切换筛选会保留勾选，底栏提示隐藏的已选数。要仅导出当前结果，先点「仅选当前可用」。**复制可用订阅**把勾选项编码为 UTF-8 Base64 分享链接集合，供支持该格式的 Loon 版本导入。**复制失败名单**独立复制全部可复测失败 URI，忽略筛选与勾选。
- 「导出勾选项」生成可复制文本或文件，支持 Base64、节点原文、Loon 单节点列表、Clash YAML 的 `proxies` 列表（使用 YAML 兼容的 JSON 行内对象）及 sing-box 的 `outbounds`。后两种是配置片段，需合入现有配置。VLESS 等请用支持对应协议的 mihomo 内核。
- 可用节点会改用最佳 IP，保留原 SNI 和适用的 Host，名称加延迟及检测日期。固定 IP 可能随网络或 CDN 调度变化而失效。建议保留来源，换网络后重测。跨客户端转换以常用 TCP、WS、gRPC 为主，部分插件、指纹、扩展或专有参数不能无损映射。页面会提示已识别的不支持项并跳过，特殊配置优先选原文或 Base64，再在目标客户端核对。
- 所有交互由本地 JavaScript 完成。页面不会自动读取剪贴板。点「检查剪贴板中的订阅链接」后，若系统授权，会提示回终端填入，页面本身不发起新检测。iOS 可能限制剪贴板或下载，自动复制失败时长按文本框全选复制。

## 本地测试

在项目目录运行下列两条命令。自测用自造数据和模拟延迟，不访问网络，不读取个人订阅。

```sh
python3 entrycheck.py --version
python3 entrycheck.py --self-test
```

预期显示 `EntryCheck 1.0.0` 和 `Ran 16 tests`、`OK`。覆盖协议解析、Base64、名称过滤、去重、流量头、IP 优选、超时、抖动、缓存、取消、导出与报告转义。

也可用以下离线样例验证命令行和报告。运行后粘贴下面三条样例和结束符，脚本不会向这些保留域名发起连接。

```sh
python3 entrycheck.py --paste --baseline off --data-dir ~/Documents/EntryCheckDemo --no-open
```

```text
hy2://demo@one.test:443#HK
hy2://demo@one.test:443#JP
tuic://00000000-0000-4000-8000-000000000001:demo@two.test:443#SG
.
```

预期去重 1、可用 0、未测 2。在 a-Shell 运行 `internalbrowser ~/Documents/EntryCheckDemo/report.html` 检查分组与空选择状态。

## 格式与运行环境参考

- [a-Shell 与快捷指令](https://github.com/holzschu/a-shell) · [siboot 的 a-Shell 启动方式](https://github.com/FrizzleM/siboot/blob/main/ashell/README.md) · [jsDelivr](https://www.jsdelivr.com/)
- [Loon 节点配置](https://nsloon.app/docs/Node/) · [Loon 示例字段](https://github.com/Loon0x00/LoonExampleConfig/blob/master/Nodes/ExampleNodes.list)
- [Sub-Store 格式](https://sub-store-org.github.io/doc/reference/formats) · [订阅转换](https://sub-store-org.github.io/doc/subscription/conversion) · [SIP002](https://shadowsocks.org/doc/sip002.html)
- [sing-box Outbound](https://sing-box.sagernet.org/en/docs/configuration/outbound/) · [mihomo 代理协议](https://wiki.metacubex.one/config/proxies/) · [Clash Meta 配置](https://clashx.tech/en/clash-meta-config-tutorial)
