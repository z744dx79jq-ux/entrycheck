# EntryCheck 工作总结与复现指南

> **基线为 v2.4.1。** 运行只需要 [entrycheck.py](entrycheck.py) 和 Python 3.9+ 标准库。安装与日常操作见 [README.md](README.md)。本文解释各版为什么这样改、哪些行为需要保持，以及怎样用合成数据验证实现。

| 阅读目的 | 对应章节 |
| --- | --- |
| 先运行，再验证 | [1 从干净目录复现](#start) · [9 离线实验与回归验收](#verify) · [10 交付校验与后续维护](#handoff) |
| 接手或重建项目 | [2 版本沿革](#versions) · [3 单文件架构与重建顺序](#architecture) |
| 理解检测流程 | [4 混合输入与协议解析](#sources) · [5 两轮测量与缓存](#measure) · [6 报告与导出](#report) |
| 维护移动端 | [7 本机面板与 iOS](#panel) · [8 出口检测与隐私](#exit) |

<a id="start"></a>

## 1. 从干净目录复现

把主程序、README 和本文放进同一目录。在 Mac 或其他有 Python 3.9+ 的桌面环境打开终端，进入该目录。无需安装依赖、配置订阅或启动 Loon。下文的多行命令适用于桌面端的 zsh 或 bash。iPhone 只需要第 7 章的单行启动命令。

```sh
python3 --version
python3 -B entrycheck.py --version
python3 -B entrycheck.py --self-test
```

预期为 `EntryCheck 2.4.1`、`Ran 58 tests` 和 `OK`。`-B` 避免留下字节码缓存。自测在读取日常设置之前执行，使用临时目录和模拟响应。运行中出现取消、回退等提示属于测试情景，以最后的汇总和进程退出码为准。

**先生成一份可点按的离线报告。** 下列命令新建独立目录，动态拼接三行未测节点和一行坏数据。关闭直连基准，输入中也没有可测入口和订阅，因此不会向样本主机发请求。请在同一个终端保留 `demo` 变量，后面仍会用到它。

```sh
demo="$(mktemp -d)"
python3 -B - <<'PY' > "$demo/input.txt"
host, user, port = "example.com", "user1", "1080"
for scheme, label in [("hy2", "HK"), ("anytls", "JP"), ("hy2", "HK-copy")]:
    print("".join((scheme, "://", user, "@", host, ":", port, "#", label)))
print("坏行")
PY
python3 -B entrycheck.py --file "$demo/input.txt" --data-dir "$demo" --baseline off --no-open
printf '报告位置 %s/report.html\n' "$demo"
```

用浏览器打开打印出的 `report.html`。同一 HY2 换名后仍是重复节点。报告应显示 **识别 3 行、未识别 1 行、去重 1、总数 3、未测 2、可用 0、已剔除 1**。列表只有两行，初始均未选中。点「仅选当前未测」，选「节点原文」后点「导出勾选项」，应得到两行。不要把导出的 URI 发到日志或聊天中。

<a id="versions"></a>

## 2. 从 v1 到 v2.4.1 的七次迭代

以下依据当时的需求、验收记录和当前实现整理。工作区没有 Git 历史或各版源码快照，表中的旧版数字是当时记录的内置自测数。本文以重现当前行为和各阶段的关键决策为目标，无法逐字节还原旧版。

| 版本 | 当时要解决的问题 | 采用的做法与保留的能力 | 自测 |
| --- | --- | --- | ---: |
| v1.0.0 | iOS 切到外部浏览器后，a-Shell 进程可能被挂起 | 检测全部在前台终端进行。结束后生成自包含 HTML，筛选、勾选和五种导出可脱离 Python 使用 | 16 |
| v2.0.0 | 在终端粘贴长文本、记参数和建目录容易出错 | 先用手机最小页面验证前台轮询数字持续递增，再引入本机面板。复用命令行检测流程，仍写静态报告 | 24 |
| v2.1.0 | 输入、参数、进度和报告在小屏上层次不清 | 改用浅色卡片、自绘 SVG、分组设置、整宽主按钮与安全区留白。保留检测算法、命令行参数和导出行为 | 24 |
| v2.2.0 | 内置浏览器导航栏占空间，启动与退出可能误操作其他窗口 | 优先使用全屏 WKWebView。页面初始化后才确认成功，失败回到同一服务的内置浏览器。增加横滑、键盘避让和双指退出 | 36 |
| v2.3.0 | 测完入口后还需切换应用、判断当前出口 | 在交互报告加入 Loon、Sub-Store、IP 纯净度和媒体检测。结果单独保存在内存中，不改变入口排名及静态报告 | 50 |
| v2.4.0 | 混合粘贴时漏识别协议、误下载 HTTPS 节点，未测项无法批量保留 | 逐行区分订阅和节点，补代理握手及协议别名，分开统计识别、未识别与未测，开放未测勾选导出 | 55 |
| v2.4.1 | 测出口必须先出报告，部分设备无法展开筛选选项 | 首页独立检测出口，保留直连基准。报告页直接展开协议选项，一键切换延迟升降序 | 58 |

**决定架构的两次验证。** v1 的前提是前台检测期间不能依赖另一个应用持续访问本机服务。v2 的手机探针证明浏览器和 Python 同处 a-Shell 前台时，页面能持续读到变化的计数。这才有了实时面板。v2.2 又把“创建了视图”和“用户已能操作页面”分开，通过实际初始化响应确认可用，解决了启动成功却看不到页面的问题。

<a id="architecture"></a>

## 3. 单文件架构与重建顺序

保留一个 Python 文件，是为了让快捷指令只需搬运和校验一个文件。HTML、CSS、JavaScript、SVG 和离线测试都内嵌。扩展时按下列职责定位代码，用函数名查找比固定行号可靠。

```text
main → arguments
  ├─ --self-test → self_test（提前返回，不加载日常数据）
  └─ configure
       ├─ 命令行 → run_job
       └─ --panel → serve_panel → Panel.start → Panel.run → run_job

run_job
  ├─ get_sources → collect
  ├─ run_checks → measure → 按输入下标写回结果
  └─ make_report
       ├─ render → report.html → start(d)
       └─ Panel.report → result → start(d)

首页出口检测 → Panel.report_action → ExitRun
报告页应用入口 → Panel.report_action → Loon / Sub-Store
```

### 按依赖关系重建

| 顺序 | 先实现的部分 | 进入下一步前的检查 |
| --- | --- | --- |
| 1 | `subscription_lines`、`parse_node`、`node_key`、`collect` | 改名不改变去重结果，坏行不打断相邻节点 |
| 2 | `split_input`、`get_sources`、`safe_url`、`traffic_info` | 替换下载器后，只有符合条件的去重订阅被调用，输入原文仍在本地 |
| 3 | `Resolver`、`measure`、`run_checks`、`valid_cache` | 用固定延迟验证两轮优选、取消、缓存和批次，暂时无需真实连接 |
| 4 | `export_node`、`make_report`、`render`、`atomic_write`、`run_job` | 命令行独立生成报告。结束进程后搜索、勾选和导出仍可用 |
| 5 | `Panel`、`serve_panel`、`panel_page` 和前端事件 | 同一份结果在面板与静态页上显示相同计数，旧任务无法覆盖新任务 |
| 6 | `_MainUI`、`_present_panel`、`_fallback_panel`、`ExitRun` | 先验证回退与退出，再验证出口检测和数据隔离。最后同步 README 和校验值 |

### 关键数据与磁盘边界

- `parse_node` 返回字典。`proto/host/port` 标识入口，`proxy/tls/sni/network/alpn` 决定检测路径，`name` 用于过滤与地区推断，`raw/params` 供导出和复测。身份字段只在需要的解析和导出逻辑中使用。
- `collect` 返回 `(nodes, stats)`。`run_checks` 返回 `(results, baseline, interrupted)`。`results[i]` 始终对应 `nodes[i]`，即使先完成的是后面的节点。`None` 表示尚未完成，生成报告时转成 `skip`。
- `make_report` 产生 `rows/stats/reasons/baseline/subscriptions/warnings` 等字段。面板通过 `result` 读取，独立报告把同一对象写入 HTML。入口报告不携带实时出口结果。

默认目录为 `~/Documents/EntryCheck`，可用 `--data-dir` 隔离。运行时产生的四个文件均留在本机。

| 文件 | 何时写、包含什么 | 维护注意 |
| --- | --- | --- |
| `settings.json` | 保存参数、明确选择保存的订阅和单独保存的 Sub-Store 地址 | 链接明文存储。`--forget` 只移除常用订阅，Sub-Store 在自己的设置里清空 |
| `cache.json` | 保存连接参数摘要对应的成功或失败结果、时间与测量值 | 默认 300 秒。换网络、修改代理连接目标或排查异常时用 `--cache 0` |
| `待复活.txt` | 常规检测写失败节点原文，复测移除恢复项 | 复测被取消时保留尚未完成的旧项。解析异常不能清空整份旧名单 |
| `report.html` | 最近一次生成的静态报告和导出数据 | 可能含凭据。空闲退出后仍可用，勿公开、提交或转发 |

写文件时，`atomic_write` 在目标目录创建临时文件，完整关闭后用 `os.replace` 替换目标，最后清理临时项。这能防止单个文件写到一半，四个文件仍分别更新。诊断中断时要逐个检查。

<a id="sources"></a>

## 4. 混合输入、协议解析与误拉取修复

### 先决定一行能否离开本机

曾有一次实机反馈，约 190 行混合输入只识别 83 个节点，出现 49 条拉取失败。原实现按协议前缀分流，HTTPS 节点与订阅共享前缀。补上常见账号和参数判断后，离线回归又发现网页转义和 Base64 账号仍可能绕过分类。下文用合成数据复现同类问题，未使用当时的输入。

1. `split_input` 清理行首 BOM、首尾空白及协议冒号前的转义。遇空行、注释或明文 URI 时收束此前的 Base64 块。多份折行的 Base64 之间留空行。
2. `is_subscription` 只接受符合规则的 HTTPS 地址。带账号、片段名、节点参数，或者只有显式端口而无有效路径和查询的地址，交给节点解析。HTTP 行落在本地。无法解析的节点计入 `invalid`。
3. `get_sources` 对面板粘贴、命令行显式地址和恢复的常用链接复用这一分类。`--file` 与复测名单按内容读取。订阅去重后逐个获取，`safe_url` 在下载及重定向时再次检查。单份文件、下载和面板输入各有 8 MiB 限制。
4. 下载响应、文件和原文都由 `subscription_lines` 展开。仅当整份没有明文协议标记时尝试 Base64，兼容 URL-safe、换行和省略补位。订阅响应中的节点文本不再递归拉取。

**两个容易漏掉的细节。** 网页里的 `&amp;` 会把 `sni` 变成意外的参数名。标准 Base64 身份段里的斜线也可能使 URL 解析器把后续账号分隔符放到路径里。以下是 v2.4.0 的两段源码节选，需放回原函数上下文阅读。

```python
# _node_query
if "=" not in query and "%3d" in query.lower():
    query = unquote(query, errors="strict")
if "@" in query.partition("=")[0]:
    raise ValueError("账号分隔符位置有误")
return query.replace("&amp;", "&")
```

```python
# is_subscription
if "@" in parts.path.rstrip("/").rpartition("/")[2]:
    return False
```

普通参数先切分再分别解码，才能保留值中的 `%26` 和 `%3D`。仅检查末段还能保留中间路径含版本标记的正常下载地址。分类使用启发式规则。匿名 HTTPS 代理若完全没有节点标记，建议提供显式端口或节点名。真正的订阅若携带与节点同名的参数，可改用已取得的原文或文件。

### 解析成功后再做名称过滤与去重

`parse_node` 先分离协议和名称。普通 URI 由 `_uri_fields` 拆出身份段、地址和查询，`_proxy_login` 处理代理账号或其 Base64 形式。VMess 的 Base64 JSON 只接受扁平对象。SS 兼容 SIP002 和旧格式。解析中用 `_node_host` 规范化主机，并检查端口、UUID、必填字段、控制字符和重复参数。

| 输入类别 | 内部处理 |
| --- | --- |
| VLESS、VMess、Trojan、SS | 保留传输、安全设置、插件及未知扩展，允许按能力转换 |
| SOCKS、SOCKS5H、SOCKS5 | 统一为 `socks5`。解析账号供导出使用 |
| HTTP、HTTPS | 明确启用 TLS 的 HTTP 归入 HTTPS。HTTPS 不因附加参数降级 |
| Hysteria、Hysteria2、HY2、TUIC、AnyTLS | Hysteria2 归入 `hy2`。保留名称和参数，进入未测分支 |

`collect` 在解析成功后立即增加 `recognized`，再只对名称执行正则过滤。`node_key` 去掉名称、原始编码等展示差异，把未消费的扩展参数也纳入规范化字典，键排序后计算摘要。这样同一入口改名只留第一条，身份或连接设置不同的节点仍能分别保留。地区图标来自名称推断，不向外部地理服务发送主机。

<a id="measure"></a>

## 5. 两轮测量、缓存与取消

### 判定入口状态

默认每批 100 个待测入口，并发 30，超时 4 秒，抖动阈值 150 ms。`Resolver` 最多使用 6 个解析线程，IP 字面量直接返回。由于系统 DNS 调用可能一直阻塞，主任务只等待有截止时间的回复队列。DNS 等待、加载根证书不计入连接耗时。一个节点有多个 IP 时，总耗时可能远大于单次超时。

| 条件 | 执行路径与成功条件 |
| --- | --- |
| Hysteria、HY2、TUIC、AnyTLS，或未支持的 UDP、QUIC、KCP、mKCP、仅 HTTP/3 的 TLS | `untested` 在解析地址前拦截，直接写 `skip`，不参与优选 |
| 普通入口 | `connect_ms` 先 TCP，开启 TLS 时在剩余时间内握手。采用指定 SNI 或原主机，始终验证证书 |
| HTTP 或 HTTPS 代理 | `proxy_connect_ms` 建立 TCP 或 TLS 后发送不带认证头的 CONNECT，响应须为 2xx。407 记为需要认证 |
| SOCKS5 代理 | 协商无认证方法并请求连接目标，两个阶段均成功才保留 |
| 直连基准 | 标记 `proxy=False`，进行直连 TLS 测量。基准失败仍测其他入口，不计算净开销 |

**踩坑。** 直连基准的协议字段也写成了 HTTPS。只按协议名分派会把直连测量误送到代理流程。`_measure_probe` 用单独的 `proxy` 标记分派，并保留自测注入函数的优先级。代理要求认证时可能被记录为失败，程序不会发送保存的账号密码来验证它。

```python
# _measure_probe 的函数体
if probe is not connect_ms:
    return probe(ip, n["port"], tls_context, sni, timeout)
if n.get("proxy"):
    return proxy_connect_ms(n, ip, tls_context, timeout, connect_target)
return connect_ms(ip, n["port"], tls_context, sni, timeout)
```

`measure` 先把每个 IP 测一遍，只复测第一次成功的 IP。两轮差值**大于**阈值才淘汰，等于阈值保留。候选按均值最小、差值最小依次比较。所有候选失败时取最后一个原因，每个节点只计一次失败。

| 同一节点的模拟地址 | 第一轮 | 第二轮 | 结论 |
| --- | ---: | ---: | --- |
| A | 55 ms | 45 ms | 均值 50 ms，差值 10 ms |
| B | 10 ms | 20 ms | 均值 15 ms，差值 10 ms，入选 |

基准均值若为 18 ms，则 B 的净开销为 −3 ms。不同目标与握手步骤会产生差异，保留负数。**同一节点选 IP** 用上述两级比较，**多个可用节点排推荐** 则按 `ms + delta` 升序取前五。两项都不能证明实际带宽、账号有效性或出口地区。

### 并发及中断

1. `run_checks` 先预填未测和有效缓存，再给剩余下标分批。工作线程从 `work` 取下标，把 `(下标, 结果)` 放入 `finished`。主任务更新计数、时间戳和缓存，前一批收齐后再提交下一批。
2. 缓存键包含 `VERSION`、超时、抖动阈值和节点摘要。`valid_cache` 还检查有效期、状态与测量字段。缓存不区分当前 Wi-Fi、蜂窝网络或基准目标。`--retry` 绕过缓存，`--cache 0` 清空并停用本轮缓存。
3. 终端 Ctrl+C 和面板取消都可中止测量。`run_checks` 收取已完成结果，保留未完成位置。`retry_text` 的关键条件如下。常规检测只写失败项，复测时额外保留尚未完成的旧项。

```python
# retry_text
return "".join(n["raw"] + "\n" for n, r in zip(nodes, results)
               if (r and r["status"] == "fail") or (retry and r is None))
```

订阅拉取阶段取消时，面板保留输入和上次报告。测量阶段取消可生成部分报告。操作系统强制终止进程时不保证写完。命令行完成且有报告行返回 0，无报告行返回 1，测量中断返回 130。

<a id="report"></a>

## 6. 报告统计、排序与五种导出

### 用一组数核对每个口径

| 指标 | 数据来源 | 第 1 章样例 |
| --- | --- | ---: |
| 识别 | `stats.recognized`，过滤、去重前成功解析的行 | 3 |
| 未识别 | `stats.invalid`，解析失败的行 | 1 |
| 列表行数 | 识别 − 过滤 − 去重 | 2 |
| 已剔除 | `fail` 节点数 + 未识别 | 1 |
| 未测 | `skip`，包含取消后尚未完成的入口 | 2 |
| 总数 | 列表行数 + 未识别，也等于可用 + 已剔除 + 未测 | 3 |

订阅地址、下载失败、空行和注释不算节点行，Base64 按解码后的内容统计。进度条使用 `done - skipped` 与 `total - skipped`，含缓存命中。报告总数还包括未测和无效行，因此可能大于进度条总数。订阅流量由 `traffic_info` 读取响应头，总量减上传和下载，缺字段显示未知。

### 让两种页面复用同一份结果

`make_report` 将原始节点和结果配对。`ok` 行的 `out` 使用最佳 IP，名称附加均值及日期。`skip` 行调用 `export_node(n, None, name)`，保留规范化协议前缀后的原始地址、名称和参数。`fail` 行保留 `raw` 与原因，可单独复制或进入失败名单。未识别行只有计数。

`render` 把序列化后的数据放进 `application/json` 脚本块。包含尖括号的名称可能提前闭合脚本，所以先转义，再由前端用 `textContent` 写入。下面是当前实现的核心两行。

```python
data = json.dumps(report, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
return HTML.replace("@@DATA@@", data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026"))
```

`HTML` 提供共用列表，`start(d)` 每轮重置状态。`panel_page` 在模板占位处插入表单、联网权限、出口工具和移动端逻辑。单独生成的静态文件只保留本地脚本和样式，无回环地址、面板表单或实时出口请求。

### 勾选集合与可用集合

早期 `make_report` 只给 `ok` 生成导出数据，前端导出时再次过滤为 `ok`。只放开复选框会导致选中了却导不出，或访问缺失的 `out`。v2.4 同时修改报告数据、复选框、底栏计数、按钮禁用条件和最终取数。下面摘录了 `start` 和导出事件中的关键表达式。

```javascript
const selected = new Set(ok), expanded = new Set();
const selectedOK = () => ok.filter(r=>selected.has(r));
// 复制可用订阅只看 selectedOK()。导出勾选项按原始列表顺序取全部已选行。
const fmt = $("format").value, result = formatRows(rows.filter(r=>selected.has(r)),fmt);
```

v2.4.1 用 `showProtocols` 展开页内选项，避免依赖系统选择器弹窗。`start(d)` 按本次报告的协议去重生成选项，每次切换都调用 `draw`。默认全表延迟升序，点击切换到降序。比较时先分离没有延迟的项，避免反转排序后把失败、未测排到最前面。勾选「按地区分组」可恢复分组显示，每组内保持所选方向。

默认仅选可用。搜索、排序和「只看可用」不清掉隐藏选择。「仅选当前可用」和「仅选当前未测」会替换整个选择集合。「复制失败名单」独立取全部失败项。检查导出前先看底栏中的隐藏数。

| 格式 | 实现 | 应验证的结果 |
| --- | --- | --- |
| 节点原文 | `_uri` 或未测项的 `raw` | 可用项固定优选 IP，按需补 SNI、Host 或 authority。未测项不伪造 IP 和延迟 |
| Base64 | `formatRows` 用换行合并原文，`TextEncoder` 转 UTF-8 后编码 | 解码后与同时选中的节点原文一致，包括中文名称 |
| Loon | `_loon` | 逐行生成客户端记录，无法安全引用的字段要明确跳过 |
| Clash YAML | `_outbound` 的 Clash 分支 | `proxies` 下使用兼容 YAML 的 JSON 行内对象 |
| sing-box | `_outbound` 的 sing-box 分支 | 输出含 `outbounds` 数组的 JSON 片段 |

Hysteria、HY2、AnyTLS、TUIC 在 v2.4.0 中支持原文和 Base64。后三种转换不支持时，`out.errors` 提供原因，`formatRows` 统计跳过数。若全被跳过，关闭旧输出，提示生成 0 项。自动复制受系统限制时，提供可选中文本和文件保存入口。

<a id="panel"></a>

## 7. 本机面板与 iOS 生命周期

### 服务、前端与任务状态

`serve_panel` 用 `ThreadingHTTPServer` 绑定 `127.0.0.1` 的随机端口，路径每次新生成。只接受匹配的路径和 Host，若有 Origin 也须匹配。GET 取页面，POST 在同一路径提交 JSON。关闭请求日志，响应禁止缓存和传递来源。先启动服务线程再打开页面，避免双方互相等待。

| 操作 | 行为与验证点 |
| --- | --- |
| `init` | 返回版本、参数、状态和是否存有常用链接。链接正文要另点「填入常用」读取 |
| `start` | 校验来源、开关、数值和冲突任务，增加 `job`，重建取消事件，清空本轮旧结果，工作线程执行 `run_job` |
| `status`、`cancel`、`result` | 带当前 `job` 检查任务身份。约 350 ms 轮询一次，取消只设置事件，完成后取完整报告 |
| `saved`、`forget` | 用户主动读取或删除常用订阅。清除前在页面内确认 |
| `close` | 结束服务，撤下视图并收尾工作线程。无入口或出口任务运行时，空闲 15 分钟也会退出 |

状态沿 `idle → running → done / error` 变化。`Panel` 用可重入锁保护状态与快照。旧页面带上旧 `job` 请求结果会收到刷新提示。连接中断时优先重新连接，全部订阅失败且无其他输入时保留上次静态报告。

### 快捷指令与全屏回退

在 iPhone「文件」中选主文件，用快捷指令的 **Put File** 放进 a-Shell mini 或 a-Shell，再用同一应用的 **Execute Command**，选择「打开应用程序执行 / In App」。只填写这一行。

```sh
python3 entrycheck.py --ashell --panel
```

| 现象 | 原因与处理 |
| --- | --- |
| 点快捷指令没反应，或新命令迟迟不运行 | 后台命令拿不到前台输入，旧面板也可能占住终端。启用前台执行，先结束旧服务 |
| 下载失败、参数失效或出现同名文件夹 | a-Shell mini 下曾遇到 `&&` 只执行前段、智能标点替换短横线、下载命令异常。关闭智能标点，使用单行启动和 Python 下载器。同名文件夹先检查内容并改名 |
| 全屏空白却提示已启动 | `_MainUI` 用 ctypes 在主线程调用核对过签名的系统方法。`_present_panel` 最多等待约 8 秒，每 250 ms 检查视图。只有全屏 `init` 响应写完且视图仍附着才报成功 |
| 启动时主动退出却又弹出浏览器 | 视图已移除或服务关闭优先结束。仅初始化异常或超时等失败走 `_fallback_panel`，复用原端口和路径 |
| 内置浏览器误隐藏其他窗口的返回栏 | 等它自己的 `init`，隐藏及恢复前都核对前台窗口、可见页面和完整网址。部分修改失败立即回滚，归属不明时保留原生导航 |

`PANEL_MOBILE` 用 `visualViewport` 处理键盘和旋转。只在空白处响应明确横滑，编辑、导出或检测期间不切换。全屏可双指长按约 1.5 秒退出。回退模式先结束服务，再点终端图标。自建 WKWebView 缺少系统确认弹窗代理时，使用页内确认框。桌面版不加载这些移动端手势。

<a id="exit"></a>

## 8. 出口检测与隐私隔离

入口结果只说明当前网络下的连接和握手情况。出口工具读的是用户主动切换后，各公开站点看到的当前出口。勾选列表只影响导出。离线复现用 `self_test` 里的合成页面与模拟返回，无需真正访问这些站点。

**只测出口时**，开启 Loon、选好节点，在首页直接选择纯净度或媒体检测并确认。也可关 Loon 测入口，完成后在报告中请求打开 Loon，选好节点再返回面板首页。程序不能替用户核实实际分流。入口与出口检测互斥，返回入口流程会提醒关 Loon。

首页可在尚无报告时使用 `exit-start` 和 `exit-status`，仍须校验任务编号、模式和启动确认。应用跳转继续要求本轮报告。刷新后 `init` 只用 `hasExits` 告知前端有出口记录，再单独取快照，避免重新请求公开站点。

- `Panel.report_action` 处理应用跳转和出口任务。Loon 仅请求固定操作，失败提示手动打开。Sub-Store 地址由用户在本机设置，可修改或清空。打开时不附带节点、订阅或面板地址。
- `ExitRun.batch` 为每站设置 8 秒截止时间，站点在独立线程运行。结果携带完成时间，过期结果不能覆盖超时。面板重新取 `exit-status` 只读内存快照。
- 纯净度先并行读取 IPFinal、IPPure、cdnping、ping123 回显的地址，再优先选 IPFinal 的有效地址供 CheckMyIP、Net.Coffee、CleanIP 查询。各站若走不同出口则分别编号。保留各站分数方向，不求平均。缺有效地址时跳过指定地址查询。
- 媒体站点并行读取公开页面。`media_record` 依据片目、地区、订阅方案或可操作的公开入口等证据判定。只得到 HTTP 状态码、验证页或证据不足时标失败。识别到的信号不能保证特定账号能登录或播放。
- `public_page` 只向预设站点发请求，重定向限定同主机 HTTPS。站点能看到请求来源，指定地址查询会收到待查 IP。遮掩只作用于界面。重测入口或关服务后清除出口结果，静态报告、失败名单、缓存与导出都不应出现这些结果。

<a id="verify"></a>

## 9. 离线实验与回归验收

以下实验从项目根目录运行。样本通过拼接构造，只用 `example.com` 和占位身份。模拟测量使用文档专用地址作为返回值，既不解析域名也不连接这些地址。代码块中的导入均来自标准库和当前主程序。前文标注函数名的源码节选用于查阅，不能当作独立脚本运行。

### 实验 A · 证明误拉取发生在分类阶段

模拟 25 行网页转义参数和 24 行带斜线的 Base64 账号段。对照组只看 HTTPS 前缀，按字符串去重后会有 50 个候选。实际调用 `get_sources` 时用 `patch` 接管下载器，只检查传入的参数和次数，绝不发出请求。

```sh
python3 -B - <<'PY'
from unittest.mock import patch
import entrycheck as ec

host, user, port = "example.com", "user1", "1080"
address = ":".join((host, port))
prefix = "".join(("https", "://"))
feed = "".join((prefix, host, "/feed?token=demo"))
rows = ["".join((prefix, address, "?tag=", str(i), "&amp;security=tls&amp;sni=", host))
        for i in range(25)]
for i in range(24):
    identity = ec._b64(":".join((user, "xx?" + str(i))))
    assert "/" in identity
    rows.append("".join((prefix, identity, "@", address)))
rows.extend([feed, feed])
assert len({r for r in rows if r.startswith(prefix)}) == 50
args = ec.arguments(["--panel"])
ec.configure(args, {})
reply = "".join(("hy2", "://", user, "@", address, "#JP"))
with patch.object(ec, "fetch", return_value=(reply, {})) as download:
    texts, info, warnings, saved = ec.get_sources(args, [], "\n".join(rows))
    assert download.call_count == 1 and download.call_args.args[0] == feed
assert not warnings and saved == [feed] and len(info) == 1
nodes, stats = ec.collect(texts, None)
assert len(nodes) == stats["recognized"] == 50 and stats["invalid"] == 0
print("通过，49 行代理均留在本机，1 次模拟下载")
PY
```

这里的 50 行来自 49 个代理和模拟订阅返回的 1 个节点。内置 `test_mixed_paste_downloads` 还加入其他协议、另一份 Base64 和坏行，并检查「保存常用」。完整用例预期识别 56 行、未识别 1 行、未测 4 个。`test_node_markers_never_download` 单独验证只有节点标记时下载次数为 0。

### 实验 B · 两轮优选和三种结果共存

沿用第 1 章的 `demo` 目录。用本地函数替换 DNS 解析和单次测量，使用第 5 章的模拟时间。再加入一个未测项和一个失败项，生成单独的 `mixed.html`。若换过终端，请先重新执行第 1 章的样本生成步骤。

```sh
python3 -B - "${demo:?请先执行第 1 章}" <<'PY'
import sys, threading
from pathlib import Path
from types import SimpleNamespace
import entrycheck as ec

host, user, port = "example.com", "user1", "1080"
def sample(proto, label):
    return "".join((proto, "://", user, "@", host, ":", port, "#", label))

raw = [sample("trojan", "HK"), sample("hy2", "东京"), sample("http", "SG")]
nodes, stats = ec.collect(raw, None)
assert len(nodes) == 3
addresses = ["192.0.2.10", "2001:db8::1"]
resolver = SimpleNamespace(resolve=lambda *_: addresses)
times = iter([55, 10, 45, 20])
def probe(*args):
    return next(times), ""

best = ec.measure(nodes[0], resolver, 1, 80, lambda _: True,
                  threading.Event(), probe=probe)
assert (best["ip"], best["ms"], best["delta"]) == (addresses[1], 15, 10)
results = [best, ec._skipped(nodes[1]), ec._failed("超时")]
report = ec.make_report(nodes, results, stats, {"ms": 18}, [], [], False)
ok, skip, fail = report["rows"]
assert ok["net"] == -3 and ok["rank"] == 1
assert skip["out"]["raw"] == raw[1] and "out" not in fail
assert ec.retry_text(nodes, results, False).splitlines() == [raw[2]]
file = Path(sys.argv[1]) / "mixed.html"
file.write_text(ec.render(report), encoding="utf-8")
print("通过，模拟报告位置", file)
PY
```

打开 `mixed.html`，先确认可用、未测、已剔除各 1，总数 3。按下表从上到下验证。切换导出格式前可点「收起」。

| 操作 | 可观察的结果 |
| --- | --- |
| 查看初始选择，勾上 HY2 | 默认只选可用。勾选后底栏显示可用 1、未测 1，失败行始终禁选 |
| 开启「只看可用」 | 隐藏 1 个已选项。复制可用订阅只含可用 1 项，导出勾选项的原文或 Base64 含 2 项 |
| 保持选择，逐个导出 Loon、Clash YAML、sing-box | 各生成 1 项、跳过 1 项并说明原因 |
| 取消「只看可用」，点「仅选当前未测」 | 复制可用订阅禁用，原文可导出 1 项。转换为 Loon 时生成 0 项并显示跳过 1 项，无旧输出 |
| 清空勾选 | 导出按钮禁用。复制失败名单仍仅含失败的 1 项 |

### 实验 C · 503 个任务与第二轮缓存

在内存中构造互不重复的占位身份，替换 `measure`，保留真实队列、分批逻辑、进度回调和缓存检查。第二遍故意让任何新测量报错，确保测试能发现缓存漏用。

```sh
python3 -B - <<'PY'
from unittest.mock import patch
import entrycheck as ec

host, user, port = "example.com", "user1", "1080"
rows = ["".join(("trojan", "://", user, "-", str(i), "@", host, ":", port))
        for i in range(503)]
nodes, stats = ec.collect(rows, None)
assert len(nodes) == 503
args = ec.arguments(["--baseline", "off", "--workers", "4"])
ec.configure(args, {})
cache, stages = {}, []
def progress(**state):
    stages.append(state["stage"])
def fake_measure(*args, **kwargs):
    return dict(status="ok", reason="", ip="192.0.2.10", ms=15, delta=2, samples=[14, 16])

with patch.object(ec, "measure", side_effect=fake_measure) as probe:
    results, _, cancelled = ec.run_checks(nodes, args, cache, progress)
    assert not cancelled and probe.call_count == 503 and len(cache) == 503
    assert set(stages) == {f"批次 {i}/6" for i in range(1, 7)}
with patch.object(ec, "measure", side_effect=AssertionError("意外重测")) as probe:
    again, _, cancelled = ec.run_checks(nodes, args, cache, progress)
    assert not cancelled and probe.call_count == 0 and len(again) == 503
    assert all(r["cached"] for r in again)
print("通过，第一遍 6 批，第二遍 503 项全部命中缓存")
PY
```

### 面板与设备验收

桌面端另开一个临时数据目录。下面的命令会启动本机服务并打开浏览器，需手动结束。仅粘贴第 1 章生成的 `input.txt`，确认关闭直连基准。`mixed.html` 里的结果由模拟器生成，请勿把其中节点拿去做实际联网检测。

```sh
python3 -B entrycheck.py --panel --data-dir "${demo:?请先执行第 1 章}/panel" --baseline off
```

1. 面板第一次打开时确认显示版本和就绪状态。粘贴样本并开始，核对第 1 章数字。返回面板应保留输入，重新查看本次报告仍能导出。
2. 点「结束服务」，再打开 `$demo/panel/report.html`，应能单独使用，且没有出口工具。没有待复活内容时，复测应给出明确提示。
3. 手机按第 7 章启动，使用同一组离线样本。检查键盘、旋转、横滑、勾选、双指退出及回退后能否回到终端。若服务未结束，先关旧面板再启动新命令。
4. 外部应用和站点解析用内置模拟用例验证。真实出口检查会产生对外请求，不属于离线复现步骤。

### 失败时先看哪组自测

`self_test` 在函数内部定义 `Offline` 测试类。用 `--self-test` 跑完整套件，再根据失败名称定位。下面列出代表用例。

| 症状 | 先看测试 |
| --- | --- |
| 混合粘贴误拉取、折行或账号解码异常 | `test_mixed_input`、`test_mixed_paste_downloads`、`test_node_markers_never_download`、`test_proxy_query_and_aliases` |
| 多 IP 排序、抖动、缓存、失败归类异常 | `test_multi_ip`、`test_jitter`、`test_cache`、`test_failures` |
| 取消后旧名单丢失、未测不可导出、名称破坏页面 | `test_cancelled_retry`、`test_unmeasured_report_exports`、`test_report_cancelled_and_failed`、`test_report` |
| 订阅失败覆盖旧报告、进度不一致或静态页依赖服务 | `test_panel_failed_fetch`、`test_panel_progress`、`test_panel_report_offline` |
| 启动误报、窗口切换或导航栏恢复异常 | `test_fullscreen_detached_during_startup`、`test_browser_scope`、`test_browser_rollback`、`test_browser_switch_between_writes` |
| 出口分流、超时、验证页误判、设置串入导出 | `test_exit_routing`、`test_exit_timeout`、`test_media_evidence`、`test_store_local`、`test_exit_panel` |
| 首页独立测出口、直连基准或筛选控件缺失 | `test_home_exit_without_report`、`test_home_tools_layout`、`test_report_controls` |

<a id="handoff"></a>

## 10. 交付校验与后续维护

### 对照当前基线

| 文件 | v2.4.1 记录 | 用途 |
| --- | ---: | --- |
| [entrycheck.py](entrycheck.py) | 228,823 字节 | 唯一运行文件，含界面和自测 |
| [README.md](README.md) | 28,305 字节 | 安装、操作、协议表、参数、启动器 |
| [WORKLOG.md](WORKLOG.md) | 本文 | 版本决策、代码索引、复现实验与验收方法 |

本版主程序 SHA-256 为 `20b74912f76820e5a529503d52520d92a3f2037656e87992b9c21c2395566df2`。在根目录执行以下检查，只读本地文件，不运行下载器。

```sh
python3 -B - <<'PY'
from pathlib import Path
import hashlib, re
import entrycheck as ec

source = Path("entrycheck.py").read_bytes()
readme = Path("README.md").read_text(encoding="utf-8")
digest = hashlib.sha256(source).hexdigest()
tag = re.search(r'^tag = "([^"]+)"$', readme, re.M).group(1)
expected = re.search(r'^expected = "([0-9a-f]{64})"$', readme, re.M).group(1)
assert tag == "v" + ec.VERSION and digest == expected
print(tag, len(source), digest)
PY
```

README 的自动更新方案依赖对应版本标签可用。启动器下载后先验大小、摘要和语法，再写同目录临时文件，复核落盘摘要后原子替换，最后通过 `runpy` 启动。复验失败路径时，把 `urlopen` 替换为返回本地字节的 `BytesIO`，将 `Path.home` 指向临时目录并模拟 `runpy.run_path`。原文件应通过，多加一个换行的副本应被拒绝，已安装文件保持原样，启动函数不被调用。

### 下一个版本的交接清单

- [ ] 新协议依次核对别名、节点特征、解析字段、去重、可测性、导出和错误提示。先写一条能复现故障的离线用例，再改实现。
- [ ] 变更报告字段时，同时验证面板与独立报告，覆盖无有效节点、只有未测、只有失败、混合状态、隐藏勾选及取消。
- [ ] 新站点先用脱敏的 SVG、JSON 或 HTML 验证成功、无信号、超时及验证页。保持入口与出口结果隔离。
- [ ] 跑全量自测和本章校验。主文件定稿后更新版本、README 标签、摘要、测试数与本工作记录，重新核对文件大小。
- [ ] 分开记录离线测试、桌面浏览器和手机实测范围。只交付源码与文档，排除报告、名单、缓存、设置和个人样本。

**已知验证边界。** 历史 iPhone 15 Plus 探针验证过前台通信和全屏交互，v2.2 的回退另做过原生接口模拟和 Mac WebKit 测试。v2.4.1 的 58 项内置自测与离线 Chrome 交互检查分别执行。后者覆盖首页直接测出口、恢复结果、跨地区延迟排序、组合筛选、隐藏勾选和新报告重置。当前完整版本仍需 iPhone 真机复测。离线样本不能保证外部站点今天的返回格式、特定网络下的连通性或各客户端实际导入效果。
