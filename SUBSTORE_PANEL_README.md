# 节点工具箱

`substore_panel.py` 是一个纯 Python 标准库单文件面板，适合在 a-Shell mini 临时启动。页面只监听本机回环地址，关闭终端进程后服务结束。面板首页有两个入口。

- **后端服务**。自行添加多个地址，打开后读取 `/api/subs` 和 `/api/collections`，展示名称与条目数。每个条目可复制 `download/{name}?target=Loon` 下载地址，也可测后端根路径的状态码和耗时。
- **粘贴检测**。粘贴条目、整份编码内容或订阅链接。程序复用 EntryCheck v2.4.1 的常见 URI 解析、DNS、TCP+TLS 双轮测量和抖动判断，结果按延迟升序显示，可复制或导出可用列表。

## 快捷指令

把文件放进 a-Shell 可访问的目录，在快捷指令中添加 **Put File**，再添加 **Execute Command**，命令各占一行即可。

```sh
python3 substore_panel.py --ashell --panel
python3 substore_panel.py --self-test
```

第二行会启动本地假后端，输出 `自测通过 5/5 项`。它只使用拼接构造的样本字符串、`example.com` 和占位账号，不读取本机配置，也不会向外发送内容。

## 配置与页面操作

首次执行面板会在脚本同目录生成 `substore_panel.json`，初始内容为一个空的 `backends` 数组。首页的「编辑地址」可逐行保存 `http://` 或 `https://` 后端地址，地址不会写入代码。页面打开时会自动测每个后端并显示绿点、红点和耗时。

进入后端后可刷新条目列表。点击「筛选并回传」会逐条拉取内容，解析、去重、做 TCP+TLS 双轮测量，按延迟保留稳定可用条目，再以原名加 `-筛选版` 写回 `/api/subs`。写回请求带 `replace: true`，原条目不改动，再次运行会覆盖同名筛选版。后端若需要支持自动回传，应接受下列一次写入请求。

```text
POST /api/subs
Content-Type: application/json
{"name":"原名-筛选版","content":"...","source_name":"原名","kind":"sub","replace":true}
```

返回值可以是任意 JSON。读取接口可返回数组，也可用 `subs`、`subscriptions`、`collections`、`items` 或 `data` 包一层。条目对象支持 `name`、`content`、`nodes`、`url`、`count` 等字段。没有内容字段时，面板会读取 `/download/{name}?target=Loon`。

## 运行参数

```sh
python3 substore_panel.py --panel --timeout 4 --jitter 150 --workers 20
python3 substore_panel.py --ashell --panel --no-open
```

`--timeout` 是每轮 TCP/TLS 超时秒数，范围 0.1–60。`--jitter` 是两轮允许的最大延迟差，单位为毫秒。`--workers` 是并发测量数，范围 1–60。程序不做定时任务，也不常驻后台。a-Shell 中会先用 `ctypes` 调 Objective-C runtime 尝试创建无导航栏 WKWebView，设备接口不可用时回退 `internalbrowser`。

## 自测与注意

运行自测后请把输出一并汇报。示例内容仅用于本地解析验证，实际地址由使用者在页面填写。检测结果只代表当前网络环境，导出内容可能含条目信息，请在自己的设备上保存和使用。程序不会自动上传任何额外文件，也不会自动重试失败请求。
