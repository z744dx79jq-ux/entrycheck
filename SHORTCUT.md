# 快捷指令搭建 · EntryCheck

目标：一键拉取、校验哈希、进 a-Shell 检测、打开静态报告。不占侧载名额。a-Shell mini 可用（有 Python）。

## 准备

- iPhone 装好 a-Shell 或 a-Shell mini。
- 关闭智能标点，避免引号和 `--` 被改坏：设置 → 通用 → 键盘 → 关闭「智能标点」。
- 拉取走 jsDelivr 镜像，不用 raw.githubusercontent.com（国内经常不通）。哈希校验保证文件没被改，校验不过就停止。

## 搭建步骤

1. 打开「快捷指令」，新建快捷指令，命名「检测入口」。
2. 添加「显示提醒」，内容：先关闭 Loon。
3. 添加 a-Shell mini 的「执行指令」。
4. 点开动作参数，「是否打开应用程序执行命令？」选「是」。不选的话在后台跑，粘贴模式没法输入。
5. 「Shell 命令」粘贴下面两行。不要用 `&&` 连接，a-Shell mini 不执行 `&&` 后面的部分。

```sh
python3 -c "import urllib.request,pathlib,hashlib;data=urllib.request.urlopen('https://cdn.jsdelivr.net/gh/z744dx79jq-ux/entrycheck@v1.0.0/entrycheck.py',timeout=30).read();assert hashlib.sha256(data).hexdigest()=='bedb5816a800ae84ffc3b8c48efaa044bfd2a3477ed8583169d319f32996e98d';pathlib.Path.home().joinpath('Documents/bin').mkdir(parents=True,exist_ok=True);pathlib.Path.home().joinpath('Documents/bin/entrycheck.py').write_bytes(data);print('已校验',len(data))"
python3 ~/Documents/bin/entrycheck.py --ashell --paste
```

## 使用

1. 手动关闭 Loon。
2. 运行快捷指令，保持 a-Shell 在前台，不要锁屏或切出。
3. 粘贴订阅链接或节点原文，每行一个，最后单独一行输入 `.` 回车开始。
4. 检测结束自动打开静态报告，之后手动开回 Loon。

## 常见问题

- 显示完成但没反应：「是否打开应用程序执行命令？」没选「是」，在后台跑完了。
- 报告没自动打开：在 a-Shell 运行 `internalbrowser ~/Documents/EntryCheck/report.html`。
- 想保存常用订阅：先在 a-Shell 运行 `python3 ~/Documents/bin/entrycheck.py --ashell --paste --remember` 粘贴一次，之后把快捷指令第二行去掉 `--paste`。链接含令牌，明文保存在本机。
- 升级版本：同步更换命令里的版本标签和 SHA-256。

## 边界

TCP+TLS 通的是节点入口，不等于代理本身可用；结果只代表当前网络环境。HY2、TUIC 等 UDP/QUIC 节点未测，不计入可用数。报告和导出含节点凭据，不要转发。
