# 快捷指令搭建 · EntryCheck

目标：一键拉取最新版、校验哈希、进 a-Shell 检测、打开静态报告。不占侧载名额。

## 准备

- iPhone 装好带 Python 的 a-Shell。
- 关闭智能标点，避免引号被改坏：设置 → 通用 → 键盘 → 关闭「智能标点」。
- 启动脚本在仓库 README「在『快捷指令』里搭建」一节的代码块中，仓库、版本标签和 SHA-256 已填好，整段复制即可：
  https://github.com/z744dx79jq-ux/entrycheck

拉取走 jsDelivr 镜像，不用 raw.githubusercontent.com（国内经常不通）。哈希校验保证文件没被改，校验不过就停止，不运行坏文件。

## 搭建步骤

1. 打开「快捷指令」，新建快捷指令，命名「检测入口」。
2. 添加「显示提醒」，内容：先关闭 Loon，再点确定。
3. 添加「文本」，粘贴启动脚本整段。
4. 添加「设定名称」，把上一步文本命名为 `entrycheck-start.txt`。
5. 添加 a-Shell 的 **Put File**：文件选上一步结果，允许覆盖。
6. 添加 a-Shell 的 **Execute Command**：命令只填 `python3 entrycheck-start.txt`；点「显示更多」，「打开 App 执行命令」设为是，「出错时继续」关闭。

## 使用

1. 手动关闭 Loon。
2. 运行快捷指令，保持 a-Shell 在前台，不要锁屏或切出。
3. 首次没有保存的订阅时，按提示粘贴订阅链接或节点原文，每行一个，最后单独一行输入 `.` 回车开始。
4. 检测结束自动打开静态报告，之后手动开回 Loon。

## 常见问题

- 更新失败：检查网络和可用空间；失败时不会运行旧版本，手动开回 Loon。
- 报告没自动打开：在 a-Shell 运行 `internalbrowser ~/Documents/EntryCheck/report.html`。
- 想保存常用订阅：先在 a-Shell 运行 `python3 ~/Documents/bin/entrycheck.py --ashell --paste --remember` 粘贴一次，之后快捷指令直接用。链接含令牌，明文保存在本机。
- 升级版本：同步更换启动脚本里的版本标签和 SHA-256，不要从未验证的下载响应里取哈希。

## 边界

TCP+TLS 通的是节点入口，不等于代理本身可用；结果只代表当前网络环境。HY2、TUIC 等 UDP/QUIC 节点未测，不计入可用数。报告和导出含节点凭据，不要转发。
