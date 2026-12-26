# 终端结果记录说明

本次交付环境为无可用终端截图工具的环境（`gnome-screenshot`、`scrot`、`import`、`grim`、`flameshot` 均不存在）。虽然存在 X/Wayland 会话变量，但抓取整个桌面会包含无关的宿主机窗口内容，不符合本项目的隐私约束，因此**没有生成或伪造任何截图**。

作为可核验的替代：

- 实验仪表盘截图保存在 [`../images/dashboard.png`](../images/dashboard.png)（1440×1980 PNG），由 `scripts/generate_dashboard.py` 调用 Firefox headless 对离线页面 `dashboard/index.html` 截图生成；它只包含隔离实验网络的数据；
- 本目录的 `terminal-transcript.txt` 是最终验证阶段实际执行的 `pytest`、`ruff check .`、`python -m netlens --help`、合成样例报告与受控实验摘要的终端文本记录（已去除本机用户目录路径）。

真实复现方式：

```bash
python -m pytest
ruff check .
python -m netlens --help
./scripts/run_experiments.sh
```

完整实验记录见 [../experiments.md](../experiments.md)。
