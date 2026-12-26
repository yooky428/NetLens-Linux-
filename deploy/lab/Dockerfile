# NetLens 隔离实验工具镜像：仅包含 Python 标准库、tcpdump 与 iproute2（tc）。
# 不安装项目依赖；客户端通过只读挂载 /opt/netlens/src 运行 python -m netlens diagnose。
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        iproute2 \
        libcap2-bin \
        tcpdump \
    && rm -rf /var/lib/apt/lists/* \
    && setcap cap_net_raw,cap_net_admin+ep /usr/bin/tcpdump \
    && setcap cap_net_admin+ep "$(command -v tc)"

WORKDIR /lab
