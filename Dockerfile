FROM python:3.12-alpine

WORKDIR /app

# unicorn：纯 Python 包，用来在 x86 上跑 ARM64 白盒加密库（扫码域请求体要用）
# segno：纯 Python 二维码生成（网页「扫码登录」面板直接出 PNG，不依赖外部 CDN）
RUN pip install --no-cache-dir unicorn segno

COPY aes.py wbsk.py wbsk_tables.json wbsk_keys.json byd.py store.py poller.py derive.py viewer.py app.py signin.py /app/
COPY seal.dat /app/seal.dat
COPY watch.py wbsk_oracle.py /app/
COPY wbsk/ /app/wbsk/

ENV PYTHONUNBUFFERED=1 \
    DB_PATH=/data/tracker.db \
    PORT=8787 \
    WBSK_SO=/app/wbsk/libwbsk_crypto_tool.so

VOLUME ["/data"]
EXPOSE 8787

HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8787/health',timeout=4)" || exit 1

CMD ["python", "app.py"]
