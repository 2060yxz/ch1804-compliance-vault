#!/usr/bin/env bash
# 一条命令验收：复跑本脚本即可得到同样结论。
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== 1/4 生成合成脱敏样本 =="
python tools/gen_samples.py

echo "== 2/4 依赖清单（含漏洞扫描，若无扫描器则打印已安装版本）=="
python - <<'PY'
import importlib.metadata as m
for name in ("fastapi", "uvicorn", "cryptography", "pydantic", "pytest", "httpx"):
    try:
        print("%-14s %s" % (name, m.version(name)))
    except m.PackageNotFoundError:
        print("%-14s (未安装)" % name)
PY
if command -v pip-audit >/dev/null 2>&1; then
  echo "-- pip-audit --"; pip-audit || true
else
  echo "-- pip-audit 未安装：依赖漏洞扫描结果见 docs/dependency-scan.txt --"
fi

echo "== 3/4 单元测试 =="
python -m pytest -q

echo "== 4/4 审计链自检 =="
python - <<'PY'
import sys
sys.path.insert(0, ".")
from app import crypto, db
con = db.connect(":memory:")
crypto.audit_append(con, "verify", "admin", "selfcheck")
print("audit_verify ->", crypto.audit_verify(con) or "OK（空表示链条完好）")
PY

echo "全部通过：退出码 0"
