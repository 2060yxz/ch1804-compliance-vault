# 骑手招聘平台 · 任务 5/5：数据安全与合规模块

可运行的合规底座，不是方案文档：克隆下来一条命令起服务，另一条命令跑完全部验收用例。

对齐「共用接口契约 v1」的保险箱端点，Python 3.12+ / FastAPI：

```
POST /api/v1/vault/tokenize    {type, value}          -> {token}
POST /api/v1/vault/detokenize  {token, reason}         -> {type, value}   （需权限，写审计）
```

错误体按契约 v1 统一为 `{code, message}`（不是 FastAPI 默认的 `{detail}`），例如
`403 {"code":403,"message":"reason required"}`。

被 tokenize 的真实值只以密文存在本模块，业务库拿到的 `name_token` / `phone_token` 是密文引用，直查表看不到明文。

## 一条命令启动

```bash
python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
uvicorn app.api:app --port 8080
# 打开 http://127.0.0.1:8080/docs   （OpenAPI 即 http://127.0.0.1:8080/openapi.json）
```

容器形态（作者本机无 Docker，**未实测**，只作交付期 CI 用）：

```bash
docker compose up --build     # http://127.0.0.1:8080/docs
```

## 一条命令验收

```bash
./scripts/verify.sh
# 生成 240 条合成样本 -> 打印依赖清单与 pip-audit -> pytest -> 审计链自检
```

本机实测（2026-12-16，Python 3.13.5，fastapi 0.168.1 / cryptography 51.0.1）：

```
10 passed
pip-audit: No known vulnerabilities found
audit_verify -> OK
```

## 模块

```
app/crypto.py    KMS 适配层（文件实现，可换 Vault）+ AES-256-GCM 字段加密 + 哈希链审计
app/masking.py   脱敏库：手机/身份证/银行卡/地址/中文姓名 -> 〔类型_序号〕，受控回填
app/policy.py    RBAC（角色 + 城市/站点范围）、保留期清理、撤回即删、同意与权利请求
app/db.py        SQLite 表结构（候选人只存 token）
app/api.py       REST 接口，自动出 OpenAPI
samples/         240 条合成脱敏样本（460 个标注 span，含空格/连字符号码、地址混写、外文姓名）
docs/            OWASP Top 10 自测、依赖扫描原始输出
scripts/verify.sh 一条命令验收
```

## 验收标准逐条对应

| AC | 实现位置 | 用例 |
|---|---|---|
| 1 tokenize/detokenize 可用；库里无明文；轮换后旧数据可解 | `app/crypto.py` | `test_ac1_*` |
| 2 ≥200 条样本；手机/身份证召回 100%，姓名/地址 ≥95%，写明误报率 | `app/masking.py`、`samples/` | `test_ac2_*`（本机召回 100%，误报 0.00%） |
| 3 detokenize 无权限/无理由被拒，两种情况写审计 | `app/api.py` | `test_ac3_*`、`test_ac8_*` |
| 4 篡改审计任一行可定位 | `app/crypto.py:audit_verify` | `test_ac4_*` |
| 5 到期清理 + 撤回即删 + 未成年人 24h | `app/policy.py` | `test_ac5_*` |
| 6 越权访问被拒，每个角色有用例 | `app/policy.py:check` | `test_ac6_*`（9 组角色） |
| 7 依赖扫描与 OWASP 自测随仓库 | `docs/` | `test_ac7_*` |
| 8 单元测试一条命令全绿 | `scripts/verify.sh` | 全量 |

## 明确不含 / 边界

- 不含等保测评与第三方渗透（发单方另行安排），不含业务功能（任务 1–4）。
- **告警阈值**（单人短时间大量查看/导出）本版只落审计日志，规则与告警通道在 M1 交付。
- **认证**：本仓库的 `X-Role` / `X-Cities` 头仅用于联调与用例；生产由企业端网关注入，不接受客户端自报。
- **国密 SM4**：`Vault` 与 `KMS` 之间只有一个加解密边界，替换 SM4-GCM 不影响上层；本版默认 AES-256-GCM。
- 全部数据为合成样本，无任何真实个人信息。
