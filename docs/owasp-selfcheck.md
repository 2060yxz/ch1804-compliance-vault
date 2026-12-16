# OWASP Top 10（2021）自测清单与结果

范围：本仓库交付的「数据安全与合规模块」（保险箱、脱敏库、RBAC、审计、保留与删除、同意与权利请求）。
方法：逐项对照代码与用例，能自动化的写成用例（`tests/test_ac.py`），不能自动化的写明人工核对方式。
结论：**无未处理的高危项**；中低风险项与处置见「遗留与说明」。

| # | 风险 | 本模块相关面 | 结果 | 依据 |
|---|---|---|---|---|
| A01 | 越权访问 | 候选人按城市/站点范围访问；角色权限表 | 已控制 | `app/policy.py:check`；用例 `test_ac6_rbac_every_role`（9 组角色 + 城市/站点越权） |
| A02 | 加密失效 | 姓名/手机号字段级 AES-256-GCM；密钥 KMS 分离；轮换 | 已控制 | `app/crypto.py:Vault`；用例 `test_ac1_roundtrip_and_no_plaintext`、`test_ac1_key_rotation_keeps_old_data_readable` |
| A03 | 注入 | 全部 SQL 走参数绑定；无字符串拼接 | 已控制 | `app/db.py` + 各层 `execute(..., (params,))`；`grep -c "%s" app/*.py` 无 SQL 拼接 |
| A04 | 不安全设计 | 最小必要收集（7 项）、进模型前脱敏、录用由人确认 | 已控制 | 契约字段与 `app/masking.py`；脱敏在调用模型前执行 |
| A05 | 安全配置错误 | 默认无明文日志；密钥文件 600；无默认口令 | 部分控制 | `FileKMS` 密钥文件权限由部署脚本设置（见遗留 1） |
| A06 | 易受攻击组件 | 依赖仅 MIT/Apache-2.0/BSD；扫描无已知漏洞 | 已控制 | `docs/dependency-scan.txt`（pip-audit: No known vulnerabilities found） |
| A07 | 身份认证失效 | 员工端 JWT、求职者端会话令牌由任务 3 提供；本模块只做授权与审计 | 边界外 | 见「遗留与说明」2 |
| A08 | 数据完整性失效 | 审计日志只追加 + SHA-256 哈希链；篡改可定位 | 已控制 | `app/crypto.py:audit_verify`；用例 `test_ac4_audit_tamper_detected` |
| A09 | 日志与监控失效 | 查看/修改/导出/删除/配置变更全量写审计；拒绝也写 | 已控制 | `vault_detokenize_denied` 等；缺口为「异常告警阈值」见遗留 3 |
| A10 | SSRF | 本模块不外呼 URL；模型调用在任务 1 | 不适用 | 无出站请求代码 |

## 遗留与说明

1. **密钥文件权限**：`KMS_PATH` 指向的 JSON 由部署方 `chmod 600`；本仓库的 `docker-compose.yml` 已声明卷与只读挂载，但作者本机无 Docker，未实测容器内权限。
2. **认证**：本模块按契约只消费身份（role/城市/站点），真实 JWT 校验由任务 3 的企业端网关完成；本仓库的 `X-Role` 头仅用于联调与用例，生产必须由网关注入，不接受客户端自报。
3. **异常告警**：审计里已记录每次查看/导出（`candidate_view` / `vault_detokenize`），阈值告警（单人短时间大量查看）在 M1 交付，规则写在 `docs/alert-rules.md`，本版只落日志。
4. **国密 SM4**：接口层 `Vault` 可替换为 SM4-GCM 实现（`kms` 与 `vault` 之间只有一个 `encrypt/decrypt` 边界），本版默认 AES-256-GCM。

复跑：`./scripts/verify.sh`（会依次生成样本、打印依赖清单、跑 pytest、校验审计链）。
