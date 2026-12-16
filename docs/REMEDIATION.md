# TraceVeil 初审整改说明

## 驳回问题

初审意见指出：申报书列出的 `audit/verify --format sarif` 未在报名版本中实现，命令在参数解析阶段即被拒绝。

## 原因确认

SARIF 功能已存在于本地提交 `4c8ad20`，但该提交没有推送到 GitHub。报名仓库当时仍指向 `e98eccc`（版本 `0.9.0`），其中 CLI 格式枚举只有 `text`、`json` 和 `html`，因此报名版本确实无法运行申报书所列命令。

## 整改内容

1. 将 SARIF 实现提交到公开仓库主分支，并发布可引用的 `v0.10.1` 版本。
2. `audit --format sarif` 与 `verify --format sarif` 均由真实 CLI 直接执行并输出 SARIF 2.1.0。
3. 修复 `redact --body drop` 的自动复检缺陷：`[REDACTED:body]` 现被视为幂等标记，不再被误判为残留正文。
4. 增加 SARIF 成功路径、失败路径和敏感值零残留的 CLI 冒烟验证。
5. 增加 Windows 与 Unix 一键验收脚本，并让 GitHub Actions 执行同一个脚本。
6. 验收脚本检查 CLI 版本、26 项测试、Release 构建、回执、SARIF、`drop` 策略、打包结果和包内关键文件。

## 可直接复核的命令

```bash
moon run cmd/main -- --version
# 应输出：TraceVeil 0.10.1

moon run cmd/main -- audit examples/sample.har \
  --format sarif \
  --report audit.sarif

moon run cmd/main -- redact examples/sample.har \
  --body drop \
  --out safe.har \
  --receipt receipt.json

moon run cmd/main -- verify safe.har \
  --format sarif \
  --report verification.sarif

sh scripts/acceptance.sh
```

Windows 可执行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\acceptance.ps1
```

## 对应证据

| 初审关注点 | 代码与验收证据 |
| --- | --- |
| CLI 是否真正接受 `--format sarif` | `cmd/main/main.mbt`、`scripts/smoke.ps1`、`scripts/smoke.sh` |
| 是否输出标准 SARIF 结构 | `types.mbt` 中的 `RedactionResult::sarif_json`、`traceveil_test.mbt` |
| 失败验证是否仍写出可审查 SARIF | `scripts/smoke.ps1` 中的 `unsafe.verification.sarif` 检查 |
| 原有功能是否回归 | 26 项测试、完整隐私冒烟和 `redact --body drop` 自动复检 |
| 交付包是否包含实现 | `scripts/acceptance.*` 对 `moon package` 产物进行内容检查 |
| 报名版本是否与申报一致 | 版本 `0.10.1`、Git `v0.10.1` 标签和绿色 Actions 验收记录 |

`v0.10.1` 已完成驳回整改；后续 `v0.11.0` 继续保留全部 SARIF 能力并新增 HMAC-SHA256 指纹。重新申报时请填写主分支或最新标签 `v0.11.0`，不要引用缺少 SARIF 的 `0.9.0`。
