# 2026 MoonBit 黑客松 · 项目申报书

| 项目名称 | TraceVeil — 可验证的 HAR 网络轨迹隐私清洗工具 |
| --- | --- |
| 参赛者 | kobe108 |
| 开源仓库 | https://github.com/kobe108/-traceveil （公开，Apache-2.0，CI 绿） |
| 交付版本 | GitHub main / tag `v0.10.1`；`moon package` 生成可校验的 `kobe108-traceveil-0.10.1.zip` |
| 语言与依赖 | MoonBit；核心库使用官方 `moonbitlang/x` 的 crypto 与 fs；无远程服务依赖 |
| 规模 | Native 26 项测试通过；10 个脱敏规则类别、1 份回执、1 份 SARIF 审查文档 |

## 一、目标与场景

**目标**：把浏览器 HAR 网络轨迹从“含 Token、Cookie、密码和个人数据的原始文件”转换为可审计、可验证、仍可排障的分享材料。

**场景**：前端与后端联调、缺陷复现、支持工单、PR/Issue 证据、CI 隐私门禁，以及向 AI 辅助工具提供最小必要上下文；不绑定具体业务或网络产品。

## 二、对复审问题的直接回应

**不是通用文本替换。** TraceVeil 按 HAR 1.2 结构遍历 headers、cookies、queryString、URL、postData、content 与 serverIPAddress，字段语义决定处理策略。

**不是匿名化承诺。** 指纹只保证同值在跨运行中产生同一标记，便于排障与回归；工具明确声明自己是确定性、best-effort 脱敏，不宣称形式化匿名。

**是完整的发布前工作流。** 覆盖审计、页面/请求最小化、稳定脱敏、`drop` 幂等复检、SHA-256 回执、轨迹回归和 SARIF 审查，不是只删除几个测试关键词。

**覆盖可机器验证。** 敏感值不会进入报告或 SARIF；回执可核对输入/输出摘要；SARIF 使用标准 schema、稳定规则 ID 与 `traceveil/v1` 指纹。

## 三、技术路线

```text
HAR JSON -> semantic traversal -> selection -> rule classification
         -> stable markers -> automatic verify -> report/receipt/SARIF
```

| 阶段 | 实现与依据 | 精度声明 |
| --- | --- | --- |
| 解析与遍历 | 校验 HAR 对象、log/entries 结构，递归访问请求、响应、Cookie、查询参数和 JSON Body | 对支持的 HAR 1.2 子集精确 |
| 规则分类 | Authorization、Cookie、API Key、查询凭据、邮箱、IPv4、服务器标识与配置化组织规则 | 分类和 allowlist 可测试 |
| 稳定脱敏 | 同值使用 SHA-256 前 8 位生成稳定标记；普通标记与 `[REDACTED:body]` 均保持幂等 | 跨构建可复现 |
| 验证与回执 | `verify` 重新扫描；`redact` 写文件前自动复检；回执记录输入/输出 SHA-256 与策略 | 可机器核验 |
| SARIF 审查 | 将类别和严重级别映射到 10 条规则、位置、修复建议和稳定 partial fingerprint | 符合 SARIF 2.1.0 结构 |

**支持范围**：三种 Body 策略、JSON 规则与 allowlist、`--page`/`--entry` 选择、文本/JSON/HTML/SARIF 报告，以及 baseline/candidate HAR 行为比较。

**明确边界**：不解析任意浏览器扩展语义，不恢复被删除的数据，不证明未知私有格式一定不存在，不上传或托管真实网络轨迹；用户仍须在发布前人工复核。

## 四、交付与生态

| 能力 | 交付物 | 状态 |
| --- | --- | --- |
| 隐私审计与语义定位 | `har.mbt`、`scanner.mbt`、JSON/HTML 报告 | 已完成 |
| 稳定脱敏与策略 | CLI、可复用库 API、Body 策略、自定义规则、allowlist | 已完成 |
| 安全验证 | `verify` 文本/JSON/SARIF 输出与非零失败门禁 | 已完成 |
| 可验证回执 | `redact --receipt`、输入/输出 SHA-256、策略与发现统计 | 已完成 |
| SARIF 代码扫描接入 | `audit/verify --format sarif`、规则元数据、稳定结果指纹 | 已完成并纳入验收 |
| 生态差异 | 组合 HAR 语义、脱敏、验证、回执、回归与 SARIF，而非重复 HAR 解析器或通用文本替换包 | 已核对 |

## 五、验收

| 步骤 | 功能 |
| --- | --- |
| `moon fmt --check` + `moon check -d` | 格式一致且零警告 |
| `moon test` | 26/26 通过：文本、URL、HAR、策略、`drop` 幂等、规则、回执、HTML、比较与 SARIF |
| `moon build --release` | Native Release CLI 构建成功 |
| `scripts/acceptance.ps1` / `sh scripts/acceptance.sh` | 一键贯通格式、检查、26 项测试、构建、冒烟、CLI 版本、SARIF、`drop` 复检与打包 |
| `audit examples/sample.har --format sarif` | 1 个 run、10 条规则、12 条结果，规则引用与结果位置完整 |
| `verify sample.safe.har --format sarif` | `results` 为空且 `clean: true`，安全轨迹通过门禁 |
| `moon package` | 生成 `kobe108-traceveil-0.10.1.zip`，包内 CLI、核心文件与 SARIF 示例检查通过 |
| 确定性检查 | 同输入重复生成的标记、回执与 SARIF partial fingerprints 一致 |

**材料**：[项目说明](https://github.com/kobe108/-traceveil/blob/main/README.md)、[整改说明](https://github.com/kobe108/-traceveil/blob/main/docs/REMEDIATION.md)、[工程方案](https://github.com/kobe108/-traceveil/blob/main/docs/PROPOSAL.md)、[脱敏回执](https://github.com/kobe108/-traceveil/blob/main/examples/sample.receipt.json)、[SARIF 示例](https://github.com/kobe108/-traceveil/blob/main/examples/sample.audit.sarif) 与 CI 记录。
