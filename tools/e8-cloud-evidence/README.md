# E8 Cloud Evidence | 双云合规证据汇总

Apache-2.0 · Python 3.10+ · 核心程序仅用标准库

## 框架口径

ASD 是澳大利亚信号局。本项目将“ASD Essentials”理解为 ASD 发布的 Essential Eight。前者在这里是简称，未被当作独立标准。八项策略说明应采取哪些措施，成熟度模型进一步规定各等级的实施要求。模型包含 ML0 至 ML3。单条云策略的符合状态无法证明整项策略达标，更不能直接计算组织成熟度。

[逐项对照表](comparison.csv) 中的云规则为项目建议映射，未获 ASD 认证。E1 至 E4 重点依赖终端或应用管理证据。E5 的 IAM 检查只覆盖部分授权情形，E6 的补丁基线不能证明所有系统按期更新，E7 的根用户结果不代表全员，E8 的备份覆盖不能证明可成功恢复。

## 离线试用

```bash
python3 e8.py --demo
python3 -m unittest -v
```

打开 reports/report.html，或将 reports/report.json 交给内部报表工具。每次运行会覆盖同目录的同名文件。可用 --out 指定独立目录。

## 接入已授权的环境

1. 在目标环境预先启用对应的 AWS Config 规则或 Azure Policy 分配并等待评估完成。程序读取现有汇总状态，不触发重新评估或变更资源。
2. 安装所选平台的 AWS CLI v2 或 Azure CLI，使用已登录的只读身份。AWS 需要 config:DescribeComplianceByConfigRule，Azure 需要订阅范围的 Microsoft.PolicyInsights/policyStates/queryResults/action 及必要读取权限。
3. 复制 config.json 为 local.json。只用单云时删除另一平台整个字段。AWS 使用当前 CLI 身份，确认账号，调整 region 和实际部署的规则名称（区分名称与托管规则标识）。Azure 填入 subscription 的订阅 UUID，并核对 E8 示例定义 ID 与实际分配。可在 definitions 中按表格补充 E5、E6 等完整定义 ID。每个平台每项限一条规则。不要在文件中存放凭据。
4. 运行以下命令。多账号、多区域或多订阅请分别配置和保存结果。报告包含订阅或规则信息，请限制访问。

```bash
python3 e8.py --live local.json --out reports/live
```

可选用开源 Ansible 编排。安装 ansible-core 后在项目根目录执行。默认模拟，传入 config 切换到云端，均写入 reports/。可由现有定时任务调用。

```bash
ansible-playbook playbook.yml
ansible-playbook playbook.yml -e config=local.json
```

## 结果解释

按平台和策略计数。任一返回状态明确不符合时显示“存在偏差”。非空且全部符合时显示“证据符合”。空集、豁免或其他未决状态显示“证据不足”（明确偏差优先）。未映射项显示“待人工复核”。命令失败、超时等显示“采集失败”，保留其余结果并返回 2。正常生成报告返回 0，即使存在偏差。Azure 按定义合并不同分配的状态，采用 CLI 默认时间窗口。此版本不统计资源数量、不验证证据新鲜度。复核时应回到平台核对分配范围、排除项、评估时间和终端证据。

## 参考

本次未能在线核对 ASD 最新版本。正式评估前请按适用版本复核映射。示例规则和云端调用尚未经过真实租户测试。

- [ASD Essential Eight](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight)
- [Essential Eight Maturity Model](https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight/essential-eight-maturity-model)
- [AWS Config CLI](https://docs.aws.amazon.com/cli/latest/reference/configservice/describe-compliance-by-config-rule.html)
- [Azure Policy CLI](https://learn.microsoft.com/cli/azure/policy/state#az-policy-state-list)
