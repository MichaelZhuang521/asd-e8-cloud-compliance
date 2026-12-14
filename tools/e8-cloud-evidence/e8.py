"""Read aggregate policy outcomes and prepare a bilingual evidence register."""
import argparse
import csv
import json
import re
import subprocess
from datetime import datetime, timezone
from html import escape
from pathlib import Path

BASE = Path(__file__).resolve().parent
with (BASE / 'comparison.csv').open(encoding='utf8') as source:
    HEAD, *CONTROLS = csv.reader(source)

OK, GAP, UNKNOWN, ERROR, MANUAL = '证据符合', '存在偏差', '证据不足', '采集失败', '待人工复核'


def query(args):
    proc = subprocess.run(args + ['--output', 'json'], capture_output=True,
                          text=True, timeout=120, check=True)
    return json.loads(proc.stdout)


def collect(cloud, cfg, rule):
    if cloud == 'aws':
        data = query(['aws', 'configservice', 'describe-compliance-by-config-rule',
                      '--region', cfg['region'], '--config-rule-names', rule,
                      '--no-cli-pager'])
        return [r['Compliance']['ComplianceType']
                for r in data['ComplianceByConfigRules'] if r['ConfigRuleName'] == rule]
    if not re.fullmatch(r'/[a-z0-9_./-]+/policyDefinitions/[a-z0-9_.-]+', rule, re.I):
        raise ValueError('Invalid policy ID')
    data = query(['az', 'policy', 'state', 'list', '--subscription', cfg['subscription'],
                  '--filter', f"PolicyDefinitionId eq '{rule}'", '--apply',
                  'groupby((ComplianceState))', '--only-show-errors'])
    return [r['complianceState'] for r in data]


def status(values):
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        return ERROR
    if any(v in ('NON_COMPLIANT', 'NonCompliant') for v in values):
        return GAP
    if values and all(v in ('COMPLIANT', 'Compliant') for v in values):
        return OK
    return UNKNOWN


def assess(config, demo=None):
    rows = []
    for code, name, goal, aws, azure, review in CONTROLS:
        for cloud, key in [('aws', 'rules'), ('azure', 'definitions')]:
            cfg = config.get(cloud)
            if cfg is None:
                continue
            rule = cfg[key].get(code)
            values, result = [], MANUAL
            if rule:
                try:
                    values = (demo[cloud][code] if demo is not None
                              else collect(cloud, cfg, rule))
                    result = status(values)
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
                    result = ERROR
            rows.append(dict(code=code, strategy=name, cloud=cloud.upper(),
                             scope=cfg.get('region') or cfg.get('subscription') or '模拟',
                             rule=rule or '—', states=values, result=result, review=review))
    return rows


def report(rows, mode, out):
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    data = dict(mode=mode, generated=now, evidence=rows)
    (out / 'report.json').write_text(json.dumps(data, ensure_ascii=False, indent=2),
                                     encoding='utf8')
    html = """<!doctype html><html lang=zh-CN><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>E8 云端证据</title>
<style>body{margin:5%;color:#17304a;font:16px/1.6 system-ui;background:#f5f8fc}
table{width:100%;border-collapse:collapse;background:white;font-size:14px}
td,th{padding:12px;text-align:left;border-bottom:1px solid #dae3ec;overflow-wrap:anywhere}
th{background:#133854;color:white}b{display:inline-block;padding:12px;background:white;
margin:4px;border-top:4px solid #07847d}small{display:block;color:#516581}
.gap{color:#ac350e;font-weight:bold}section{overflow:auto}tr{break-inside:avoid}
@media print{@page{size:landscape}body{margin:0}td,th{padding:5px}}</style>"""
    html += f'<h1>Essential Eight 云端证据评估 · {mode}</h1>{now}<p>'
    for label in (GAP, ERROR, UNKNOWN, MANUAL, OK):
        html += f'<b>{label}　{sum(r["result"] == label for r in rows)}</b>'
    html += """</p>按云平台与策略组合计数。只反映所选规则返回的状态，生成时间不代表策略执行时间。
请确认范围、证据时效与未覆盖对象。不得据此推定成熟度。
<section><table><tr><th>策略<th>平台与范围<th>证据状态<th>规则与平台返回值<th>复核事项</tr>"""
    for row in rows:
        code, name, cloud, scope, rule, states, result, review = map(
            lambda v: escape(str(v)), row.values())
        css = 'gap' if result in (GAP, ERROR) else ''
        html += (f'<tr><td>{code} · {name}<td>{cloud}<small>{scope}</small>'
                 f'<td class="{css}">{result}<td>{rule}<small>{states}</small><td>{review}</tr>')
    (out / 'report.html').write_text(html + '</table></section></html>', encoding='utf8')


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--demo', action='store_true')
    group.add_argument('--live', type=Path, metavar='CONFIG')
    parser.add_argument('--out', type=Path, default=Path('reports'))
    args = parser.parse_args()
    cfg = json.loads((args.live or BASE / 'config.json').read_text(encoding='utf8'))
    if not cfg or set(cfg) - {'azure', 'aws'}:
        parser.error('请选择 aws 或 azure')
    for cloud, settings in cfg.items():
        scope, key = ('region', 'rules') if cloud == 'aws' else ('subscription', 'definitions')
        if not args.demo and not settings.get(scope):
            parser.error(f'请填写 {scope}')
        if set(settings[key]) - {r[0] for r in CONTROLS}:
            parser.error('未知策略编号')
    demo = json.loads((BASE / 'demo.json').read_text()) if args.demo else None
    rows = assess(cfg, demo)
    report(rows, '模拟数据' if args.demo else '云端采集', args.out)
    return 2 if any(r['result'] == ERROR for r in rows) else 0


if __name__ == '__main__':
    raise SystemExit(main())
