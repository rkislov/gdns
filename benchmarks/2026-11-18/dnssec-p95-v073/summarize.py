# Copyright 2026 Кислов Роман Сергеевич
# SPDX-License-Identifier: Apache-2.0
import json,pathlib,statistics
root=pathlib.Path(__file__).resolve().parent
summary={}
for name in ['session-a','direct-a','direct-b','workers-a','workers-b']:
 p=root/name/'raw.json'
 if not p.exists():continue
 rows=json.loads(p.read_text());group={}
 for impl in ['bind','baseline-bin','candidate']:
  rr=[r for r in rows if r['impl']==impl]
  group[impl]={'trials':len(rr),'p95_ms':statistics.median(r['p95_ms'] for r in rr),'p95_range_ms':[min(r['p95_ms'] for r in rr),max(r['p95_ms'] for r in rr)],'qps':statistics.median(r['qps'] for r in rr),'sent':sum(r['sent'] for r in rr),'losses':sum(r['errors']+r['timeouts'] for r in rr),'unique_p95_ms':statistics.median(r['unique_name_p95_ms'] for r in rr),'repeated_p95_ms':statistics.median(r['repeated_name_p95_ms'] for r in rr),'all_dnssec_checks_pass':all(r['valid_ad_probe'] and r['bogus_servfail_probe'] for r in rr)}
 c,b,base=group['candidate'],group['bind'],group['baseline-bin']
 group['checks']={'full_trials':all(g['trials']==5 for g in [c,b,base]),'twenty_percent_lower_than_bind':c['p95_ms']<=.8*b['p95_ms'],'lower_than_v073':c['p95_ms']<base['p95_ms'],'loss_not_worse':c['losses']<=min(b['losses'],base['losses']),'comparable_qps':min(g['qps'] for g in [c,b,base])>=4950}
 group['accepted']=all(group['checks'].values());summary[name]=group
(root/'comparison.json').write_text(json.dumps(summary,indent=2)+'\n')
print(root/'comparison.json')
