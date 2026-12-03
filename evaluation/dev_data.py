"""Recorded DEV loader shared by Phase19 experiments. Contains no held-out access."""
from pathlib import Path
import importlib.util,csv,json,yaml,hashlib,tempfile
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('ccdev',ROOT/'datasets/raw/phase11/feasibility/compare_candidates.py');cc=importlib.util.module_from_spec(spec);spec.loader.exec_module(cc)
MANIFEST={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/source_manifest.csv'))}
REGISTRY={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/registry.csv'))}
GROUPS={**cc.s.v.field_groups,'R07':[('CommandLine',)],'R10':[('PipeName',)]}
def load():
 result={};fixed=json.load(open(ROOT/'datasets/raw/phase18/dev-fixtures.json'));verified=json.load(open(ROOT/'datasets/raw/phase18/active-dev-results.json'))
 for ref,m in MANIFEST.items():assert cc.s.v.hash_file(ROOT/m['local_path'])==m['sha256']
 with tempfile.TemporaryDirectory() as td:
  for ref in REGISTRY:
   if ref in fixed:
    f=fixed[ref];path=ROOT/f['source'];assert cc.s.v.hash_file(path)==f['source_sha256'];anchors={(str(x['record']),x['utc'],x['event_sha256']) for x in f['records']};evs=[e for e in cc.source_events(path,'evtx' if path.suffix=='.evtx' else 'json',td) if (str(e[3]),e[4],cc.s.v.event_token(e)) in anchors];assert len(evs)==len(anchors)
   else:
    info=yaml.safe_load((ROOT/'datasets/raw/sigmahq'/ref/'info.yml').read_text());s=info['regression_tests_info'][0];path=ROOT/'datasets/raw/sigmahq'/ref/Path(s['path']).name;assert cc.s.v.hash_file(path)==verified[ref]['fixture_source_sha256'];evs=list(cc.s.v.from_evtx(path))
   assert all(e[0]==cc.s.v.provider and str(e[1])==REGISTRY[ref]['sysmon_event_id'] for e in evs)
   result[ref]=evs
 return result
