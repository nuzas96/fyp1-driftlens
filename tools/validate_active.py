"""Validate active immutable Sigma imports and fixed recorded/official DEV; no telemetry generation."""
from pathlib import Path
import csv,json,hashlib,sys,tempfile,subprocess,importlib.util,yaml,zipfile
ROOT=Path(__file__).resolve().parents[1];P=ROOT/'datasets/raw/phase18'
spec=importlib.util.spec_from_file_location('legacy_candidate_decoder',ROOT/'datasets/raw/phase11/feasibility/compare_candidates.py');cc=importlib.util.module_from_spec(spec);spec.loader.exec_module(cc)
registry={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/registry.csv'))};manifest={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/source_manifest.csv'))};fixed=json.load(open(P/'dev-fixtures.json'))
with zipfile.ZipFile(ROOT/'datasets/raw/phase15/screen/sigma-pinned.zip') as z:
 prefix=z.namelist()[0];source={r:z.read(prefix+m['upstream_path']) for r,m in manifest.items()}
expr={};audit={}
for ref,m in manifest.items():
 body=(ROOT/m['local_path']).read_bytes();canon=body.replace(b'\r\n',b'\n');up=source[ref]
 assert body==up and hashlib.sha256(up).hexdigest()==m['sha256']
 assert hashlib.sha1(b'blob '+str(len(up)).encode()+b'\0'+up).hexdigest()==m['git_blob_sha']
 assert yaml.safe_load(body)['id']==m['sigma_uuid']==registry[ref]['sigma_uuid']
 expr[ref]=subprocess.run([str(ROOT/'datasets/raw/work/venv/Scripts/sigma.exe'),'convert','-t','golang_expr','--without-pipeline',str(ROOT/m['local_path'])],capture_output=True,text=True,check=True).stdout.strip()
 audit[ref]={'uuid':m['sigma_uuid'],'source_bytes_verified':True,'source_sha256':m['sha256']}
with tempfile.TemporaryDirectory(dir=P) as td:
 for ref in registry:
  if ref in fixed:
   f=fixed[ref];path=ROOT/f['source'];assert cc.s.v.hash_file(path)==f['source_sha256'];typ='evtx' if path.suffix=='.evtx' else 'json'
   anchors={(str(x['record']),x['utc'],x['event_sha256']) for x in f['records']};events=[]
   for e in cc.source_events(path,typ,td):
    if (str(e[3]),e[4],cc.s.v.event_token(e)) in anchors:events.append(e)
   assert len(events)==len(anchors);expected=f['expected_match_count'];kind='RECORDED_DEV';sha=f['source_sha256']
  else:
   info=yaml.safe_load((ROOT/'datasets/raw/sigmahq'/ref/'info.yml').read_text());sample=info['regression_tests_info'][0];path=ROOT/'datasets/raw/sigmahq'/ref/Path(sample['path']).name;events=list(cc.s.v.from_evtx(path));expected=sample['match_count'];kind='OFFICIAL_DEV';sha=cc.s.v.hash_file(path)
  assert all(e[0]==cc.s.v.provider and str(e[1])==registry[ref]['sysmon_event_id'] for e in events)
  fields={'R07':'CommandLine','R10':'PipeName'}
  if ref in fields:assert all(isinstance(e[-1].get(fields[ref]),str) and e[-1][fields[ref]] for e in events)
  hits=cc.s.v.match(ref,events,expr,td);assert len(hits)==expected,(ref,len(hits),expected)
  audit[ref].update(kind=kind,fixture_source=str(path.relative_to(ROOT)).replace('\\','/'),fixture_source_sha256=sha,event_count=len(events),expected_matches=expected,actual_matches=len(hits),provider_scoped=True,fixture_pass=True)
(P/'active-dev-results.json').write_text(json.dumps(audit,indent=2)+'\n');print('PASS',len(audit),'rules',sum(x['actual_matches'] for x in audit.values()),'expected matches')
