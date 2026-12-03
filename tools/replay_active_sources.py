"""Scope active dataset candidates with exact active rule expressions; preserves historic decoders."""
from pathlib import Path
import importlib.util,csv,json,subprocess,tempfile,collections,yaml
ROOT=Path(__file__).resolve().parents[1];P=ROOT/'datasets/raw/phase18'
spec=importlib.util.spec_from_file_location('decoder',ROOT/'datasets/raw/phase11/feasibility/compare_candidates.py');cc=importlib.util.module_from_spec(spec);spec.loader.exec_module(cc)
manifest={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/source_manifest.csv'))};reg={r['rule_ref']:r for r in csv.DictReader(open(ROOT/'rules/registry.csv'))};expr={}
for ref,m in manifest.items():expr[ref]=subprocess.run([str(ROOT/'datasets/raw/work/venv/Scripts/sigma.exe'),'convert','-t','golang_expr','--without-pipeline',str(ROOT/m['local_path'])],capture_output=True,text=True,check=True).stdout.strip()
paths=['datasets/raw/phase2/atomic-T1070.005-4.evtx','datasets/raw/phase2/echo-T1070.005-4.xml.gz','datasets/raw/phase2/echo-T1562.004-2.xml.gz','datasets/raw/phase3/rdp-settings.evtx']
# Actual inventory is authoritative; exclude nonexistent guessed filenames.
inv={r['local_path']:r for r in csv.DictReader(open(ROOT/'DATASET_INVENTORY.csv',encoding='utf-8-sig'))};paths=[x for x in paths if x in inv]
# Include previously acquired native R09 sources with unambiguous original paths.
paths+= [r for r in inv if ('casper' in r.lower() or 'rdp_settings' in r.lower()) and (ROOT/r).is_file() and r.endswith(('.evtx','.log'))][:2]
out=[]
with tempfile.TemporaryDirectory(dir=P) as td:
 for rel in paths:
  p=ROOT/rel;assert cc.s.v.hash_file(p)==inv[rel]['raw_sha256'];evs=list(cc.s.xml_records(p)) if rel.endswith('.gz') else list(cc.source_events(p,'evtx' if rel.endswith('.evtx') else 'xml',td));rs={}
  for ref in reg:
   batch=[e for e in evs if e[0]==cc.s.v.provider and str(e[1])==reg[ref]['sysmon_event_id']];idx=cc.s.v.match(ref,batch,expr,td);rs[ref]={'event_scope':len(batch),'exact_matches':len(idx),'match_locators':[str(batch[i][3]) for i in idx]}
  out.append({'artifact':rel,'source_sha256':inv[rel]['raw_sha256'],'parent':inv[rel]['parent_capture_id'],'rules':rs});print(rel,[(r,v['exact_matches']) for r,v in rs.items() if v['exact_matches']],flush=True)
(P/'active-targeted-screen.json').write_text(json.dumps({'purpose':'Fresh active-portfolio verification on existing public sources focused on R05/R08/R09; repeated existing matches not novel observations','artifacts':out},indent=2)+'\n')
