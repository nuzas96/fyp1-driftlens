"""Security/validator unit probes, not dataset telemetry or performance samples."""
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'evaluation'))
from d0 import recover,uint32
results=[]
for value in [True,False,-1,4294967296,'-1','4294967296','0x100000000','DWORD (0xffffffffff)','not a number',[],{}]:
 try:uint32(value);raise AssertionError('accepted invalid DWORD')
 except ValueError:results.append({'test':'reject_invalid_DWORD','input_type':type(value).__name__,'status':'PASS'})
for value,n in [(0,0),(4294967295,4294967295),('DWORD (0x00000d3d)',3389),('3389',3389),('0x0',0)]:assert uint32(value)==n;results.append({'test':'valid_uint32','status':'PASS'})
_,r=recover({'collector.CommandLine':'unchanged'}, {'trust':'LOCAL_PINNED_PARSER_CONTRACT','aliases':[{'source':'collector.CommandLine','target':'CommandLine'}]},[('CommandLine',)]);assert r['action']=='FIELD_ALIAS'
_,r=recover({'CommandLine':123},{'trust':'LOCAL_PINNED_PARSER_CONTRACT'},[('CommandLine',)]);assert r['action']=='ABSTAIN';results.append({'test':'wrong_required_field_type','status':'PASS'})
_,r=recover({'collector.CommandLine':'unchanged','CommandLine':'different'},{'trust':'LOCAL_PINNED_PARSER_CONTRACT','aliases':[{'source':'collector.CommandLine','target':'CommandLine'}]},[('CommandLine',)]);assert r['action']=='ABSTAIN';results.append({'test':'alias_collision_abstain','status':'PASS'})
(ROOT/'datasets/raw/phase19/d0-validator-tests.json').write_text(json.dumps(results,indent=2)+'\n');print(len(results),'validator probes passed')
