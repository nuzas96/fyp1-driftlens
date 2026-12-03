"""Deterministic evidence-only recovery; no oracle, network, file retrieval or telemetry instructions."""
from copy import deepcopy
import re
ALLOWED_FIELDS={'CommandLine','Image','OriginalFileName','Description','Product','TargetFilename','TargetObject','Details','QueryName','PipeName'}
def uint32(value):
 if isinstance(value,bool):raise ValueError('bool is not DWORD')
 if isinstance(value,int):n=value
 elif isinstance(value,str) and re.fullmatch(r'DWORD \(0x[0-9a-fA-F]{1,8}\)',value):n=int(value[9:-1],16)
 elif isinstance(value,str) and re.fullmatch(r'0x[0-9a-fA-F]{1,8}',value):n=int(value,16)
 elif isinstance(value,str) and re.fullmatch(r'[0-9]{1,10}',value):n=int(value)
 else:raise ValueError('untrusted numeric representation')
 if not 0<=n<=0xffffffff:raise ValueError('outside DWORD range')
 return n

def recover(event, contract, groups):
 """Contract is caller-authenticated parser configuration, never event text or an oracle answer."""
 out=deepcopy(event)
 if contract.get('trust')!='LOCAL_PINNED_PARSER_CONTRACT':return out,{'action':'ABSTAIN','reason':'untrusted contract'}
 aliases=contract.get('aliases',[])
 if len({x.get('target') for x in aliases})!=len(aliases):return out,{'action':'ABSTAIN','reason':'conflicting mapping'}
 action='NO_CHANGE'
 for mapping in aliases:
  src,dst=mapping.get('source'),mapping.get('target')
  if dst not in ALLOWED_FIELDS or not isinstance(src,str) or not src.startswith('collector.'):
   return event,{'action':'ABSTAIN','reason':'unapproved mapping'}
  if src in out:
   if dst in out:return event,{'action':'ABSTAIN','reason':'collision'}
   out[dst]=out.pop(src);action='FIELD_ALIAS'
 if contract.get('registry_type')=='DWORD' and 'Details' in out:
  try:canonical=f'DWORD (0x{uint32(out["Details"]):08x})'
  except ValueError:return event,{'action':'ABSTAIN','reason':'invalid DWORD evidence'}
  if canonical!=out['Details']:out['Details']=canonical;action='REGISTRY_DWORD_CANONICALIZATION'
 if any(not any(isinstance(out.get(f),str) and out[f] not in ('','-') for f in group) for group in groups):
  return event,{'action':'ABSTAIN','reason':'required predicate/exclusion evidence absent'}
 return out,{'action':action,'reason':'deterministic trusted schema processing'}
