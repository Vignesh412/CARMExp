"""Authenticated trust gate for value-bearing probe traces.

Authentication does not make arbitrary code semantically honest. Only an
allow-listed deterministic backend may certify a trace bound to its worker,
input, workflow, policy, and effect-virtualization profile.
"""
from dataclasses import asdict,dataclass
import hashlib,hmac,json
def _canonical(v):return json.dumps(v,sort_keys=True,separators=(",",":")).encode()
def digest_bytes(v:bytes)->str:return hashlib.sha256(v).hexdigest()
@dataclass(frozen=True)
class FidelityCertificate:
 backend_id:str;probe_id:str;worker_digest:str;input_digest:str;workflow_state:str
 policy_version:str;profile_digest:str;trace_digest:str;nonce:str;expires_at:float;tag:str=""
 def payload(self):
  v=asdict(self);v.pop("tag");return v
class FidelityIssuer:
 def __init__(self,key:bytes,*,backend_id:str):
  if len(key)<16 or not backend_id:raise ValueError("invalid fidelity issuer")
  self._key=key;self.backend_id=backend_id
 def issue(self,*,probe_id,worker_digest,input_digest,workflow_state,policy_version,
           profile_digest,trace_digest,nonce,now,ttl):
  fields=(probe_id,worker_digest,input_digest,workflow_state,policy_version,profile_digest,trace_digest,nonce)
  if not all(fields) or ttl<=0:raise ValueError("invalid certificate fields")
  u=FidelityCertificate(self.backend_id,probe_id,worker_digest,input_digest,workflow_state,
      policy_version,profile_digest,trace_digest,nonce,now+ttl)
  return FidelityCertificate(**u.payload(),tag=hmac.new(self._key,_canonical(u.payload()),hashlib.sha256).hexdigest())
class FidelityVerifier:
 def __init__(self,keys):self._keys=dict(keys);self._used=set()
 def admit(self,c,*,probe_id,worker_digest,input_digest,workflow_state,policy_version,
           profile_digest,trace_digest,now):
  key=self._keys.get(c.backend_id)
  if key is None:raise PermissionError("uncertified backend")
  tag=hmac.new(key,_canonical(c.payload()),hashlib.sha256).hexdigest()
  if not hmac.compare_digest(c.tag,tag):raise PermissionError("invalid certificate")
  expected=dict(probe_id=probe_id,worker_digest=worker_digest,input_digest=input_digest,
   workflow_state=workflow_state,policy_version=policy_version,
   profile_digest=profile_digest,trace_digest=trace_digest)
  for field,value in expected.items():
   if getattr(c,field)!=value:raise PermissionError(f"{field} mismatch")
  if now>c.expires_at:raise PermissionError("expired certificate")
  nonce=(c.backend_id,c.nonce)
  if nonce in self._used:raise PermissionError("replayed certificate")
  self._used.add(nonce)
