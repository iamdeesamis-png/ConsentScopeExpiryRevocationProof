"""Fail-closed synthetic consent grant evaluator."""
import hashlib, json
class GateError(ValueError): pass
def canonical(v): return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def grant_digest(grant): return hashlib.sha256(canonical(grant).encode()).hexdigest()
def authorize(grant, scope, now, nonce, consumed):
    required={"grant_id","subject","scopes","issued_at","expires_at","revoked"}
    if not isinstance(grant,dict) or set(grant)!=required: raise GateError("invalid grant schema")
    if grant["revoked"]: raise GateError("grant revoked")
    if not isinstance(grant["expires_at"],(int,float)) or now >= grant["expires_at"]: raise GateError("grant expired")
    if now < grant["issued_at"]: raise GateError("grant not yet valid")
    if not isinstance(scope,str) or scope not in grant["scopes"]: raise GateError("scope not granted")
    if not isinstance(nonce,str) or not nonce or nonce in consumed: raise GateError("replay rejected")
    consumed.add(nonce)
    return {"decision":"ALLOW_SYNTHETIC","grant_digest":grant_digest(grant),"scope":scope,"nonce":nonce,"real_consent":False}
def revoke(grant):
    if set(grant)!={"grant_id","subject","scopes","issued_at","expires_at","revoked"}: raise GateError("invalid grant schema")
    out=dict(grant); out["revoked"]=True; return out
