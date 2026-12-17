import unittest
from consentproof.core import authorize,revoke,GateError
def g(): return {"grant_id":"G-SYN-1","subject":"SUBJECT-SYN","scopes":["read:demo"],"issued_at":10,"expires_at":30,"revoked":False}
class ConsentTests(unittest.TestCase):
 def test_allow_exact_scope(self): self.assertEqual(authorize(g(),"read:demo",11,"n1",set())["decision"],"ALLOW_SYNTHETIC")
 def test_over_scope(self):
  with self.assertRaises(GateError): authorize(g(),"write:demo",11,"n1",set())
 def test_expired(self):
  with self.assertRaises(GateError): authorize(g(),"read:demo",30,"n1",set())
 def test_future_issued(self):
  with self.assertRaises(GateError): authorize(g(),"read:demo",9,"n1",set())
 def test_revoked(self):
  with self.assertRaises(GateError): authorize(revoke(g()),"read:demo",11,"n1",set())
 def test_replay(self):
  used={"n1"}
  with self.assertRaises(GateError): authorize(g(),"read:demo",11,"n1",used)
 def test_nonce_required(self):
  with self.assertRaises(GateError): authorize(g(),"read:demo",11,"",set())
 def test_schema_extra_field(self):
  x=g(); x["signature"]="fake"
  with self.assertRaises(GateError): authorize(x,"read:demo",11,"n1",set())
 def test_revoke_is_copy(self):
  x=g(); y=revoke(x); self.assertFalse(x["revoked"]); self.assertTrue(y["revoked"])
 def test_expiry_boundary(self):
  with self.assertRaises(GateError): authorize(g(),"read:demo",30,"n2",set())
if __name__=="__main__": unittest.main()
