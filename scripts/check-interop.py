"""Check public, synthetic fixtures only. Run from the source tree."""
import hashlib
import json
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / 'references'))
sys.dont_write_bytecode = True
import interop as api

cases = json.loads((root / 'tests/lab/vectors/golden-envelopes-v1.json').read_text('utf8'))
v = next(x for x in cases['envelopes'] if x['suite'] == 'x-wing')
pk, seed, kid = api.generate_xwing_keypair(bytes.fromhex(v['recipientSeedHex']))
assert api.b64url_encode(pk) == v['recipientPublicKeyBase64Url'] and kid == v['kidHex']
msg, aad = v['plaintextUtf8'].encode(), v['aadContext']
assert api.decrypt_pqv1(v['serializedEnvelope'], pk, seed, aad) == msg
assert api.decrypt_pqv1(api.encrypt_pqv1(msg, pk, aad), pk, seed, aad) == msg

t = next(x for x in cases['signatures'] if x['suite'] == 'ed25519-ml-dsa-65')
data, sig = t['pqt1Token'].rsplit('.', 1)
assert api.verify_dual(api.b64url_decode(sig), data.encode(), t['publicKeyBase64Url'], b'pqc-vibe:token:v1')
parts = dict(p.split('=',1) for p in t['webhookHeaderValue'].split(',')[1:])
digest = hashlib.sha512(t['webhookBody'].encode()).hexdigest()
webhook = f"v1:{parts['t']}:{parts['n']}:{digest}".encode()
assert api.verify_dual(api.b64url_decode(parts['sig']), webhook, 'pqpk1$'+t['publicKeyBase64Url'], b'pqc-vibe:webhook:v1')
print('Python interoperability checks passed')
