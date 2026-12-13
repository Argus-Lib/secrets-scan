import json, sys
from argus_secrets import scan, shannon_entropy
v = json.load(open(sys.argv[1]))
fails = 0
for c in v["cases"]:
    found = set(scan(c["text"]))
    for want in c["expect"]:
        if want not in found:
            print(f"  FAIL {c['name']}: missing {want}"); fails += 1
    if not c["expect"] and found:
        print(f"  FAIL false-positive {c['name']}: {found}"); fails += 1
for e in v["entropy"]:
    if round(shannon_entropy(e["text"]), 4) != e["entropy"]:
        print(f"  FAIL entropy {e['text']}"); fails += 1
print("SECRETS-SCAN (python): all passed" if fails == 0 else f"SECRETS-SCAN (python): {fails} failures")
sys.exit(0 if fails == 0 else 1)
