"""Anonymize a capture before it becomes test data.

Usage: python3 -I scripts/anonymize.py CAPTURE_DIR TESTDATA_DIR
Public IPv4 addresses become 203.0.113.x (those listed in ANON_LAB_IPS become 192.0.2.x),
e-mail addresses become user@example.invalid, the host name becomes
host.example.test, license identifiers are masked. Extra private domain
names (comma separated in ANON_DOMAINS) become example.net.
"""
import ipaddress, os, re, shutil, sys

src, dst = sys.argv[1], sys.argv[2]
# Addresses of the test server and of the machine that reached it, comma
# separated in ANON_LAB_IPS; they become 192.0.2.10, 192.0.2.19, ...
LAB = {a: "192.0.2.%d" % (10 + 9 * i) for i, a in enumerate(x.strip() for x in os.environ.get("ANON_LAB_IPS", "").split(",") if x.strip())}
seen = {}

def ip(m):
    s = m.group(0)
    before = m.string[max(0, m.start() - 12):m.start()]
    # Four-part version numbers (Plesk 18.0.82.5) are not addresses.
    if re.search(r"(Obsidian |[Vv]ersion:? ?|PSA_)$", before):
        return s
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return s
    if a.is_private or a.is_loopback or a.is_unspecified or s.startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
        return s
    if s in LAB:
        return LAB[s]
    seen.setdefault(s, "203.0.113.%d" % (len(seen) % 250 + 1))
    return seen[s]

PRIVATE = [d.strip() for d in os.environ.get("ANON_DOMAINS", "").split(",") if d.strip()]

def clean(t):
    for d in PRIVATE:
        t = re.sub(re.escape(d), "example.net", t, flags=re.I)
    t = re.sub(r"(Owner's contact name:\s*).*", r"\1Example Owner (admin)", t)
    t = re.sub(r"(Contact name:\s*).*", r"\1Example Owner", t)
    t = re.sub(r"[A-Za-z0-9-]+\.41-223-236-18\.plesk\.page", "host.example.test", t)
    t = re.sub(r"41-223-236-18", "192-0-2-10", t)
    t = re.sub(r"vigilant-williams", "host", t)
    t = re.sub(r"[A-Za-z0-9._%+-]+@(?!lab-|example)[A-Za-z0-9.-]+\.[a-z]{2,}", "user@example.invalid", t)
    t = re.sub(r"(plesk_key_id:\s*).*", r"\1KEY-ID", t)
    t = re.sub(r"PLSK\.[0-9.]+", "PLSK.0", t)
    t = re.sub(r"ux=[0-9A-F.]+", "ux=0", t)
    # Mail log logins without a domain part (sasl_username=jdoe, user=<jdoe>).
    t = re.sub(r"(sasl_username=)(?![^ ,]*@)[^ ,]+", r"\1login", t)
    t = re.sub(r"(user=<)(?![^>]*@)([^>]+)>", r"\1login>", t)
    t = re.sub(r"\b(\d{1,3}\.){3}\d{1,3}\b", ip, t)
    t = re.sub(r"(ssh-(ed25519|rsa) )[A-Za-z0-9+/=]+", r"\1AAAAKEY", t)
    return t

shutil.rmtree(dst, ignore_errors=True)
for root, _, files in os.walk(src):
    for f in files:
        rel = os.path.relpath(os.path.join(root, f), src)
        out = os.path.join(dst, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(os.path.join(root, f), "rb") as fh:
            data = fh.read().decode("utf-8", "replace")
        with open(out, "w") as fh:
            fh.write(clean(data))
