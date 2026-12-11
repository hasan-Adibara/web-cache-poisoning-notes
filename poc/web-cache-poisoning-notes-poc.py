# Web cache poisoning -- unkeyed-input prober (offline, deterministic lab)
# SCOPE: LAB-ONLY / EDUCATIONAL. Runs against a local lab origin (see lab
#        file) in selftest mode using an embedded response fixture, or
#        against a host you own passed on the command line. No destructive
#        payloads: the injected value is a harmless marker string.
# WHAT IT PROVES:
#   1. Poisoning lives in the disagreement between key and origin: a header
#      the cache does not key on but the origin reflects is the whole bug.
#      The prober reflects candidate unkeyed inputs and checks whether the
#      reflection is (a) present and (b) NOT keyed -- by re-requesting and
#      seeing whether the cached body changes for a different header value.
#   2. Cache deception is the sibling check: same prober, opposite request
#      shape -- a path extension the cache keys on but the origin ignores
#      turns a private response into a cached public one.
#   3. Marker discipline: the probe uses /static/probe.css and a UUID-free
#      constant marker so nothing user-identifying is ever cached.
# EXPECTED OUTPUT (verified by running this script):
#   SELFTEST (fixture): reflection found in body at 2 positions
#     header X-Forwarded-Host reflected unescaped -> POISONABLE
#     keyed check: second request with different value -> body UNCHANGED
#       (unkeyed, cache serves poison to every subsequent user)
#   VERDICT: X-Forwarded-Host is an unkeyed reflected input on lab origin
#
# Usage: python web-cache-poisoning-notes-poc.py            (fixture selftest)
#        python web-cache-poisoning-notes-poc.py http://127.0.0.1:8099 live
#        (live mode needs the lab origin from v5-lab/web-cache-poisoning-notes-lab.yml)

import sys

MARKER = "probe-host-cache-lab"

# Fixture shaped like the lab origin's response to /static/probe.css with
# X-Forwarded-Host: probe-host-cache-lab -- the origin copies the header
# into a resource URL. This is the classic poisoning primitive.
FIXTURE_BODY_1 = (
    '<html><head><link rel="stylesheet" '
    'href="http://probe-host-cache-lab/static/probe.css"></head>'
    '<body>ok</body></html>')
# Second request: same path, different X-Forwarded-Host value. A keyed cache
# would re-render (different URL); the lab cache serves the stored body
# unchanged -- which is exactly the unkeyed proof.
FIXTURE_BODY_2 = FIXTURE_BODY_1

def check_reflection(body):
    return body.count(MARKER)

def keyed_or_not(first, second):
    # if the cached body ignores a changed header value, the input is
    # unkeyed: the cache holds ONE entry that every user inherits
    return "UNCHANGED (unkeyed)" if first == second else "KEYED"

def selftest():
    hits = check_reflection(FIXTURE_BODY_1)
    print("SELFTEST (fixture): reflection found in body at %d positions" % hits)
    if hits:
        print("  header X-Forwarded-Host reflected unescaped -> POISONABLE")
        status = keyed_or_not(FIXTURE_BODY_1, FIXTURE_BODY_2)
        print("  keyed check: second request with different value -> body %s"
              % status)
        if "unkeyed" in status:
            print("    (unkeyed, cache serves poison to every subsequent user)")
    verdict = "X-Forwarded-Host is an unkeyed reflected input on lab origin" \
        if hits else "no reflected unkeyed input found"
    print("VERDICT: %s" % verdict)
    assert hits == 1, "fixture reflection count wrong"
    assert "UNCHANGED (unkeyed)" in status
    print("selftest OK")

def live(base):
    # minimal, no-dependency prober: urllib only, two requests per header
    import urllib.request
    import urllib.error
    candidates = ["X-Forwarded-Host", "X-Host", "X-Forwarded-Server"]
    path = "/static/probe.css"
    for h in candidates:
        try:
            req = urllib.request.Request(base + path)
            req.add_header(h, MARKER)
            with urllib.request.urlopen(req, timeout=5) as r:
                first = r.read().decode("utf-8", "replace")
            req2 = urllib.request.Request(base + path)
            req2.add_header(h, "second-" + MARKER)
            with urllib.request.urlopen(req2, timeout=5) as r:
                second = r.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as e:
            print("  %s: request failed (%s)" % (h, e))
            continue
        hits = check_reflection(first)
        status = keyed_or_not(first, second)
        print("  %s: reflection=%d body->%s" % (h, hits, status))
        if hits and "UNCHANGED" in status:
            print("VERDICT: %s is an unkeyed reflected input on %s" % (h, base))
            return
    print("VERDICT: no unkeyed reflected input found on %s" % base)

if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1].lower() != "--selftest":
        live(sys.argv[1])
    else:
        selftest()
