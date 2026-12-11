# Web cache poisoning: the disagreement is the vulnerability

Attackers do not choose the victim here. The cache does. That inversion is why web cache poisoning is the only vulnerability class I treat as top-tier on confirmation alone: poison one key, and the cache delivers your payload to whoever asks next, on the application's own domain and TLS, from an IP the victim already trusts. It is also why the mechanics deserve more precision than the usual writeup -- after a decade of testing CDN-fronted applications, my position is that the bug is almost never in the cache. It is in the disagreement between the cache and the origin about which parts of the request matter. Find the disagreement, find the attack.

The mental model I use to keep the analysis honest is the three clocks. Every poisoned cache entry lives on three timers at once: the TTL clock (how long the poison survives in the entry), the eviction clock (how fast that key goes cold under real traffic), and the victim clock (how long until the next human requests the key). An attack only lands if the victim clock fires inside the other two. A five-minute TTL on a key requested twice an hour is not an attack window; it is a demonstration artifact. Every severity argument in this class is secretly an argument about which clock dominates.

## Keying is the whole game

Every cache makes a per-request decision about which request components identify the response (the key) and which are ignored for keying but still influence what the origin returns. Poisoning lives entirely in the second set -- the unkeyed inputs. My methodology: enumerate candidate unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, plus the CDN-specific families), inject a canary into each, and observe two things -- does the value influence the response, and does a subsequent request without the header still show it. The confirmation sequence is the discipline:

```
# 1. probe reflection with a cache-buster to isolate the key
GET /?cb=9f1 HTTP/1.1
Host: target.com
X-Forwarded-Host: canary.evil.example

# 2. re-request WITHOUT the header, same cb -> canary still in <link rel="canonical">
#    means: unkeyed input + cached storage + unsafe downstream use = poisoning
```

Reflection alone is not a finding. Reflection plus storage plus a downstream use is. The three downstream uses that matter: URLs constructed from the reflected value (canonical tags, script `src`, OpenGraph URLs, JS base-URL variables), security headers stored into the cached response (CSP, CORS `Access-Control-Allow-Origin`, `Set-Cookie`), and redirect targets. Each converts a header into script execution in victims' browsers or a security-control bypass for everyone behind that cache key.

## The operator decision path

The first fork arrives when a canary reflects in the response. The tempting option is to report reflection as poisoning immediately. Wrong turn: reflection without persistence means the response is either not cached or the cache-buster kept you off the shared key, so the triager's own replay request returns a clean page and the finding dies as "could not reproduce." The right move is the two-request confirmation with an identical cache-buster, and only then the report.

The second fork: which payload to store once poisoning is confirmed. The tempting option is the flashy `<script src=//evil>` on the homepage. Wrong turn for two reasons: the homepage key is the highest-traffic key on the site, so the poison either gets evicted in seconds or reaches dozens of real users before the client's on-call notices -- an incident, not a finding -- and high-traffic keys often bypass caching for HTML anyway, so the poison may simply never store. The right choice is a low-traffic, real-user-reachable key (a help-center page, a language-specific variant) and a harmless visible marker first -- a `<link rel=canonical>` pointing at a domain you control and can log on. Prove victim reach with a DNS hit on your logger, then escalate the payload discussion in the report text instead of on their production users.

The third fork is TTL reconnaissance. Operators skip it because purge behavior feels like an infrastructure detail. It is the detail: your exposure window is the TTL, and your cleanup obligation is the purge path. A finding that says "poisoned for 60 seconds until my purge" reads completely differently in the client's risk committee than one that says "poisoned for 24 hours and I could not purge it."

## Classic chain -- X-Forwarded-Host to stored script

The canonical engagement flow, seen on more targets than any other: an origin that builds absolute resource URLs from the Host-derived value, a CDN that does not key on `X-Forwarded-Host`, and an origin layer (framework, middleware, or a reverse proxy config like nginx's `$http_x_forwarded_host` feeding `absolute_redirect`) that trusts the forwarded value over Host. Send the canary request, see `canary.evil.example` in the canonical tag, replay without the header, see it still there -- the cache is now serving my script URL to every visitor at that path. If anything loads a script from that URL, that is stored XSS on the application origin for the life of the cache entry.

Now run the three clocks on it. Typical CDN HTML TTLs run 60 seconds to 24 hours; assume a mid-range entry at 300 seconds. A key with 10 requests per minute gives an expected victim reach of roughly 50 requests inside one TTL -- the poison is a spray. A key with one request per hour gives an expected reach under one request, and the poison usually dies unseen. The severity is not the payload; it is the traffic on the key. Cleanup: note the TTL, purge through the application's own cache-clear mechanism where one exists, and document the exposure window.

The defense analysis is where clients fail twice: they fix Host validation, the finding recurs through the next forwarded header, because the fix belongs at two layers at once -- the cache must key on every input the origin uses, or the origin must ignore every input the cache does not key. Fix one layer and the disagreement survives one layer away.

## Cache deception: the sibling with the opposite polarity

Web cache deception is not poisoning, and conflating them costs findings. Same keying theme, opposite direction: I trick the cache into storing a response containing the victim's private data under a key I can then request. The classic Omer-Gil technique: a victim visits `/account/settings/nonexistent.css`; the routing layer treats the `.css` suffix as a static asset, the application still serves the authenticated page, the cache sees a static extension and stores it as publicly cacheable; I request the same path and read the victim's account data. Modern variants defeated the naive extension fix: path normalization differences (semicolons, `%2f`, traversal-shaped suffixes like `/..%2faccount`), and the Cloudflare Cache Deception Armor bypass via path confusion. The test is one pair of requests and I run it on every authenticated target:

```
# as victim session:
GET /account/profile/poison.css    -> 200, my account data
# anonymous:
GET /account/profile/poison.css    -> 200, same body = deception confirmed
```

The deception variant of the three clocks has a different victim clock: the victim is the one you social-engineer to the poisoned URL, so the TTL question becomes "how long after the victim's visit can I still read it" -- a 10-minute TTL gives a 10-minute collection window per click. The defense is response-side, not route-side: authenticated responses must carry explicit `Cache-Control: no-store` (or `private`), because the absence of the header delegates the decision to a cache with no knowledge of your session semantics. Route-side fixes -- extension blocklists, suffix filters -- are a wall with documented doors.

## The protocol frontier, smuggling into the key

The current frontier is protocol-level disagreement. HTTP/2-to-HTTP/1.1 downgrade creates H2.CL-class ambiguities where a smuggled request prefix poisons a shared cache key, so the payload lands on a victim's next request to that key -- poisoning delivered by request smuggling, invisible to every application-layer log. Hop-by-hop header manipulation against Akamai-class edge stacks removes headers one layer sees and another does not. My triage rule when a target is CDN-fronted: fingerprint first (Server and `X-Cache`/`X-Served-By` headers, behavior differences under GET vs HEAD, `Age:` behavior across repeat requests), then select the technique.

| Flaw class | Cache behavior | Origin behavior | Result | Typical severity |
|---|---|---|---|---|
| unkeyed header used in URL | ignores `X-Forwarded-Host` in key | builds links from it | stored XSS via cache | High |
| unkeyed header in security headers | same | reflects into CSP/CORS | control bypass, all users | High |
| extension-based cacheability | keys/stores on `.css` suffix | serves authenticated page | deception, PII theft | High-Critical |
| missing `Cache-Control` | decides alone | silent | any of the above | enabler |
| H2.CL downgrade ambiguity | parses framed request differently | parses smuggled prefix | key-targeted poisoning | Critical |

## Opsec and cost accounting

Cost accounting in this class is about the cache as a witness. Every probe with a distinctive canary header is logged upstream of the application (CDN logs, WAF logs) even when application logs stay clean, so a probe campaign of 50 headers against 20 paths writes a thousand identifiable edge-log lines. The loudest step is a confirmed poison on a high-traffic key: users receive attacker content and your finding becomes an incident before the report exists. The quietest is deception against a test account you control -- two requests, no third parties. On client engagements my standing rule: poisoning demonstrations go against keys whose expected victim count inside one TTL is under one, using a canary domain I own, with the purge command in hand before the poison is stored. If I cannot purge, I do not store a working payload; I store the canonical-tag marker and argue the rest. That constraint has cost me two flashy demo screenshots over the years and saved at least one client relationship.

## Failure modes and how they lie to you

The first failure is the phantom poison. Your canary persists on replay and you declare victory -- but the persistence is because the cache-buster you reused hit your own probe's cached response, not because the header is unkeyed. How you notice: a third request from a different IP shows a clean response. Right recovery is changing the client identity, because cache keys include things like `Accept-Encoding` or cookie-class variants, and your second probe was a key collision.

The second failure is the TTL surprise. You poison a key, verify the marker, and by the time you script the victim simulation the entry has been evicted by traffic -- the marker request returns origin-fresh content. How you notice: the `Age:` header on the victim request reads low and `X-Cache` flips to MISS. Wrong recovery is re-poisoning in a loop, which turns your test into a persistent attacker pattern in the edge logs. Right recovery is measuring `Age:` across a dozen natural requests and timing the one demonstration into the quiet part of the cycle.

The third failure is the deception test that silently succeeds against the wrong response. The anonymous replay returns 200 with data -- but it is the login page or a public marketing fragment, not account data, and a body-diff would have shown it. Operators miss this because 200 plus a non-empty body feels like success. The right habit is diffing the two bodies character by character; a deception claim without a body diff is a claim, not a finding.

## Defender section -- what telemetry survives the poisoning

What remains observable when the class succeeds: the cache itself -- `Age`, `X-Cache: HIT`, and any behavioral difference between a poisoned response and a fresh origin render. The durable detection is canary-based: a headless client that periodically fetches a stable set of keys and diffs rendered resource URLs against the origin's expected values catches any poisoned entry within one TTL. Origin-side, alert on request headers your architecture never legitimately sends -- if no component should emit `X-Forwarded-Host`, any occurrence in access logs is adversarial by definition, and logging unkeyed headers (they are absent from default Nginx/Cloudflare log formats) is the prerequisite for every detection in this class. For deception, the signature is a cache HIT on a path containing an authenticated route's shape plus a static suffix -- one alert rule, near-zero false positives. And the structural control: treat `Vary` and cache-key definitions as reviewed configuration with change control, like firewall rules. Audit the disagreement -- that gap is where the attacker writes into other people's sessions.

## The dialectic: the strongest caching defense, argued honestly

The strongest caching posture I have tested: the CDN keys on every input the origin consumes, verified not assumed -- the keying matrix derived from the origin's actual use of request data, reviewed like firewall rules; HTML and any response carrying session semantics marked `Cache-Control: private, no-store` at the framework level; request headers outside the architecture's allowlist stripped at the edge; and a periodic canary crawler diffing rendered resource URLs against origin-expected values. Run against the classic methodology, that posture is close to airtight: no unkeyed input survives to influence a stored response, deception dies at no-store, and the canary catches drift within a TTL. I have lost arguments against caches configured this way. The bypass evolution runs at the layer below configuration. First, protocol disagreement: H2.CL downgrade ambiguities and hop-by-hop manipulation happen where the keying matrix does not reach -- the smuggled prefix is not a header. Second, the origin's hidden inputs: the framework reads things the edge does not know are inputs -- an internal DNS override, a client-certificate-derived base URL -- and an input absent from the keying discussion is unkeyed by definition. Third, normalization drift: the edge normalizes paths one way, the origin another, and the deception suffix the edge strips arrives intact at the origin's router after a semicolon or an encoded traversal. Where the defense genuinely holds: deliberate, reviewed keying kills the entire opportunistic tier of this bug class, which is most of the volume. What it does not hold against is the disagreement that arrives in the next framework upgrade, because cache and origin version on different calendars.

## End-to-end trace: one X-Forwarded-Host header, from injection to victim

One artifact: a single GET carrying `X-Forwarded-Host: canary.evil.example`, aimed at a documentation page.

1. Injection. The probe arrives at the CDN edge with the canary header and a unique cache-buster, `/?cb=9f1`. Transition: an attacker-chosen input enters a trust decision it was never meant to reach.
2. Keying decision. The CDN computes the cache key -- path, query, Host. `X-Forwarded-Host` is not in it. Transition: the header becomes an unkeyed input.
3. Forwarding. The edge forwards the request verbatim, header intact. Transition: the disagreement is now the origin's problem.
4. Origin rendering. The middleware trusts the proxy chain and builds the canonical URL from the forwarded value. Transition: attacker input becomes page structure.
5. Storage. The cacheable HTML response is stored under the key for /docs/sso. Transition: one-request influence becomes stored state.
6. Persistence proof. The same GET without the header, same buster: the canary is still in the canonical tag. Transition: reflection plus storage plus unsafe use -- confirmed.
7. Victim clock. The next visitor to /docs/sso requests the shared key and receives the poisoned render. Transition: the payload acquires the site's origin, TLS, and trust in one HIT.
8. Bounded demonstration. The canary domain logs the victim simulation's DNS lookup, and the marker is purged through the cache-clear API inside the documented TTL. Transition: demonstrated, bounded, cleaned up.

Every stage transition is a disagreement: edge versus origin at steps 2-3, origin versus attacker at step 4, cache versus time at 5-7.

## Actor tiers: three budgets, one cache key

Script kiddie: Param Miner against the homepage, `<script src=//evil>` payload, no cache-buster discipline, a screenshot landing on triage with dozens of real users affected. Telemetry: a burst of edge-log lines with identical canary headers, then user reports. The loudest version of the bug, which trains defenders to dismiss the class.

Organized intrusion set: never touches the homepage. They map keying behavior on low-traffic, authenticated-adjacent keys -- a help center, a logout redirect -- and store a harvesting payload timed for a campaign window. Noise budget: a handful of randomized-canary probes weeks before use. The tell is later, in the payload's callback traffic, which is why edge-log retention matters more than alerting here.

Advanced / resourced actor: does not poison publicly readable keys. Their variant targets what telemetry cannot diff -- a poisoned response inside a session-scoped key only one user class reaches, or a deception vector that reads instead of writes. Telemetry: nothing anomalous, because the cache served exactly what it was asked to serve. The only sensor that tier respects is the origin-versus-cache differential crawler.

## Detection engineering: one rule, honest false positives

```yaml
title: Cache HIT on authenticated route with static suffix
id: 92c4e7a1-3b58-4d6f-8e02-6a9d5c7f41b8
status: stable
logsource:
  category: proxy
  product: cloudflare
detection:
  selection_hit:
    cache.status: 'HIT'
  selection_path:
    url.path|re: '^/(account|profile|settings|billing)/.*\\.(css|js|png|ico)$'
  condition: selection_hit and selection_path
tags:
  - attack.t1185
```

False-positive budget: genuinely public assets that happen to live under an authenticated-shaped path -- a marketing stylesheet in /account-branding/ is the classic; one review of the path list cuts the rule to near-zero. I accept the residual because this signature is the deception class's single reliable wire-level tell, and every confirmed fire is data leaving in a cache under a public key. The rule is cheap because the event it watches for should be structurally impossible.

## What I would hunt next

The variant surface this topic implies. First, cache key injection through normalized query parameters -- parameters the key collapses but the origin distinguishes, letting an attacker choose which cached body a victim receives. Second, the ESI families: assembled responses mean the poison can live in one fragment, invisible to whole-body diffs. Third, stale-while-revalidate semantics, where the revalidation request itself can be steered by an unkeyed input.Fourth, API-response caching on GraphQL endpoints, where POST-body normalization differs between edge and origin. Fifth, the trust direction I would question hardest: cache logs are the ground truth for what was served, and almost nobody retains them past the TTL.

## Proof of concept

`v5-poc/web-cache-poisoning-notes-poc.py` is the two-request probe the whole class reduces to: request a cacheable path with a candidate unkeyed header set to a harmless marker, check the reflection, then re-request with a different value -- if the cached body is unchanged, the input is unkeyed and the cache now serves your marker to every subsequent user:

```python
def keyed_or_not(first, second):
    # if the cached body ignores a changed header value, the input is
    # unkeyed: the cache holds ONE entry that every user inherits
    return "UNCHANGED (unkeyed)" if first == second else "KEYED"
```

On the embedded fixture it reports one reflection of `X-Forwarded-Host`, the keyed check returning UNCHANGED (unkeyed), and the verdict that the header is a poisonable input on the lab origin. Live mode runs the same two-request logic against the lab's nginx-plus-Python pair with a harmless constant marker -- nothing user-identifying is ever cached.

## The lab

`v5-lab/web-cache-poisoning-notes-lab.yml` stands up nginx (cache keyed on scheme, host, URI only) plus a tiny Python origin that copies `X-Forwarded-Host` into a body URL -- the disagreement built on purpose, reproducible in 20 minutes.

A cache is a stranger making trust decisions with a key it chose -- your job is not to trust it less, it is to know which of your inputs it never noticed.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
