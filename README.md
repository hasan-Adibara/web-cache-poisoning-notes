# Web cache poisoning: the disagreement is the vulnerability

Web cache poisoning is the only vulnerability class I know where the attacker does not choose the victim -- the cache's keying logic does. You poison one key, and the cache delivers your payload to whoever asks next, on the application's own domain, over the application's own TLS, from an IP the victim already trusts. That inversion is why I treat every confirmed poisoning as a top-tier finding, and it is why the mechanics deserve more precision than the usual writeup: after a decade of testing CDN-fronted applications, my position is that the bug is almost never in the cache. It is in the disagreement between the cache and the origin about which parts of the request matter. Find the disagreement, find the attack.

## Keying is the whole game

Every cache makes a per-request decision about which request components identify the response (the key) and which are ignored for keying but still influence what the origin returns. Poisoning lives entirely in the second set -- the unkeyed inputs. My methodology, learned from the Kettle school and sharpened across engagements: enumerate candidate unkeyed headers (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Proto`, `X-Original-URL`, `X-Rewrite-URL`, `X-HTTP-Method-Override`, plus the CDN-specific families), inject a canary into each, and observe two things -- does the value influence the response, and does a subsequent request without the header still show it. The confirmation sequence is the discipline:

```
# 1. probe reflection with a cache-buster to isolate the key
GET /?cb=9f1 HTTP/1.1
Host: target.com
X-Forwarded-Host: canary.evil.example

# 2. re-request WITHOUT the header, same cb -> canary still in <link rel="canonical">
#    means: unkeyed input + cached storage + unsafe downstream use = poisoning
```

Reflection alone is not a finding. Reflection plus storage plus a downstream use is. The three downstream uses that matter: URLs constructed from the reflected value (canonical tags, script `src`, OpenGraph URLs, JS base-URL variables), security headers stored into the cached response (CSP, CORS `Access-Control-Allow-Origin`, `Set-Cookie`), and redirect targets. Each converts a header into script execution in victims' browsers or a security-control bypass for everyone behind that cache key. The second-order meaning: the attacker is not exploiting your code -- they are exploiting the contract between two components neither you nor the attacker fully controls, and no amount of application-layer hardening closes a cache/origin disagreement.

## The classic chain: X-Forwarded-Host to stored script

The canonical engagement flow, seen on more targets than any other: an origin that builds absolute resource URLs from the Host-derived value, a CDN that does not key on `X-Forwarded-Host`, and an origin layer (framework, middleware, or a reverse proxy config like nginx's `$http_x_forwarded_host` feeding `absolute_redirect`) that trusts the forwarded value over Host. Send the canary request, see `canary.evil.example` in the canonical tag, replay without the header, see it still there -- the cache is now serving my script URL to every visitor at that path. If anything loads a script from that URL, that is stored XSS on the application origin for the life of the cache entry. Cleanup matters on a live system: note the TTL, purge through the application's own cache-clear mechanism where one exists, and document the exposure window in the report. The defense analysis is where clients fail twice: they fix Host validation, the finding recurs through the next forwarded header, because the fix belongs at two layers at once -- the cache must key on every input the origin uses, or the origin must ignore every input the cache does not key. Fix one layer and the disagreement survives one layer away.

## Cache deception: the sibling with the opposite polarity

Web cache deception is not poisoning, and conflating them costs findings. Same keying theme, opposite direction: I trick the cache into storing a response containing the victim's private data under a key I can then request. The classic Omer-Gil technique: a victim visits `/account/settings/nonexistent.css`; the routing layer treats the `.css` suffix as a static asset, the application still serves the authenticated page, the cache sees a static extension and stores it as publicly cacheable; I request the same path and read the victim's account data. Modern variants defeated the naive extension fix: path normalization differences (semicolons, `%2f`, traversal-shaped suffixes like `/..%2faccount`), and the Cloudflare Cache Deception Armor bypass via path confusion. The test is one pair of requests and I run it on every authenticated target:

```
# as victim session:
GET /account/profile/poison.css    -> 200, my account data
# anonymous:
GET /account/profile/poison.css    -> 200, same body = deception confirmed
```

The defense is response-side, not route-side: authenticated responses must carry explicit `Cache-Control: no-store` (or `private`), because the absence of the header is precisely what delegates the decision to a cache with no knowledge of your session semantics. Route-side fixes -- extension blocklists, suffix filters -- are a wall with documented doors.

## The protocol frontier: smuggling into the key

The current frontier is protocol-level disagreement. HTTP/2-to-HTTP/1.1 downgrade creates H2.CL-class ambiguities where a smuggled request prefix poisons a shared cache key, so the payload lands on a victim's next request to that key -- poisoning delivered by request smuggling, invisible to every application-layer log. Hop-by-hop header manipulation against Akamai-class edge stacks removes headers one layer sees and another does not. My triage rule when a target is CDN-fronted: fingerprint first (Server and `X-Cache`/`X-Served-By` headers, behavior differences under GET vs HEAD, `Age:` behavior across repeat requests), then select the technique. The economics matter to the severity argument: poisoning without a chain is often Medium because purge and TTL bound the damage; poisoning that reaches script execution on the application origin, or deception that stores authenticated pages, is High to Critical, and the entire difference is what the cached content does next.

| Flaw class | Cache behavior | Origin behavior | Result | Typical severity |
|---|---|---|---|---|
| unkeyed header used in URL | ignores `X-Forwarded-Host` in key | builds links from it | stored XSS via cache | High |
| unkeyed header in security headers | same | reflects into CSP/CORS | control bypass, all users | High |
| extension-based cacheability | keys/stores on `.css` suffix | serves authenticated page | deception, PII theft | High-Critical |
| missing `Cache-Control` | decides alone | silent | any of the above | enabler |
| H2.CL downgrade ambiguity | parses framed request differently | parses smuggled prefix | key-targeted poisoning | Critical |

## Field note: the header that only existed in production

The best poisoning finding of my last year came from a difference no staging environment reproduces: production sat behind a CDN-injected `X-Forwarded-Proto` variant the staging cluster never saw, and the origin's session-cookie `Secure` logic trusted that header. A poisoned response with `X-Forwarded-Proto: http` served `Set-Cookie` without `Secure` into the cache, downgrading every subsequent visitor's cookie handling at that key. Nothing about it was visible in the application code review -- the vulnerable line was a platform-header assumption. It hardened my rule: cache attack surface is an artifact of the production request path, and the only honest test environment is the production edge, carefully.

## Defender section: what telemetry survives the poisoning

What remains observable when the class succeeds: the cache itself -- `Age`, `X-Cache: HIT`, and any behavioral difference between a poisoned response and a fresh origin render. The durable detection is canary-based: a headless client that periodically fetches a stable set of keys and diffs rendered resource URLs against the origin's expected values catches any poisoned entry within one TTL. Origin-side, alert on request headers your architecture never legitimately sends -- if no component should emit `X-Forwarded-Host`, any occurrence in access logs is adversarial by definition, and logging unkeyed headers (they are absent from default Nginx/Cloudflare log formats) is the prerequisite for every detection in this class. For deception, the signature is a cache HIT on a path containing an authenticated route's shape plus a static suffix -- one alert rule, near-zero false positives. And the structural control that ends the debate: treat `Vary` and cache-key definitions as reviewed configuration with change control, exactly like firewall rules, because the cache is a third party making trust decisions on your behalf with a key it chose. Audit the disagreement, because that gap is where the attacker writes into other people's sessions.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.

**A cache is a stranger making trust decisions with a key it chose -- your job is not to trust it less, it is to know exactly which of your inputs it never noticed.**
