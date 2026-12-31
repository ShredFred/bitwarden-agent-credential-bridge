# Public browser preflight contract (offline)

The offline checker calls the v5 browser policy validator. It never starts
a browser, contacts a site or reads credentials. Phase 17 stays loopback-only.
The report always has `allowed: false`, `authorization_ready: false` and
`live_test_executed: false`.

Run `node scripts/inspect-public-browser.mjs` with a local JSON object on
standard input, up to 16 KiB. The following example generates that input
from the tracked synthetic policy and prints the missing checks.

```sh
node -e "const policy=require('./policies/sample-fake-browser-login.json'); policy.login_origin='https://portal.example.invalid'; console.log(JSON.stringify({enabled:true,policy,request:{url:policy.login_origin+'/api/me',method:'GET',redirected:false},checks:{}}))" | node scripts/inspect-public-browser.mjs
```

The `checks` object accepts booleans for `dns_and_network_boundary`,
`redirect_and_subresource_containment`, `form_binding`, `challenge_stop`,
`read_scope` and `exposure_tests`. Absent or false fields appear in
`missing`. All six must be true for `offline_complete: true` and exit 0.
Every other outcome exits 1. These declarations are operator notes only.
The CLI never outputs the profile, URL, or any of the input text.

A disabled policy is refused by default. Synthetic validation supports an
exact canonical HTTPS origin on the default port and a finite list of exact
read paths with no parameters, fragments, encoded or dot segments, or userinfo.
Only GET is modeled and every redirect is refused. No implicit subdomain
matching, wildcard, or landing-page fallback exists.

Before any future live gate, separately prove browser-level egress enforcement
before navigation (including redirect hops, private-address resolution,
subresources, service workers, WebSockets and popups), exact binding to the
verified first-party form and read scope, human intervention for MFA/CAPTCHA,
and exposure tests for the entire browser and bridge boundary. This matcher
does not check DNS or satisfy any of those requirements. Do not connect real
vault resolution. Test the containment first with synthetic endpoints.
