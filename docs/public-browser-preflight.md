# Public browser preflight contract (offline)

This is a pure policy matcher. It is not wired into the Bridge browser,
a launcher, request interception, or a credential resolver. Phase 17 remains
loopback-only. A match never asserts live authorization.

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
