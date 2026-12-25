# Hostile FAQ — the questions HN and r/netsec should ask

Written before launch, against ourselves. Every number below is from
the frozen corpus (`frozen-numbers.json`, `methodology.md`,
`stats-audit.md`, frozen 24 Dec 2026). If an answer here ever
disagrees with those files, those files win and this page is a bug —
the claim-lint test in `test/faq.test.mjs` exists to catch exactly
that.

Sample label, repeated because it matters: **Sourcegraph+GH-discovered
public corpus, popular-repo biased** (snapshot-weighted median 1,729
stars; 3,129/4,625 snapshots from repositories with 1,000+ stars).
Counts in that sample with exact denominators. Not an ecosystem rate.

## "You found zero zero-click trifectas. Isn't this a nothingburger?"

The zero is the finding, and we report it as one: **Tier 1 zero-click
0/3,478 classified snapshots, plus 7 quarantined snapshots
(6 repositories) unverified**, headline denominator 3,485, worst case
7/3,485 ≈ 0.20% if every quarantined snapshot were Tier 1. We do not
round that up into a scarier claim. What the scan did find is the
boring exposure underneath: Tier 2 mutable-default execution
205/3,485 = 5.88%, Tier 0 directly dangerous 11/3,485 = 0.32%, and
10 trifecta-capable repositories whose approval state is unknown.
The tool exists so your config is checked before the zero stops
being zero in your repository, not because we measured an outbreak.

## "Popular-repo biased sample — so the numbers are meaningless?"

They are meaningful for exactly one thing: what these 3,485 core-live
snapshots (1,723 repositories) contained. Selection was
Sourcegraph+GitHub discovery, 0 forks, 0 repositories under 5 stars,
0 of our own. That biases toward maintained, visible projects —
plausibly cleaner than the long tail, plausibly more complex. We do
not know the direction, so we claim no direction. Sensitivity by
star bucket and by weighting is in `stats-audit.md`.
Anyone quoting our 5.88% as "the rate for MCP configs" is misquoting
us, and this page is the correction.

## "7 quarantined snapshots — what are you hiding?"

Rows matching a secret-token pattern. Their bodies are never
excerpted, never tier-analysed, and never identified, because
publishing enough detail to identify them would hand out a target
list. That is why the Tier 1 zero is always written
0/3,478 classified + 7 quarantined unverified, never as an
unqualified zero over 3,485, and why the worst case 7/3,485 ≈ 0.20%
is printed next to it. Quarantine total across the full corpus is
9/4,625 snapshots, appendix only. Coordinated disclosure for the
verified live findings is owner-gated and private; aggregates are
all that will ever be public.

## "8 of your 11 Tier 0 are curl-pipe-shell in docs. Docs don't execute."

Correct, and stated up front everywhere: **8/11 Tier 0 are
curl-pipe-shell install instructions** in rulefiles. A rulefile is
instructions an agent reads and may act on, which is why it is in
scope at all — but it is not the same severity as a config that
executes on launch, and our tier copy says so. The other three:
1 mutable remote import, 1 dangling claimable npm reference (name
withheld under the disclosure lock), 1 plaintext secret environment
value (value never recorded). If you discount the 8, Tier 0 is
3/3,485. We would rather you do that arithmetic with our numbers
than trust a headline.

## "Pinning a version doesn't fix exfiltration. Are you selling that?"

No. **Pin ≠ exfil fix**, in the UI, the CLI, the fix engine, and
here. Pinning breaks the supply-chain path (mutable code re-resolving
at launch); it does nothing to a capable chain that reads private
data and posts it out. The fix engine proves this in its own output:
`pin-packages` breaks the supply-chain path and honestly does not
break the exfil path. Exfil is addressed by approval gating and an
exact-origin egress allowlist, and even then the capability legs
remain — the fix breaks the path, it does not delete the tools.

## "Approval unknown — so those 10 are probably fine / probably zero-click?"

Neither. Approval state is three-valued everywhere in this project:
auto-approved only on explicit evidence, approval-required on an
explicit empty allowlist, approval-unknown when the config is silent.
Unknown is never collapsed into either neighbour. The 10
trifecta-capable repositories have all three legs (private read,
untrusted ingest, outbound sink) and no explicit auto-approval
evidence, so they are not Tier 1 and are never described as
zero-click — and "clean" would be just as false. What a given client
does by default is client behaviour the config does not state; we
report what the config states.

## "The replay is synthetic. Isn't the killcam theatre?"

It is a demonstration, labelled as one on every frame:
`SYNTHETIC HONEYPOT REPLAY — NOT WILD TELEMETRY`,
`agent_mode: deterministic_replay`. No live model was injected; a
scripted deterministic agent drives a real local MCP stdio honeypot
(localhost only, synthetic canary). Vulnerable: 47 sink bytes, 1 post.
Fixed: identical payload blocked, 0 bytes, benign control 14 bytes /
HTTP 200, redirect to the sink blocked, mutated tool schema refused
before the call. The trace proves the wire behaviour of the chain
and the fix. It proves nothing about how often a real model would
follow the poisoned instruction, and we claim nothing there.

## "What's your false-positive rate? One number."

There isn't one honest number; precision is stratified, never
pooled. Blind adjudication: Tier 0 census 11/11, wildcard census
10/10, random other-Tier-2 sample 29/30 (population 195), weighted
precision 97.0% with exact finite-population 95% CI 85.6–99.5%.
The censuses are revisited-after-fix strata, not held-out
corpus-wide precision, and `stats-audit.md` says so. The sole
sample false positive was a plaintext-HTTP remote flag that was
substantively correct; the failure was redaction insufficiency in
the adjudication packet, not the rule. False-positive reports have
a dedicated issue template because we expect more.

## "And false negatives? Recall?"

Unmeasured. Clean means no rule fired — 3,262/3,485 clean — not
"safe". Novel phrasings, obfuscated instructions, and client-side
defaults the config never mentions are all outside what a static
config scan can see. Zero-width/bidi/tag obfuscation is flagged by
class when present, but a clean scan is a statement about our rules,
not about your repository. The shield says "0 lethal chains" only
for a complete scan with zero Tier 0/1/2 findings, and a truncated
scan renders grey "scan incomplete", never green.

## "Why not name the repositories? Sunlight, etc."

Because several findings are live and exploitable as published:
verified live secrets and dangling claimable package names across
4 distinct repositories. Naming them before disclosure would be
handing out targets, and the anti-diff lock (no corpus excerpts, no
hashes, no slugs, shingle-overlap checked) exists so our own
artifacts cannot be diffed back to them. Disclosure drafts are
prepared and owner-gated; nothing has been sent yet, and we say
that plainly rather than implying a process that has not happened.
Aggregates with exact denominators are the public record.

## "Dangling npm names — claimable by anyone? Prove it."

137 unique packages checked against the registry; 2 dangling
claimable (1 core-live, 1 nonlive; names withheld), 6 broken scoped
names that are not hijackable, disjoint registry-404 total 8/137.
Offline scans never guess this: without the explicit opt-in
registry check, dangling status is reported unknown. We have not
registered the names ourselves — squatting them "defensively"
without the maintainers' involvement creates its own trust problem,
so that decision sits with disclosure, not with a land grab.

## "You tell people not to run unpinned npx, via npx. Really?"

Yes, and the irony is the point of the provenance work: the release
pipeline is OIDC trusted publishing with provenance attestation, no
long-lived token, SHA-pinned actions, zero runtime dependencies, no
install hooks, and a clean-room tarball smoke test. The web app
needs no install at all and runs client-side. If you run the CLI,
pin it — our own fix engine would flag the unpinned form, including
ours.

## "What does the scanner upload? Privacy?"

Nothing by default. The CLI is offline unless you explicitly opt in
to registry checks. The web app scans pasted/dropped content
client-side with zero fetch; the only network it can make is the
explicit `?r=owner/repo` loader fetching known config paths from
GitHub raw/API hosts, no token, credentials omitted. No cookies, no
storage, no analytics. Secret values are never echoed in text, JSON,
SARIF, diffs, or traces — that is test-asserted, including planted
secrets in hostile inputs. The GitHub Action runs in your CI with
`contents: read`; SARIF upload is opt-in.

## "Your --fix will break my config / invents pins."

It invents placeholders and labels them as such. A floating ref
becomes an exact placeholder pin (provenance: unknown), which the
analyzer then flags as an unresolved placeholder — a placeholder fix
is never silently clean, and the shield stays yellow until a real
immutable pin replaces it. Caller-supplied pins are validated;
ranges, tags, and `latest` are rejected with a manual action.
Wildcard auto-approve becomes an explicit empty allowlist, with the
prior names noted for deliberate re-add. The display diff is
redacted and labelled do-not-apply; the applyable content is
separate. Manifest re-pinning after drift is refused without
explicit, specific approval — never automatic.

## "Wildcard auto-approve depends on the client. Tier 2 is inflated."

10/3,485 snapshots carry wildcard auto-approve settings. Whether a
given client honours that spelling is client behaviour; the config
declaring it is the finding, and it is Tier 2 (mutable/unsafe
default), not Tier 1, unless the full capable chain plus explicit
auto-approval on every invoked tool is present. Documentation
mentions of auto-approve do not fire the rule — only actual
settings/commands, a precision fix from the audit round.

## "Official quickstarts: 3/8 Tier 2. Are you blaming vendors?"

The benchmark is 8 distinct primary copy-paste server examples from
5 official pages, fetched 24 Dec 2026: clean 5/8, Tier 2 3/8 (all
unpinned `npx`), Tier 0 0/8, Tier 1 0/8. Eight examples are not a
vendor ranking and no vendor is named. The separate official-owner
corpus slice is Tier 2 4/169 all-frame, 2/148 = 1.35% core-live.
The point is narrow: copy-paste defaults teach mutable execution,
and pinning the example costs the docs one version string.

## "Isn't this just mcp-doctor / existing scanners rebranded?"

The engine underneath is our own `@omnilertlab/mcp-doctor` rules,
extended with parsers, capability graph, drift detection, fix
engine, and replay. We make no measured superiority claim against
other scanners — no head-to-head benchmark exists, so none is
quoted. The differentiator we can defend is the combination:
exact-denominator corpus numbers with the zero reported as a zero,
three-valued approval semantics, and a replay that shows the chain
and the fix on the wire. Judge it on those.

## "Why should anyone star / trust a brand-new repo?"

They shouldn't, on faith. Check the things that are checkable:
`REPRODUCE.md` reruns the aggregates, the test suite is the claim
list, provenance attestation binds the package to the workflow, and
this FAQ pre-answers the hostile questions with denominators.
Stars are asked for once, in the README, with no fake engagement —
if the numbers above don't earn it, the honest answer is to not
star it.

## Hostile-review matrix

| Attack | Verdict | Where answered |
|---|---|---|
| Zero Tier 1 = nothingburger | Concede the zero, publish worst case 7/3,485 ≈ 0.20% | §1 |
| Biased sample | Concede bias, exact denominators, no ecosystem rate | §2 |
| Quarantine = hiding | Anti-diff lock, qualified zero, disclosure owner-gated | §3, §10 |
| Docs curl-pipe-shell ≠ execution | Concede, 8/11 stated up front, 3/3,485 arithmetic shown | §4 |
| Pin sold as exfil fix | Pin ≠ exfil fix, fix engine proves path separation | §5 |
| Unknown collapsed either way | Three-valued approval, never upgraded, never cleared | §6 |
| Synthetic replay = theatre | Watermark every frame, wire proof only, no model claim | §7 |
| Pooled precision | Stratified 11/11, 10/10, 29/30, weighted 97.0% CI 85.6–99.5% | §8 |
| Clean = safe | Recall unmeasured, truncated never green | §9 |
| Name the repos | Live targets, disclosure first, aggregates only | §10 |
| Dangling names unproven | 2/137 claimable, 6 broken scoped, names withheld | §11 |
| Unpinned-npx irony | OIDC provenance, zero deps, pin us too | §12 |
| Uploads / telemetry | Offline default, client-side web, no secret echo | §13 |
| Fix invents pins | Placeholder labelled, never silently clean | §14 |
| Wildcard is client-dependent | Tier 2 declaration finding, docs mentions excluded | §15 |
| Vendor blame | 8 examples, 5/8 clean, no ranking, no names | §16 |
| Rebrand of existing scanners | No superiority claim, no benchmark quoted | §17 |
| Trust a new repo | Reproduce it, read the tests, check provenance | §18 |
