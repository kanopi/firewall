# Preset Changelog

What each shipped rule set **blocks**, and when that changed.

This is separate from the library's [`CHANGELOG.md`](../CHANGELOG.md) on purpose. Presets
ship *inside* the package, so `composer update` can change what gets blocked on a production
site without a single line of your configuration changing. An operator pinned to a minor
line still needs to know that `malicious-requests.yml` grew forty new patterns — and that is
not a library change, so it does not belong in the library's changelog.

Each rule set carries `# Preset-Version: N` in its header. Bump it in the same commit that
changes what the preset matches.

## What counts as a change worth a version

Bump the version when the set of traffic affected changes:

- a rule added, removed, or widened
- a pattern made stricter or looser
- a `response` changed (`block` → `challenge`, say)
- a `weight` change that alters which rule wins

Not a version bump: comments, formatting, a `name` added to a rule for the log, or anything
else that leaves the matched traffic identical.

---

## Not a version: every rule is named

**2.40.0**: every rule in a shipped preset now has a `metadata.name` (#512). Matched traffic is
unchanged, so no Preset-Version moves, as the rules above say. What changes is what the rule
is **called**: the log's `plugin_name`, the `rule` label on decision metrics, lint and doctor
findings, and `{{block.rule}}` on a block page that uses it.

| Preset | Was called | Now called |
|---|---|---|
| `ai-answer-engines.yml` | `Url` | `ai-answer-engines` |
| `ai-crawlers.yml` | `Url` | `ai-crawlers` |
| `ai-crawlers-challenge.yml` | `Url` | `ai-crawlers-challenge` |
| `drupal.yml` | `Url` | `drupal` |
| `drupal-admin.yml` | `Url` | `drupal-admin` |
| `malicious-requests.yml` | `VulnerabilityScore` | `malicious-requests` |
| `malicious-urls.yml` | `Url` | `malicious-urls` |
| `rate-limiting.yml` | `RateLimit` | `rate-limiting` |
| `search-bots.yml` | `Url` | `search-bots` |
| `wordpress.yml` | `Url` | `wordpress` |

`honeypot.yml` and `headless-browsers.yml` were already named. The `example-*` files' rules are
named too, as an example to copy.

If a dashboard, alert or log query filters on `plugin_name = 'Url'` (or the metric's `rule`
label) to find preset traffic, change it to the new names. Rows logged before the upgrade keep
the old value. A rule of your own with one of these names now draws the linter's "Two rules are
named" warning; rename yours.

## Version 2

**2026-09-30**: WordPress's rules match wherever WordPress is installed (#420).

| Preset | What changed |
|---|---|
| `wordpress.yml` | Every path rule matches WordPress's files and directories **at any depth**, on a segment boundary, instead of only at the site root. It now also covers a subdirectory install (`/blog/wp-login.php`), core in its own directory (`/wp/wp-login.php`), and both. **Widened:** `readme.html` and `license.txt` are blocked at any depth, not only at the root, and `wp-includes/*.php` and `wp-content/uploads/*.php` wherever those directories sit. **Narrowed:** `wp-admin` and `wp-login` now need a segment boundary after them, so `/wp-login-help/` (a post slug) is no longer blocked, while `/wp-login.php` and `/wp-admin/…` still are. |
| `search-bots.yml` | The back-end exclusion matches WordPress's `wp-admin`, `wp-login`, `wp-json` and `xmlrpc` at any depth, so a verified crawler's allow no longer covers `/wp/wp-login.php` or `/blog/wp-admin/`. Drupal's paths stay root-anchored. |

A site already at the root sees one difference: a path that only *started* with `wp-login` or `wp-admin`, such as a post slug, is no longer blocked.

## Version 1

**2026-09-11** — the baseline. Every shipped rule set starts here.

Versioning begins with this release (2.25.0). Version 1 is "whatever the preset contained
when versioning was introduced" rather than a reconstruction of its history — the history
before this point is in the git log, and pretending otherwise would be inventing a record.

| Preset | What it does |
|---|---|
| `ai-answer-engines.yml` | Blocks AI answer-engine and summariser crawlers |
| `ai-crawlers-challenge.yml` | Challenges AI training crawlers instead of blocking them |
| `ai-crawlers.yml` | Blocks AI training and dataset crawlers |
| `drupal-admin.yml` | Blocks Drupal `/admin` and authentication routes |
| `drupal.yml` | Drupal hardening: version disclosure, installer routes, build artefacts |
| `headless-browsers.yml` | Refuses headless browsers that name themselves in the user agent (Lightpanda, HeadlessChrome, PhantomJS), without banning the address (added 2.39.0) |
| `honeypot.yml` | Paths no legitimate client fetches; anything that does earns a durable block from its next request (added 2.26.0) |
| `malicious-requests.yml` | Vulnerability scoring for SQLi, XSS, RCE, traversal, scanners |
| `malicious-urls.yml` | URL-pattern blocks for known-bad paths |
| `rate-limiting.yml` | Per-path rate limits across auth, API, admin, forms, static assets |
| `search-bots.yml` | Allows verified search crawlers past block rules |
| `wordpress.yml` | WordPress endpoint hardening |

Not versioned, and why:

| File | |
|---|---|
| `config.yml`, `challenge-pantheon.yml`, `logging-pantheon.yml` (retired), `storage-pantheon.yml` | Configure infrastructure, not enforcement — changing them cannot change which traffic is affected |
| `example-*.yml` | Documentation. Not meant to be included in a real configuration |
