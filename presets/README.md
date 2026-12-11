# Firewall Presets

This directory contains pre-configured firewall rule sets (presets) that can be
included in your main configuration to block common attack patterns and
malicious requests.

**Full preset documentation:
[Presets](../docs/presets/index.md)**

| Page | Covers |
|---|---|
| [Available Presets](../docs/presets/available.md) | What each shipped preset blocks, including the Pantheon platform presets |
| [Using Presets](../docs/presets/usage.md) | Including, combining, and overriding presets; storage and GeoIP options |
| [Tuning & False Positives](../docs/presets/tuning.md) | Regex delimiters, the generic PHP block, and common false positives |
| [Testing Presets](../docs/presets/testing.md) | `curl` commands to verify each preset is doing its job |
| [Custom Presets](../docs/presets/custom.md) | Writing your own reusable rule sets |
| [Rate Limiting Reference](../docs/reference/rate-limiting.md) | Every rule in `rate-limiting.yml`, with the reasoning behind each limit |

## Versions

Each rule set carries `# Preset-Version: N` in its header, and
[`CHANGELOG.md`](CHANGELOG.md) records what changed about **what it blocks** at each version.

That is deliberately separate from the library's own changelog. Presets ship inside the
package, so `composer update` can change what gets blocked on a production site with no
change to your configuration — and that is not a library change, so it would not show up
there.

```console
$ grep Preset-Version vendor/kanopi/firewall/presets/drupal.yml
# Preset-Version: 1 — see CHANGELOG.md in this directory for what has
```

## Files in this directory

| File | Purpose |
|---|---|
| `malicious-requests.yml` | Vulnerability-scoring rules for SQLi, XSS, RCE, traversal, and scanners. The recommended starting point. |
| `malicious-urls.yml` | URL-pattern blocks for known-bad paths. |
| `rate-limiting.yml` | Per-path rate limits across auth, API, admin, forms, and static assets. |
| `wordpress.yml` | WordPress-specific hardening. |
| `honeypot.yml` | Paths no legitimate client has any reason to fetch — a client that does is recorded and refused from its next request. Read the header before enabling. |
| `drupal.yml` | Drupal hardening: version disclosure, installer routes, build artefacts, PHP under the files directory. Safe for any Drupal site. |
| `drupal-admin.yml` | Blocks Drupal's `/admin` and authentication routes. Locks people out by design — pair it with an allow rule. |
| `search-bots.yml` | Allows search engine crawlers past your block rules — scoped to public content, not the admin surface. |
| `ai-crawlers.yml` | Blocks AI training and dataset crawlers. Reads `lists/ai-crawlers.txt`. |
| `ai-crawlers-challenge.yml` | The same list, served an interstitial instead. Needs a `challenge:` section. |
| `headless-browsers.yml` | Refuses headless browsers that announce themselves: Lightpanda, HeadlessChrome, PhantomJS. Refuses without banning. |
| `ai-answer-engines.yml` | Blocks AI answer engines. Has a referral-traffic cost — measure first. |
| `lists/*.txt` | Curated data the presets above read through `metadata.sources`. |
| `storage-pantheon.yml` | Storage wiring for Pantheon-hosted sites. |
| `logging-pantheon.yml` | **Retired in 2.39.0** (#500): configures nothing and warns on every load. Remove the include. |
| `challenge-pantheon.yml` | Challenge wiring for Pantheon-hosted sites: a `STYXKEY_` pass cookie the CDN forwards, and `altcha`. |
| `config.yml` | Convenience bundle of the two URL-pattern presets (`malicious-urls.yml` + `wordpress.yml`). No rate limiting or vulnerability scoring. |
| `example-*.yml` | Worked examples referenced from the docs. |

## Quick start

```yaml
# firewall-config.yml
configs:
  - "{presets_dir}/malicious-requests.yml"

storage:
  type: "Kanopi\\Firewall\\Storage\\FileStorage"
  config:
    storage_file: /var/log/firewall/blocked.data
```

`{presets_dir}` expands to this directory inside `vendor/`, so the include works
regardless of your vendor layout.

## Editing these docs

The pages above are built from [`docs/presets/`](../docs/presets/). Change the
Markdown there, not this file. See
[Writing Documentation](../docs/contributing/documentation.md).
