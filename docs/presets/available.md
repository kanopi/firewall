# Available Presets

Every rule in a shipped preset carries a `metadata.name`, so lint findings, doctor output, metrics and the log's `plugin_name` say which preset a rule came from. A rule set's single rule is named after its file without `.yml` (`ai-crawlers`, `wordpress`, `malicious-requests`, and so on). Before 2.40.0 only `honeypot` and `headless-browsers` were named, and the rest were logged by plugin class (`Url`, `VulnerabilityScore`, `RateLimit`).

## Honeypot

`honeypot.yml` — paths no legitimate client has any reason to fetch: private keys,
credentials, repository metadata, database dumps left in a docroot. A client that requests
one is written to the block list and refused **from its next request onward**, while the
request that sprang the trap is served normally so the scanner learns nothing.

Read the preset's header before enabling it. A false positive here is a ban, not a refused
request — allowlist your own security scanners first, and keep these paths out of your
sitemap.

It deliberately excludes every path the other shipped presets already block (`/.git/`,
`/.env`, `/wp-config*`). A honeypot on a path something else refuses is not a honeypot.

[Catch a scanner with a honeypot](../how-to/recipes.md#catch-a-scanner-with-a-honeypot)

## `malicious-requests.yml` (Recommended)

**Advanced vulnerability scoring system** that detects and blocks malicious requests based on multiple risk factors. This is the most comprehensive preset and provides protection against:

- **SQL Injection**: All major variants including union-based, time-based, and error-based attacks
- **Cross-Site Scripting (XSS)**: Script tags, event handlers, protocol handlers, and HTML injection
- **Command Injection**: Shell operators, system commands, and code execution patterns
- **Path Traversal**: Directory traversal, sensitive file access, and null byte injection
- **Remote Code Execution (RCE)**: PHP execution, obfuscated code, and eval patterns
- **Web Shells**: Detection of common backdoor files and signatures
- **File Upload Exploits**: Dangerous file extensions and upload bypass attempts
- **XXE Injection**: XML external entity attacks
- **SSRF Attacks**: Server-side request forgery attempts
- **Template Injection**: Detection of template engine exploitation
- **Attack Tools**: Automated scanners (SQLMap, Nikto, Nmap, etc.)
- **Geographic Patterns**: Optional country/ASN-based scoring (requires GeoIP)

**Features**:
- Multi-factor risk scoring system
- Configurable thresholds (low, medium, high, critical, extreme)
- Progressive ban durations (1 hour to 7 days)
- 50+ attack pattern signatures
- Support for GeoIP-based country and ASN scoring

**Requirements**: None (GeoIP optional for enhanced detection)

## `rate-limiting.yml`

**Production-ready rate limiting** configuration to protect against abuse and resource exhaustion:

- **Authentication Protection**: Brute force prevention for login, password reset, and registration
- **API Rate Limits**: Graduated limits for public, authenticated, and admin API endpoints
- **WordPress Specific**: XML-RPC, wp-admin, wp-cron, and AJAX endpoint protection
- **Form Protection**: Contact forms, comments, search, and upload limits
- **Static Assets**: Relaxed limits for CSS, JS, and images
- **Webhooks**: Optimized limits for payment processors and integrations
- **Health Checks**: High limits for monitoring endpoints
- **Smart Defaults**: 60 requests/minute for general traffic

**Storage Options**:
- Redis (recommended for production/distributed)
- Database (MySQL/PostgreSQL)
- File (single server)
- PSR-6 Cache (Symfony, etc.)

**Rate Limits Include**:
- Login: 5 attempts per 5 minutes
- Password Reset: 3 attempts per 10 minutes
- API: 100 requests per minute
- Homepage: 120 requests per minute
- XML-RPC: 10 requests per minute
- Static Assets: 500 requests per minute

**Requirements**: Redis, Database, or File storage configured

📖 **[RATE-LIMITING-REFERENCE.md](../reference/rate-limiting.md)** documents every rule in this preset — the exact limit and window for each path, why it was chosen, storage backend comparisons, customization recipes, and a troubleshooting guide for limits that fire too early or never fire.

## `wordpress.yml`

WordPress-specific blocking rules including:

- **Admin & Login**: `/wp-admin/*`, `/wp-login.php`
- **XML-RPC**: `/xmlrpc.php` (DDoS target)
- **Core Files**: Direct access to WordPress system files
- **Sensitive Files**: `wp-config.php`, logs, backups
- **Uploads**: PHP execution in uploads directory
- **Security**: Version control files, debug logs, attack patterns

**Note**: REST API (`/wp-json/`) is commented out by default.

## `drupal.yml`

Drupal hardening that is safe on any site, Drupal 7 through 11:

- **Version disclosure**: `/CHANGELOG.txt`, `/core/*.txt`, `/README.md`, `/web.config` — the files that tell a scanner exactly which core version to target
- **Installer and recovery routes**: `/core/install.php`, `/core/update.php`, `/core/authorize.php`, `/core/rebuild.php`, and the unprefixed Drupal 7 forms
- **Settings and services**: `settings.php`, `settings.local.php`, `services.yml` across single-site and multisite — served as *text*, credentials included, whenever PHP stops executing
- **PHP under the files directory**: the upload-then-request path, covering `.php`, `.phtml`, `.phar`, `.inc` and numbered variants
- **Private files**: `/sites/*/files/private/`, reachable only when the docroot is misconfigured — and when it is, everything Drupal thought was private is public
- **Configuration export**: `/config/sync/`, a full inventory of enabled modules and their settings
- **Build artefacts**: `composer.json`, `composer.lock`, `package.json`, `/vendor/`, `/.git/`, `.env`, `.ddev/` — a leaked lock file is a shopping list of known CVEs
- **Development routes**: `/devel`, `/admin/config/development`, core test directories, `phpunit.xml`

**Deliberately not blocked**: `/core/misc/*` and `/core/assets/*` (core serves its CSS and
JavaScript from there), uploaded media under `/sites/*/files/`, public user profiles at
`/user/<id>`, and `/.well-known/` for certificate renewal.

**Does not touch `/admin` or `/user/login`** — that is [`drupal-admin.yml`](#drupal-adminyml).

## `drupal-admin.yml`

Drupal's administrative and authentication surface:

- **Admin interface**: `/admin` and everything under it, including
  `/admin/reports/status`, which discloses the version and module list
- **Authentication**: `/user/login`, `/user/register`, `/user/password`, `/user/reset/*`,
  and their language-prefixed forms (`/es/user/login`)
- **Content authoring**: `/node/add`, `/node/*/edit`, `/node/*/delete`

!!! danger "This preset locks people out. That is what it is for."
    Including it without an allow rule above it means **nobody can log in**, editors
    included. Pair it with an `IpAddress` allow entry at a lower weight:

    ```yaml
    configs:
      - "{presets_dir}/drupal.yml"
      - "{presets_dir}/drupal-admin.yml"

    plugins:
      - plugin: "Kanopi\\Firewall\\Plugins\\IpAddress"
        response: allow
        weight: -200          # ahead of the preset's blocks
        enable: true
        config:
          - 203.0.113.0/24    # office
          - 198.51.100.7      # VPN egress
    ```

    Or change `response: block` to `response: challenge` in your own copy, so an
    interstitial replaces the refusal. That needs a
    [`challenge:` section](../plugins/challenges.md) configured.

**Blocks `/user` but not `/user/<id>`** — public profiles keep working, which is why the
authentication routes are named individually rather than blocking the `/user` prefix.
## `search-bots.yml`

Lets the crawlers you want indexing you past the rules that would otherwise catch them.
`automated:true`, vulnerability scoring, rate limits and an AI-crawler block all catch
search engines too, and a site that quietly stops being indexed usually finds out weeks
later from a traffic graph.

Covers Googlebot and its variants, bingbot, Slurp, DuckDuckBot, Applebot, Baiduspider,
YandexBot, Naverbot, Seznambot and Qwantify. Runs at weight `-200`, ahead of every block
and challenge entry.

!!! danger "An allow rule is a bypass, and a user agent is trivially forged"
    `response: allow` short-circuits evaluation entirely — an allow match means no block,
    no challenge, no rate limit, nothing. `Googlebot` in a User-Agent header is a skeleton
    key, and setting one is a single `curl -A` flag.

    **This preset is therefore scoped.** The allow applies to public content only; the
    administrative and authentication surface is excluded, so a forged crawler gets a pass
    on your blog posts and still meets the firewall at `/wp-admin` and `/user/login`.

    The excluded paths cover where WordPress and Drupal put their back ends. If yours lives
    elsewhere, add it to the second rule.

### Stronger options

In increasing order of correctness:

1. **This preset** — scoped by path. Cheap, and enough for most sites.
2. **Verify by address.** Google, Bing and Apple publish crawler IP ranges. Pair this with
   an `IpAddress` allow fed by those and require both. Correct, and needs a
   published-lists story to be practical.
3. **Verify by reverse DNS**, which is what the search engines actually document — reverse
   lookup, then forward-confirm. The library has no mechanism for this today.

### What is deliberately not in the list

**SEO tooling** — `AhrefsBot`, `SemrushBot`, `DotBot`, `MJ12bot`, Screaming Frog. Those are
legitimate for a site's own team and pure cost for everyone else, so allowing them is a
different decision from "keep my pages in search results".

**The `-Extended` training variants.** `Applebot-Extended` contains the string `Applebot`,
so a substring match would otherwise vouch for the training crawler while you were trying
to allow the Siri and Spotlight one. The preset excludes anything carrying `-Extended`, and
there is a test for it.

## AI Crawler Presets

Three presets, two lists, and one decision to make twice — because "AI crawler" covers two
populations with very different costs.

**Training and dataset crawlers** fetch pages to build corpora. Blocking them costs you
nothing in traffic. **Answer engines** fetch a page because a user just asked a question
about it, then cite it — several of them send referral traffic and put your pages in front
of people actively looking for what you publish.

The lists live as data beside the presets (`presets/lists/*.txt`) and are read through
[rule sources](../configuration/sources.md), so they can be reviewed as lists, consumed by
anything else that wants them, and updated without waiting on a release.

### `ai-crawlers.yml`

Blocks training and dataset collection: `GPTBot`, `ClaudeBot`, `CCBot`, `Google-Extended`,
`Applebot-Extended`, `Bytespider`, `Amazonbot`, `Meta-ExternalAgent`, `Diffbot` and others.
The safer half of the question — start here.

### `ai-crawlers-challenge.yml`

The same list, served an interstitial instead of a refusal. Friction rather than a hard no.

!!! warning "Requires a configured `challenge:` section"
    `response: challenge` needs `challenge.secret` and a provider, and the firewall refuses
    to start without them. See [Challenge Responses](../plugins/challenges.md). Use
    `ai-crawlers.yml` if you have not set that up.

### `ai-answer-engines.yml`

Blocks `PerplexityBot`, `ChatGPT-User`, `OAI-SearchBot`, `Claude-User`, `YouBot`,
`DuckAssistBot` and similar.

!!! danger "This one has a traffic cost"
    Blocking answer engines is a business decision, not a security one. Measure before you
    make it — run in log mode for a week and look at what they are actually doing:

    ```yaml
    global:
      mode: log
    ```

    `mode: log` is **global**. It stops every other rule from enforcing too, so do it
    deliberately on staging or during a quiet window rather than leaving it on. There is no
    log-only *preset*, precisely because a file you include alongside your other rules
    should not be able to switch enforcement off for all of them.

### What these cannot do

User-agent matching is a courtesy, not a control. Anything that wants to ignore it changes
its UA string and never appears again. These presets stop well-behaved crawlers that
identify themselves honestly; they do not stop scraping. Pair them with `robots.txt`, which
several of these do honour.

### Do not confuse these with search indexing

`Google-Extended` is training; **`Googlebot` is search indexing**, and blocking it
deindexes the site. Likewise `Applebot-Extended` versus `Applebot`, which powers Siri and
Spotlight. Neither preset touches the search crawlers, and there are tests asserting that.

## `headless-browsers.yml`

Refuses headless browsers that name themselves in the user agent: **Lightpanda**, **HeadlessChrome** and **PhantomJS**. Two production Drupal sites wrote this rule by hand after their logs showed Lightpanda in force, one of them about 124,000 requests in a day from about 122,000 addresses, 98% of which sent one request. A per-address rate limit can't touch traffic like that; matching the user agent stops it cheaply.

```yaml
configs:
  - "{presets_dir}/headless-browsers.yml"
```

- **Refused, not banned.** The rule sets `metadata.record: false`. Checking the user agent costs nothing on every request, so a ban adds no protection, and against one request per address it would only write a storage row per address that never returns.
- **Only browsers that announce themselves.** Puppeteer and Playwright in headful mode, Chrome's new headless mode (Chrome 112+, which sends an ordinary Chrome user agent) and anything that changes its user agent aren't caught.
- **HTTP libraries are deliberately left out.** `curl`, `python-requests` and `Go-http-client` often belong to legitimate integrations (monitoring, payment callbacks, feeds), so blocking them is a per-site decision.
- **With a challenge rule on the same paths, the challenge wins.** Challenge rules run before block rules, and Lightpanda runs JavaScript, so it can solve a challenge. Add the negated condition to the challenge rule in a `type: AND` group; `firewall-check --lint` reports the overlap. See [A challenge rule beats a block rule on the same request](../reference/evaluation-order.md#a-challenge-rule-beats-a-block-rule-on-the-same-request).

`malicious-requests.yml` scores `/headless|phantom|selenium|puppeteer/i` at 10, below its lowest blocking threshold of 40, and doesn't know Lightpanda. The two can be used together.

## `malicious-urls.yml`

Blocks common malicious PHP files, attack patterns, and suspicious URLs including:

- **Environment Files**: `.env`, `wp-config.php`, configuration files
- **Malicious PHP Files**: Known backdoor and shell file names (alfa.php, c99.php, etc.)
- **Generic Attack Files**: Common exploit file names at root level
- **WordPress Paths**: Comprehensive WordPress endpoint blocking
- **Shell/Backdoor Patterns**: Known webshell file names and patterns
- **Code Execution**: Query and POST parameter injection attempts
- **Suspicious Extensions**: `.exe`, `.bat`, `.cmd`, `.sh` files

**Note**: `.well-known` directory is NOT blocked by default (required for SSL cert validation).

## Pantheon Platform Presets

Two presets wire the firewall into [Pantheon](https://pantheon.io)'s environment rather than adding rules. A third, `logging-pantheon.yml`, is [retired](#logging-pantheonyml-retired). How each behaves when included off-platform matters:

| Preset | Included off-platform |
|---|---|
| `storage-pantheon.yml` | **Connects to `db:3306` as `db`/`db`.** Those are the `%env(safe:…)%` fallbacks, and they are DDEV's credentials, so under DDEV it uses the local database. Anywhere else the connection fails and `Firewall::create()` throws `StorageConnectionException` |
| `challenge-pantheon.yml` | **Nothing goes wrong.** A `STYXKEY_` cookie name and the `altcha` provider work anywhere |

Include `storage-pantheon.yml` behind an environment check rather than unconditionally in a config shared with local development, unless that development happens under DDEV.

### `storage-pantheon.yml`

Points blocked-client storage at the site's own MySQL database, pulling credentials out of the JSON in `$_SERVER['PRESSFLOW_SETTINGS']`:

```yaml
configs:
  - presets/storage-pantheon.yml
```

Every value uses the `safe:` env processor with a fallback, so a missing or malformed `PRESSFLOW_SETTINGS` resolves to DDEV's `db`/`db`@`db:3306` instead of throwing while the configuration loads. A fallback is silent: if a value comes out as `db` on Pantheon, the variable was set but could not be read. See [Environment Variables in YAML](../configuration/environment-variables.md) for the processor syntax.

Tables are created automatically on first connection, using the `DatabaseStorage` defaults `firewall_storage` and `firewall_offenses` (this preset does not override the names — add `storage_table` / `offenses_table` under `config` if you need different ones). Database storage is the right choice on Pantheon because it is shared across application containers, unlike file storage on the ephemeral local filesystem.

### `logging-pantheon.yml` (retired)

**Retired in 2.39.0 ([#500](https://github.com/kanopi/firewall/issues/500)). It no longer configures anything: remove the include.**

It wrote every firewall event to `/files/private/firewall.log`. On Pantheon `/files` is a network filesystem, and the writes were synchronous, at `INFO`, and heaviest during an attack, so logging slowed and hung the requests the firewall was protecting. Off Pantheon it stopped the firewall from starting.

The file still ships, empty, because deleting it would be worse: an include naming a missing file is a load error, and a site with `require_config: true` would refuse to start after one `composer update`. Every load of it now reports a warning, in the log at startup, in `firewall-doctor` and in the linter:

```
This file is retired and no longer configures anything. logging-pantheon.yml wrote to
Pantheon's slow /files filesystem on the request path and has been retired (#500). ...
```

To keep a record of what the firewall did, log to the site database through the connection `storage-pantheon.yml` already opens. The handler holds a request's records and writes them in one statement at the end, and disables itself rather than failing the request if the database is down:

```yaml
configs:
  - presets/storage-pantheon.yml

logger:
  - class: "Kanopi\\Firewall\\Logging\\Handler\\DatabaseHandler"
    args:
      - table: firewall_log
        connection: "%config(storage.config.connection)%"
        level: Monolog\Level::Warning
        retention_days: 30
```

See [Database logging](../configuration/logging.md#database-logging).

### `challenge-pantheon.yml`

Makes the challenge rules you already have work behind Pantheon's Global CDN. It adds no rules:

```yaml
configs:
  - presets/challenge-pantheon.yml

challenge:
  secret: '%env(FIREWALL_CHALLENGE_SECRET)%'   # still yours to set
```

It sets two keys:

- **`cookie_name: STYXKEY_fw_challenge_pass`.** The CDN strips every cookie whose name does not
  start with `STYXKEY_` (or one of a few session prefixes) before the request reaches PHP. With
  the default `fw_challenge_pass`, the pass a visitor earns never comes back, and they are
  challenged again on every request. `firewall-doctor` reports an unprefixed pass cookie when
  `PANTHEON_ENVIRONMENT` is set and a rule challenges.
- **`provider: altcha`.** The visitor does nothing, the browser pays a proof of work, and a
  solution works once. Not `math`, the default, whose question is in the page.

Only requests that miss the CDN cache reach PHP, so only they can be challenged. Put challenge
rules on what misses the cache anyway: search, query strings, POSTs, logged-in paths. The
interstitial itself is sent uncacheable.

**The prefix fragments the cache.** Pantheon keys its edge cache on each `STYXKEY_` cookie's
value, and a pass is unique per visitor, so a visitor who has passed misses the cache on every
page that receives the pass. The preset leaves the cookie at `Path=/`, which is today's
behaviour; set `challenge.cookie_path` to where your challenge rules are, and pages outside it
stay cached. See [The pass cookie and the CDN cache](../how-to/hosting.md#the-pass-cookie-and-the-cdn-cache).

## Composed Preset

### `config.yml`

A convenience bundle that pulls in the two URL-pattern presets together:

```yaml
configs:
  - presets/config.yml    # == malicious-urls.yml + wordpress.yml
```

Use it when you want both rule sets and no rate limiting or vulnerability scoring. For anything more selective, include the individual presets so the composition is visible in your own config.
