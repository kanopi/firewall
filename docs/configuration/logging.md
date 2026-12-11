# Logging Configuration

The firewall uses [Monolog](https://github.com/Seldaek/monolog) for flexible logging, so any Monolog handler can be wired up through the `logger` key. Each entry under `logger` is a separate handler — combine as many as you need (file + Slack + email is a common pattern).

Each handler entry accepts:

- `class` — fully qualified handler class name (must implement `Monolog\Handler\HandlerInterface`).
- `args` — positional constructor arguments, in order.
- `formatter` *(optional)* — `class` + `args` for a `Monolog\Formatter\FormatterInterface` implementation, applied to that handler.

Log levels are passed as strings like `Monolog\Level::Info` (Debug, Info, Notice, Warning, Error, Critical, Alert, Emergency). Relative log file paths are resolved **relative to the YAML file** that declares them, whether or not the log file exists yet — so the same config logs to the same place under `php -S`, php-fpm, and cron.

That applies to the handlers that take a file path: `StreamHandler` and `RotatingFileHandler`, in the first argument or under its parameter name (`stream:` / `filename:`). Other handlers are left alone, because the first argument means something else — `SyslogHandler` takes an ident string, for instance. Stream URIs such as `php://stdout` are never rewritten.

> **Heads up:** several Monolog handlers require additional PHP extensions or third-party packages. Slack/IFTTT/Pushover/Telegram need `ext-curl`; `SendGridHandler` and `SymfonyMailerHandler` may require `composer require` of the relevant transport package. See the [Monolog handler docs](https://seldaek.github.io/monolog/doc/02-handlers-formatters-processors.html) for each handler's prerequisites.

!!! tip "Just need the logs somewhere?"

    This page is the reference — every handler, every option, and what each one costs. If
    you are wiring up a destination for the first time,
    [Send Logs Somewhere](../how-to/send-logs-somewhere.md) is the short version.

## File logging

Write every event to a flat file:

```yaml
logger:
  - class: Monolog\Handler\StreamHandler
    args:
      - /var/log/firewall/firewall.log
      - Monolog\Level::Info
    formatter:
      class: Monolog\Formatter\LineFormatter
      args:
        - "[%datetime%] [%level_name%] [%context.plugin%] %message% %context% %extra%\n"
        - "Y-m-d H:i:s"
```

## Rotating file logging

Rotate logs daily and keep the last seven days. Useful when StreamHandler files grow unbounded:

```yaml
logger:
  - class: Monolog\Handler\RotatingFileHandler
    args:
      - /var/log/firewall/firewall.log
      - 7                          # maxFiles to keep (0 = unlimited)
      - Monolog\Level::Info
```

## JSON-structured logging

Emit one JSON object per line — easy to ingest into Loki, ELK, Datadog, etc:

```yaml
logger:
  - class: Monolog\Handler\StreamHandler
    args:
      - /var/log/firewall/firewall.ndjson
      - Monolog\Level::Info
    formatter:
      class: Monolog\Formatter\JsonFormatter
```

## Syslog

Forward events to the host's syslog (handy on managed/cloud platforms that scrape syslog automatically):

```yaml
logger:
  - class: Monolog\Handler\SyslogHandler
    args:
      - firewall                   # ident / tag
      - user                       # facility — see below
      - Monolog\Level::Warning
```

> `SyslogHandler` accepts a facility *name* (string) such as `user`, `daemon`, `mail`, `auth`, `local0`–`local7`. The PHP `LOG_*` constants are integers that YAML cannot reference; passing the literal string `LOG_USER` triggers `UnexpectedValueException`. Stick to the lowercase names above.

## PHP error log

Pipe firewall events into the configured PHP `error_log` — useful in shared hosting or when you don't control filesystem paths:

```yaml
logger:
  - class: Monolog\Handler\ErrorLogHandler
    args:
      - 0                          # 0 = operating system, 4 = SAPI
      - Monolog\Level::Warning
```

## Database logging

Write every event to a table, so what the firewall did to traffic can be queried
instead of grepped. Monolog ships no generic SQL handler — its documentation tells
you to write your own — so this one comes from the library:

```yaml
logger:
  - class: "Kanopi\\Firewall\\Logging\\Handler\\DatabaseHandler"
    args:
      - table: firewall_log
        connection:
          driver: pdo_mysql
          host: db
          dbname: app
          user: "%env(DB_USER)%"
          password: "%env(DB_PASSWORD)%"
        level: Monolog\Level::Warning
        retention_days: 30
```

Unlike every other handler on this page, its `args` is a **single map** rather than a
positional list — there are too many knobs for positions to stay readable. The table is
created on first write if it does not exist.

`connection` is required. A handler without one has nowhere to write, so it disables
itself and says so in the PHP error log rather than failing the request:

```
Firewall log handler has no `connection` configured, so it can write nowhere and is disabled
```

If you already declare a connection for [database storage](storage.md), point both at the
same environment variables rather than repeating literal credentials:

```yaml
storage:
  type: "Kanopi\\Firewall\\Storage\\DatabaseStorage"
  config:
    connection: &db
      driver: pdo_mysql
      host: "%env(DB_HOST)%"
      dbname: "%env(DB_NAME)%"
      user: "%env(DB_USER)%"
      password: "%env(DB_PASSWORD)%"

logger:
  - class: "Kanopi\\Firewall\\Logging\\Handler\\DatabaseHandler"
    args:
      - table: firewall_log
        connection: *db
        level: Monolog\Level::Warning
```

A YAML anchor (`&db` / `*db`) keeps it to one declaration within a single file. An anchor
cannot cross a file boundary, so if `storage:` and `logger:` live in different
[included files](loading-and-includes.md), reference the value instead:

```yaml
logger:
  - class: "Kanopi\\Firewall\\Logging\\Handler\\DatabaseHandler"
    args:
      - table: firewall_log
        connection: "%config(storage.config.connection)%"
        level: Monolog\Level::Warning
```

`%config(...)%` is resolved after every file is merged, which is what gives it the reach an
anchor lacks. See [`%config(...)%`](environment-variables.md#config-reusing-a-value-from-elsewhere-in-the-config).

| Key | Default | What it does |
|---|---|---|
| `table` | `firewall_log` | Table to create and write to |
| `connection` | *(required)* | Doctrine parameters, or a `dsn:` |
| `level` | `Monolog\Level::Warning` | Minimum severity to record |
| `bubble` | `true` | Whether records continue to handlers below |
| `buffer` | `true` | Hold records in memory, write them in one go at shutdown (one statement per 66 records) |
| `buffer_limit` | `0` | Flush early once this many records are held (`0` = at shutdown) |
| `retention_days` | `0` | Delete rows older than this (`0` = keep forever) |
| `prune_probability` | `0.01` | Chance per flush of running that delete |
| `prune_batch_size` | `1000` | Rows that delete removes per statement |
| `prune_max_batches` | `10` | Most batches one flush runs, however much it wrote |

### The columns

The value of a table is what can be asked of it, so the eight context keys the firewall
puts on every record each get their own column, and so does the verdict. Everything else
lands in `context` as JSON, so nothing is lost.

| Column | Source |
|---|---|
| `id` | auto-increment |
| `logged_at` | record time, as a Unix timestamp |
| `level`, `level_value` | record level — separates "would have blocked" from "blocked" |
| `channel` | logger channel |
| `message` | record message |
| `request_id` | ties the several lines one request produces together |
| `client_ip` | the most queried column |
| `plugin_name` | `metadata.name`, or the plugin class's own — see the caveat below |
| `plugin_type` | the plugin class, which is stable where the name is not |
| `method`, `path`, `host` | what was asked for |
| `user_agent` | |
| `outcome` | what the firewall did: see [The `outcome` column](#the-outcome-column). `NULL` on records that are not a verdict |
| `context` | everything not promoted to a column, as JSON |

`logged_at`, `client_ip`, `plugin_type` and `plugin_name` are indexed, because every
question the table exists for is bounded by time, by address, or by rule. `plugin_name` is
indexed twice, once rule-first and once time-first, because "what has this rule done" and
"which rules did the most this week" each need the order the other doesn't:

```sql
-- Which rule has blocked the most clients this week?
SELECT plugin_type, COUNT(DISTINCT client_ip) AS clients
FROM firewall_log
WHERE logged_at >= UNIX_TIMESTAMP() - 604800
GROUP BY plugin_type
ORDER BY clients DESC;

-- Did anything match this rule at all since it was added?
SELECT COUNT(*) FROM firewall_log WHERE plugin_type = 'Kanopi\\Firewall\\Plugins\\GeoLocation';

-- The same two questions for a named rule, answered from the index alone.
SELECT plugin_name, COUNT(*) FROM firewall_log
WHERE logged_at >= UNIX_TIMESTAMP() - 604800
GROUP BY plugin_name;

SELECT COUNT(*) FROM firewall_log WHERE plugin_name = 'known-bad-ranges';

-- What did we do to this address before it complained?
SELECT logged_at, level, message, path FROM firewall_log
WHERE client_ip = '203.0.113.5' ORDER BY logged_at DESC;
```

### The `outcome` column

Every record that is a verdict carries one word saying which, so counting what a rule did
is a `GROUP BY` rather than a match on message text:

| `outcome` | Record | Level |
|---|---|---|
| `blocked` | `Request blocked by plugin` | warning |
| `blocklist` | `Repeat Offender`: a client already on the block list, refused | debug |
| `challenged` | `Sending challenge response` | warning |
| `redirected` | `Sending redirect response` | notice |
| `held` | `Request held` (tarpit) | info |
| `lockdown` | `Request refused: site is in lockdown` | warning |
| `recorded` | `Client recorded without being refused` | warning |
| `marked` | `Request marked` | info |
| `observed` | `Rule matched in observe mode - not enforced` | warning |
| `would_block`, `would_challenge`, `would_redirect`, `would_hold`, `would_blocklist` | the `(log mode)` lines of `global.mode: log` | warning |
| `would_lockdown` | the lockdown line, in `global.mode: log` | warning |

One record per request carries it: a block also writes `Sending blocking response`, and that
line has no outcome, so nothing is counted twice. The level column shows which of these the
default `level: Monolog\Level::Warning` keeps; lower `level` to keep the rest.

```sql
-- What did each rule do this week?
SELECT plugin_name, outcome, COUNT(*) AS requests
FROM firewall_log
WHERE logged_at >= UNIX_TIMESTAMP() - 604800 AND outcome IS NOT NULL
GROUP BY plugin_name, outcome
ORDER BY plugin_name, requests DESC;
```

An index on `(logged_at, plugin_name, outcome)` answers that from the index alone.

**Enforced challenges are logged at `warning` from 2.39.0.** They were `notice`, below this
handler's default level, so a site that relies on challenges could count its blocks,
observed matches and log-mode matches per rule, but not the challenges, which were often
the commonest verdict of all. Raising the level means more rows on a challenge-heavy site:
one per challenge served. The retention prune
[keeps pace with whatever is written](#retention), but a site that challenges heavily and
keeps a long `retention_days` should expect the table to grow accordingly.

**A table from before 2.39.0 has no `outcome` column** until
[`bin/firewall-migrate`](../how-to/schema-migrations.md) adds it. Until then, the first
verdict written finds the column missing, the row is written with the outcome inside
`context` instead, and the handler says so through the PHP error log, once per process. Nothing stops
being logged. Rows written before the migration are not backfilled: their outcome stays in
`context`, or for rows older than 2.39.0, in the message alone.

Values on the [redaction list](#sensitive-value-redaction) are replaced before the write,
not after. A table is a more durable place to leak a session cookie than a file that
rotates away.

> **`plugin_name` is only useful if you name your rules.** Without a
> [`metadata.name`](../plugins/index.md#metadataname-naming-a-rule) a plugin logs the name
> its *class* carries, so a config with four `IpAddress` entries writes `IP Address` in all
> four and no `GROUP BY` over that column means anything. Name them and the grouping
> becomes the one you actually want:
>
> ```yaml
> plugins:
>   - plugin: "Kanopi\\Firewall\\Plugins\\IpAddress"
>     response: block
>     metadata:
>       name: known-bad-ranges
> ```
>
> `plugin_type` stays the class either way, so it remains the stable column to group by
> when names are arbitrary or absent.

### Retention

Nothing prunes a log table on its own, and a table that only grows is a support ticket
six months out. `retention_days` sets the window; there are two ways to enforce it.

**Probabilistic, needs no scheduling.** `prune_probability` (default `0.01`) is the
chance that any given flush also runs the retention delete.

The delete runs in batches of `prune_batch_size` rows (default `1000`), and a flush that
wins the roll runs **enough batches to cover what it wrote**: `n / (prune_probability ×
prune_batch_size)` of them for a flush of `n` rows, rounded up. Since only one flush in
`1 / prune_probability` prunes, each one that does removes what all of them wrote, so the
table keeps pace with what is logged. A typical flush of a few records runs one batch.

`prune_max_batches` (default `10`) caps how many batches one flush runs. A single
unbounded delete of 2.17M rows took 26 seconds on MariaDB, inside a request, holding locks
on the table every other request was writing to. The cap keeps any one request well short
of that, at the cost of keeping up only while flushes average no more than
`prune_probability × prune_batch_size × prune_max_batches` records: **100 with the
defaults**. Past that, the handler logs a warning to the PHP error log, once per process:

```
firewall.log-handler.WARNING: Firewall log retention is behind: rows older than retention_days remain
```

**Run the script below once** whenever a backlog appears: after switching retention on,
lowering `retention_days`, or turning pruning back on. The request path then only has to
keep up with what is new.

**Scheduled, deterministic.** `bin/firewall-log-prune` does the same delete when you say
so, batch after batch until nothing is left, and reports how many rows went:

```bash
vendor/bin/firewall-log-prune config/firewall.yml --dry-run
vendor/bin/firewall-log-prune config/firewall.yml
```

| Option | What it does |
|---|---|
| `--days=N` | Prune to N days, ignoring each handler's `retention_days` |
| `--dry-run` | Report what would be deleted without deleting it |
| `--quiet` | Only report failures |

Set `prune_probability: 0` to leave pruning entirely to the script — nothing then touches
the table on the request path. On cron:

```cron
30 4 * * * cd /srv/app && vendor/bin/firewall-log-prune config/firewall.yml --quiet
```

### What this costs on the request path

A database insert is a synchronous round trip, and the requests that produce the most log
lines are exactly the ones under attack. Two defaults follow from that:

- **`level` defaults to `Warning`**, not `Debug`. At `Debug` this handler writes a row for
  every allowed request, which is a load test you did not mean to run.
- **`buffer` defaults to `true`.** Records are held in memory and written when the handler
  closes, which PHP does on a normal shutdown and on the `exit()` a blocking response ends
  on. They go in multi-row `INSERT`s of up to 66 rows, so a request that logged a dozen
  lines costs one round trip, not twelve. A fatal error skips destructors and loses the
  buffered records; `buffer: false` pays a round trip per record to avoid that.

No connection is opened until the first record is actually written, so a request that logs
nothing costs nothing.

If the log database is unreachable, the handler disables itself, reports once to the PHP
error log, and the firewall carries on enforcing. A log destination going down must not
take the firewall with it — which is also why the handler's own failures never route back
through the firewall logger.

### Schema changes

The table is created on first write. When a later release adds a column or an index, an
existing table does not gain it on its own — but it no longer has to be dropped to get it,
which was the old answer and cost you the history the table exists to hold.

The firewall notices and says so, once per worker:

```
firewall.WARNING: Database table is behind the schema this release declares
  {"table":"firewall_log","missing":["column severity_hint"],"remedy":"Run bin/firewall-migrate ..."}
```

[`bin/firewall-migrate`](../how-to/schema-migrations.md) adds what is missing. It only ever
adds — nothing is dropped, renamed or rewritten — so no run of it can lose a row.

The check behind that warning introspects the table, which costs more than it sounds, so it
runs on 1% of constructions rather than all of them. `schema_check_probability: 0` alongside
`prune_probability` turns it off and leaves the question to the script — see
[what the check costs](../how-to/schema-migrations.md#what-the-check-costs-and-why-it-is-sampled).

## Email alerts

Send an email when something critical happens. `NativeMailerHandler` uses PHP's `mail()` — no extra package required:

```yaml
logger:
  - class: Monolog\Handler\NativeMailerHandler
    args:
      - security@example.com       # to (string or list of recipients)
      - "Firewall Alert"           # subject
      - noreply@example.com        # from
      - Monolog\Level::Critical
```

For higher-volume alerting via SendGrid (requires `ext-curl`):

```yaml
logger:
  - class: Monolog\Handler\SendGridHandler
    args:
      - apikey                     # SendGrid API user (use "apikey" for API key auth)
      - "%env(SENDGRID_API_KEY)%"  # API key
      - noreply@example.com        # from
      - security@example.com       # to (string or list)
      - "Firewall Alert"           # subject
      - Monolog\Level::Critical
```

## Slack alerts

Post directly to a Slack channel through an [Incoming Webhook](https://api.slack.com/messaging/webhooks). Requires `ext-curl`:

```yaml
logger:
  - class: Monolog\Handler\SlackWebhookHandler
    args:
      - "%env(SLACK_WEBHOOK_URL)%" # webhook URL
      - "#security-alerts"         # channel override (or null)
      - "Firewall"                 # bot username
      - true                       # useAttachment
      - ":shield:"                 # iconEmoji
      - false                      # useShortAttachment
      - true                       # includeContextAndExtra
      - Monolog\Level::Warning
```

If you prefer the Slack Web API (legacy token-based handler):

```yaml
logger:
  - class: Monolog\Handler\SlackHandler
    args:
      - "%env(SLACK_BOT_TOKEN)%"   # Slack bot token
      - "#security-alerts"         # channel
      - "Firewall"                 # username
      - true                       # useAttachment
      - ":shield:"                 # iconEmoji
      - Monolog\Level::Critical
```

## Pushover (push notifications)

Send mobile push notifications via [Pushover](https://pushover.net/):

```yaml
logger:
  - class: Monolog\Handler\PushoverHandler
    args:
      - "%env(PUSHOVER_APP_TOKEN)%"  # application API token
      - "%env(PUSHOVER_USER_KEY)%"   # user/group key (string or list)
      - "Firewall Alert"             # notification title
      - Monolog\Level::Critical
```

## IFTTT webhooks

Trigger an [IFTTT Maker](https://ifttt.com/maker_webhooks) applet — useful for chaining custom automations (SMS, smart lights, voice assistants, etc.):

```yaml
logger:
  - class: Monolog\Handler\IFTTTHandler
    args:
      - firewall_alert             # event name configured in the IFTTT applet
      - "%env(IFTTT_MAKER_KEY)%"   # Maker webhook key
      - Monolog\Level::Error
```

IFTTT receives three values: `value1` = channel, `value2` = level name, `value3` = message.

## Telegram bot

Send messages to a Telegram channel or chat via a bot token:

```yaml
logger:
  - class: Monolog\Handler\TelegramBotHandler
    args:
      - "%env(TELEGRAM_BOT_TOKEN)%"  # bot token from @BotFather
      - "@my_security_channel"       # chat ID or @channel
      - Monolog\Level::Critical
```

## Per-handler severity thresholds

Each handler entry has its own `level` argument, so you can tune verbosity per destination. The pattern below writes every Info-and-above event to file but only escalates Critical events to email:

```yaml
logger:
  - class: Monolog\Handler\StreamHandler
    args:
      - /var/log/firewall/firewall.log
      - Monolog\Level::Info

  - class: Monolog\Handler\NativeMailerHandler
    args:
      - security@example.com
      - "Firewall Alert"
      - noreply@example.com
      - Monolog\Level::Critical
```

> Handlers that wrap other handlers (e.g. `FingersCrossedHandler`, `BufferHandler`, `FilterHandler`, `GroupHandler`) take a `HandlerInterface` as a constructor argument, which the YAML loader cannot construct recursively. To use those, build the logger programmatically with `Monolog\Logger` and inject it via `LoggingFactory::setLogger()` before calling `Firewall::create()`.

## Combining multiple handlers

You can stack any number of handlers — each entry under `logger` is independent. A common production setup tees everything to a file, surfaces warnings to syslog, and pages humans via Slack/Pushover only on critical events:

```yaml
logger:
  # Everything to file
  - class: Monolog\Handler\RotatingFileHandler
    args:
      - /var/log/firewall/firewall.log
      - 14
      - Monolog\Level::Info

  # Warnings and above to syslog
  - class: Monolog\Handler\SyslogHandler
    args:
      - firewall
      - user
      - Monolog\Level::Warning

  # Critical events ping the on-call channel
  - class: Monolog\Handler\SlackWebhookHandler
    args:
      - "%env(SLACK_WEBHOOK_URL)%"
      - "#security-oncall"
      - "Firewall"
      - true
      - ":rotating_light:"
      - false
      - true
      - Monolog\Level::Critical

  # And buzz a phone if no one acks
  - class: Monolog\Handler\PushoverHandler
    args:
      - "%env(PUSHOVER_APP_TOKEN)%"
      - "%env(PUSHOVER_USER_KEY)%"
      - "Firewall CRITICAL"
      - Monolog\Level::Critical
```

For the full catalogue of available handlers (Telegram, Mandrill, Loggly, Elasticsearch, Sentry via PSR, etc.), see the [Monolog handlers reference](https://seldaek.github.io/monolog/doc/02-handlers-formatters-processors.html).

## Sensitive Value Redaction

Conditional rules can match against any part of a request, including headers and cookies. At `debug` level the matched value is logged so you can see *why* a rule fired — which would otherwise write session cookies and API keys into your firewall log verbatim.

To prevent that, matched values for a set of variable names are logged as `[REDACTED]`. **This is on by default**, covering:

```
header.cookie
header.authorization
header.proxy-authorization
header.x-api-key
header.x-auth-token
header.x-csrf-token
header.x-session-token
cookie.*
```

Matching is case-insensitive, and a trailing `.*` makes the entry a prefix wildcard — `cookie.*` covers every individual cookie. Redaction applies to the logged value only; **rule evaluation always sees the real value**, so redacting a variable never changes whether a request is blocked.

Replace the list from PHP, before evaluation:

```php
use Kanopi\Firewall\Logging\LoggingFactory;

// Keep the defaults and add your own headers.
LoggingFactory::setRedactedVariables([
    ...LoggingFactory::getRedactedVariables(),
    'header.x-internal-token',
    'query.access_token',
    'post.password',
]);

\Kanopi\Firewall\Firewall::create([__DIR__ . '/firewall.yml'])->evaluate();
```

`setRedactedVariables()` **replaces** the list rather than appending to it, which is why the example above spreads `getRedactedVariables()` first. Passing an empty array turns redaction off entirely:

```php
// Everything gets logged verbatim. Only do this in local debugging.
LoggingFactory::setRedactedVariables([]);
```

Use the same dot-notation as your conditional rules (`header.*`, `cookie.*`, `query.*`, `post.*`). `LoggingFactory::shouldRedactVariable('header.cookie')` tells you whether a given name currently matches.

**Redaction only covers rule-match logging.** It does not scrub values that reach your log through other paths — the banning message, for instance, interpolates `{{ request.header.? }}` placeholders you write yourself. Don't put a secret-bearing header in a banning message and expect it to be redacted.

## Injecting Your Own Logger

By default the library builds its own Monolog `Logger` on the `firewall` channel from the `logger:` config. There are two ways to send firewall events to logging your application already owns.

**Option 1 — inject your handlers (recommended).** `class` accepts an *instantiated* `Monolog\Handler\HandlerInterface`, not just a class name. Because a YAML scalar cannot carry an object, pass it through [Dynamic Configuration Overrides](overrides.md):

```php
\Kanopi\Firewall\Firewall::create(
    [__DIR__ . '/firewall.yml'],
    ['[logger][0][class]' => $myMonologHandler]
)->evaluate();
```

This keeps everything the firewall logs — including the messages emitted *during* `create()` — flowing to your handler. It works whether or not your YAML declares a `logger:` section; index `0` is created if it does not exist. Entries you do declare are preserved, so `[logger][1][class]` adds a second handler alongside the first.

**Option 2 — replace the whole logger after construction.** `LoggingFactory::setLogger()` takes a Monolog `Logger` instance (not any PSR-3 logger):

```php
use Kanopi\Firewall\Logging\LoggingFactory;

$firewall = \Kanopi\Firewall\Firewall::create([__DIR__ . '/firewall.yml']);

// Must come *after* create() — see the note below.
LoggingFactory::setLogger($myMonologLogger);

$firewall->evaluate();
```

> **Ordering matters.** `Firewall::create()` always ends up calling `setLogger()` itself with a logger built from the `logger:` config, so a logger you install *before* `create()` is discarded. Install it after `create()` and before `evaluate()`. Startup messages (config loading, plugin registration, trusted-proxy warnings) are emitted during `create()` and will still go to the YAML-configured logger — which is why Option 1 is the better choice if you need those too.

`LoggingFactory::logger()` returns whichever logger is currently in effect, and `LoggingFactory::logMessage($level, $message, $context)` writes to it — useful from a custom plugin.
