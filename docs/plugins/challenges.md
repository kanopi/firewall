# Challenge Response Type

`response: challenge` serves an interstitial (a CAPTCHA-style proof-of-effort page) when a plugin matches, instead of rejecting the request outright. A visitor who solves the challenge is issued an HMAC-signed pass token that short-circuits any future `response: challenge` plugin served by the same provider, until the token expires.

The pass token is:

- **Signed** with the configured `challenge.secret` (HMAC-SHA256) so it cannot be forged.
- **IP-bound** — the token only verifies for the same client IP that solved the challenge. A request with no client address therefore cannot pass a challenge: its pass never verifies. That fails closed on purpose — see [a request with no client address](ip-address.md#a-request-with-no-client-address).
- **Audience-bound** — the token carries an `aud` claim and only verifies against the instance that issued it. See [Scoping tokens across instances](#scoping-tokens-across-instances).
- **Provider-bound** — the token carries a `prv` claim and only satisfies rules served by the provider that issued it. See [Per-plugin providers](#per-plugin-providers).
- **Delivered two ways** — as an `HttpOnly; Secure; SameSite=Strict` cookie *and* as a value the interstitial JS writes to `localStorage` so SPA callers can attach it to XHRs via a custom header (defaults to `X-Firewall-Challenge`).
- **Expires** after `metadata.default_expiration_time` seconds for the matched plugin, falling back to `challenge.ttl` and then to `3600`. See [How long a pass lasts](#how-long-a-pass-lasts).

!!! tip "Setting one up for the first time?"

    This page is the reference — how the pass token works, what each provider costs you,
    and the interface to write your own. To just get a challenge running, start with
    [Add a Challenge](../how-to/add-a-challenge.md).

## How long a pass lasts

```yaml
challenge:
  provider: math
  secret: '%env(FIREWALL_CHALLENGE_SECRET)%'
  ttl: 3600     # the default for rules that name no lifetime, and the ceiling for every rule
```

| | |
|---|---|
| Where the number comes from | `metadata.default_expiration_time` → `challenge.ttl` → `3600` |
| A rule asking for more than `challenge.ttl` | Clamped to it, and logged at `warning` when the rule fires |
| A lifetime posted back by the interstitial | Clamped to the same ceiling |
| A lifetime *below* the ceiling | Honoured — asking for less is asking for less exposure |

The cookie and the token always carry the same lifetime. A cookie outliving its token means a visitor sending something the firewall rejects with no way to tell why.

### The client does not choose it

The lifetime has to travel with the visitor, because the submission arrives at `challenge.path` rather than at the protected URL — by then nothing in the request says which rule sent them, so `metadata.default_expiration_time` is not knowable. That is why it rides in the interstitial, and why the fix was never "stop reading it".

As of 2.32.0 it rides in the **signed** `provider_token` instead of the form field beside it:

```
challenge_provider = math|900.k8Hs3...        ← signed; this is what decides
ttl                = 900                       ← still rendered, no longer believed
```

So the number the firewall resolved survives the round trip without the client being asked for it. `challenge.ttl` still clamps what comes back, because the ceiling may have been lowered while the page was open — a ceiling that applied only to values the client sent would be a ceiling with a gap in it.

!!! note "An interstitial rendered before 2.32.0 still works"

    Those carry the provider name alone, and are accepted for one minor: the posted `ttl` is used, clamped by `challenge.ttl` exactly as in 2.30.0 and 2.31.0. Without that, every visitor who happened to be mid-solve when the deploy landed would be refused.

    The same fallback covers a custom provider that builds `provider_token` itself rather than echoing the one it was handed.

`getRenderContext()['ttl']` is unchanged and still means what it meant — hosts rendering their own page in `mode: exception` read it.

### Why it is a ceiling and not just a default

The lifetime is not known when a solution is verified. The submission arrives at `challenge.path`, not at the protected URL, so the rule that matched — and therefore its `default_expiration_time` — is long gone by then. That is why the value rides in the interstitial's form.

Which means it is posted by the client. Before `challenge.ttl` there was a floor under that value and no ceiling on it: solve one challenge, post `ttl=999999999`, and the pass token short-circuits every `response: challenge` rule served by that provider for the next thirty-one years. The token is HMAC-signed, so it is *valid* — the signature covers the lifetime the client asked for.

Two things follow that are worth knowing:

- **Raising `challenge.ttl` raises the ceiling for everything.** A single rule needing a long pass sets the limit every other rule is measured against, because verification cannot tell them apart. If one route genuinely needs a day-long pass and the rest should not, give it its own instance with its own `audience`.
- **Tokens already issued are not revoked by lowering it.** They are stateless and signed, so an outstanding long-lived pass stays valid until it expires — see [Withdrawing a pass](#withdrawing-a-pass) for the two levers that take one away without rotating the secret.

`firewall-check --lint` reports a challenge rule whose `default_expiration_time` exceeds `challenge.ttl`, so a rule that does not do what it says shows up in CI rather than one request at a time in a log.

## Where the pass is sent

The pass cookie is set with `Path=/` by default, so the browser sends it with every request to the site for as long as the pass lasts. Usually that costs nothing. Behind a CDN that **keys its cache on the cookie's value**, it costs a lot: every visitor who has passed a challenge gets their own copy of every page they visit, which is a cache miss each time. Pantheon's `STYXKEY_` cookies are exactly that; see [Pantheon](../how-to/hosting.md#the-pass-cookie-and-the-cdn-cache).

`challenge.cookie_path` (since 2.40.0) scopes the cookie, so the browser sends it only where challenges are:

```yaml
challenge:
  cookie_path: /search    # sent to /search and /search/…, not to /searching or /
```

- **It has to cover every challenged page.** The pass is checked where a challenge rule matches; a page outside the path never receives it. So it suits challenge rules that share a prefix (`/search`, `/api`), and not a site with challenge rules in several unrelated places.
- **It fails safe.** When a visitor solves a challenge for a page outside `cookie_path`, the pass is set for `/`, as without the option, and a `warning` is logged: *Pass cookie set for the whole site: the challenged page is outside challenge.cookie_path*. A pass that never came back to the page that asked for it would challenge the visitor on every request. If you see that line, widen the path or narrow the rule.
- **It must start with `/`** and hold no spaces, commas or semicolons. Anything else stops the firewall from starting, and `bin/firewall-check --lint` reports it as an error. A trailing slash is ignored.
- **In `mode: exception`,** set your cookie's path from `ChallengeSolvedException::getCookiePath()`; see [Error Handling](../reference/error-handling.md).

The pass token is the same either way, and a pass sent in `challenge.header_name` is unaffected.

## The status it is sent with

The interstitial is sent as **200** by default. `challenge.status_code` sends it with another status:

```yaml
challenge:
  status_code: 429    # any HTTP status, 100–599; 200 by default
```

The reason is billing. Some hosts count a 200 from PHP as a visit, so a challenge stops the bot without stopping the bill. Pantheon counts a visit for each IP address and user agent per day that gets a 200-level response from PHP, and says 400-level responses don't count toward plan limits ([Measuring Site Traffic](https://docs.pantheon.io/guides/account-mgmt/traffic/measure)). Under a crawl from rotating proxy addresses, every address served an interstitial is a visit.

Any status from 100 to 599 is accepted. These are the ones that make sense for a challenge:

| Status | Means | `Retry-After` | Billing on Pantheon |
|---|---|---|---|
| `200` | The page is here (the default) | — | Counted |
| `403` | Forbidden | — | Not counted: a 400-level response |
| `429` | Too many requests: come back later | `60` | Not counted: a 400-level response |
| `503` | Unavailable for now: come back later | `60` | Not stated: Pantheon's page doesn't cover 500-level responses |

What to weigh:

- **Most people are unaffected.** Desktop and mobile browsers show the page with a 4xx or 5xx status, so a visitor still sees the challenge, solves it and gets the pass. Some clients don't: an embedded webview in another app, or a client that treats any non-2xx response as an error, may show its own error instead, and that visitor can't solve the challenge. If your challenge rules can catch people using such an app, test it, or keep 200. The status affects only the interstitial; once a visitor has passed, they get the site's own responses.
- **Crawlers read the status.** A 403 says forbidden. A 429 or 503 says come back later, and a crawler that keeps getting one slows down and eventually drops the URL from its index. That's what you want for the bots you challenge. But a challenge rule that catches a search engine you want indexed now does that harm sooner than a 200 interstitial would, so check that your challenge rules leave those crawlers out.
- **Check your CDN or proxy.** One in front of the site may treat a non-2xx response differently: replace the body with an error page of its own, or retry it. The interstitial is already sent with `Cache-Control: no-store`. Pass a challenge once through the real stack after changing the status.
- **429 is the usual choice** for a bot-facing challenge: it's a 400-level response, so Pantheon doesn't bill it, and it carries `Retry-After`. The WordPress plugin's `exception` mode sends 503 with `Retry-After: 60`; set `503` to match it exactly.

`Retry-After` is sent with 429 and 503 only, and is 60 seconds unless `challenge.retry_after` says otherwise:

```yaml
challenge:
  status_code: 503
  retry_after: 300    # seconds; 0 sends no Retry-After
```

A larger value asks a crawler that honours it to stay away longer. A browser ignores it, so a person who reloads isn't made to wait. It has to be a whole number of seconds, 0 or more.

For `status_code`, anything that isn't an integer from 100 to 599 stops the firewall from starting, and `bin/firewall-check --lint` reports it as an error.

Other statuses are allowed but can break the challenge, so test one before you rely on it:

- **1xx, 204 and 304** carry no page, so there's nothing for the visitor to solve.
- **A 3xx** without a `Location` header is a response a browser may not render.
- **401** asks the browser for credentials.
- **Other 5xx statuses** may be replaced by your CDN's own error page.

**In `mode: exception`,** send the status from `ChallengeRequiredException::getStatusCode()`, and `Retry-After` from `getRetryAfter()` when it's above 0; see [Error Handling](../reference/error-handling.md). A host that hard-codes 200 keeps sending 200 whatever is configured.

## Withdrawing a pass

A pass token is stateless and HMAC-signed, so once issued it is accepted until its own `exp`. That is the property the design is built on — no shared session store, horizontal scaling for free — and it means rotating `challenge.secret` was, until 2.30.0, the only way to stop one being accepted. It re-challenges **every** legitimate visitor holding a pass in order to withdraw one.

Two levers, both off by default. A deployment that never revokes anything should pay nothing for the ability.

### A line in time: `challenge.passes_valid_from`

```yaml
challenge:
  passes_valid_from: "2026-09-16 12:00:00 UTC"   # or a unix timestamp
```

Every pass issued before that moment stops being accepted. One config value, no storage, nothing per token — which makes it the blunt-but-not-nuclear middle, and the right reach for the likeliest case: *a long TTL was configured by mistake and noticed a week later.*

It is compared against the token's `iat` claim, added in 2.30.0. **A pass minted before that claim existed is withdrawn by any cutoff**, because it cannot be dated — which is the right way round: the passes most worth withdrawing this way are exactly the ones issued before the firewall was fixed. Nothing changes for a deployment that never sets the key.

A value that cannot be read as a moment in time is a startup failure rather than a silent fallback to "off". An operator who set this believes outstanding passes were withdrawn.

### One pass: `challenge.revocable`

```yaml
challenge:
  revocable: true      # consult the revocation list on an otherwise-valid pass
```

```console
$ bin/firewall-challenge firewall.yml --inspect=eyJpcCI6...
Pass token:
  address:  203.0.113.9
  provider: math
  issued:   2026-09-16 12:04:11 UTC
  expires:  2026-09-16 13:04:11 UTC
  nonce:    af2f100884fa35c3281b6d1db727b8fd

$ bin/firewall-challenge firewall.yml --revoke-nonce=af2f1008… --reason="abusing the pass"
Revoked af2f100884fa35c3281b6d1db727b8fd until 2026-09-16 13:04:11 UTC.
```

Keyed by the token's `nonce`, which the payload has always carried, so this reaches passes already in the wild. Records are written with the token's remaining lifetime and disappear when it would have expired anyway, so the list trims itself and is bounded by the longest TTL in play.

| | |
|---|---|
| Cost when off | Nothing. The store is never consulted |
| Cost when on | One storage read, and only on a token that has already passed every other check |
| Where it is stored | The same backend as the block list, under `fw_challenge_revoked:`, hashed |
| Getting the nonce | `--inspect` a token, or read `pass_nonce` off the `Challenge solution accepted` log line |

The `Challenge solution accepted` line carries `pass_nonce` and `pass_expires` for exactly this: grep it by address and you have what a revocation needs, without retrieving a token out of somebody's browser.

!!! warning "Revoking is not blocking"

    Blocking an address refuses a client. Revoking withdraws an *exemption* a client earned, which is the opposite direction and does not follow from it. `bin/firewall-block` is the other tool, and both read the real store.

```console
$ bin/firewall-challenge firewall.yml [action] [options]

  --inspect=TOKEN    Decode a pass: address, provider, issued, expires, nonce
  --revoke=TOKEN     Withdraw that pass, until its own expiry
  --revoke-nonce=N   Withdraw by nonce, for when the log is what you have
  --restore=NONCE    Put a revoked pass back
  --status=NONCE     Whether a nonce is currently revoked, and why

  --expires=EPOCH    With --revoke-nonce: when the token expires. Defaults to
                     now plus `challenge.ttl`, which no live pass outlasts
  --reason=TEXT      Recorded alongside a revocation
  --json             Machine-readable output
```

Restoring is possible because the token was never changed — only the record saying to refuse it. That is also why `--revoke` cannot outlive the pass: a revocation is held for the token's remaining lifetime and no longer.

## A notice on the challenge page

In `mode: block` the challenge page is the library's, so this is how a site tells a visitor
something (#421):

```yaml
challenge:
  notice: "Having trouble? Email help@example.com and quote the time you saw this."
  # or several lines:
  # notice:
  #   - "Having trouble? Email help@example.com."
  #   - "We are migrating servers until 18:00 UTC."
```

For a line that depends on the request, add it from a `RequestChallenged` listener (see
[Decision events](../how-to/decision-events.md)). The motivating case is a pass cookie that
never comes back. The visitor solves the challenge, their browser or an edge cache doesn't
return the cookie, and they're challenged again with nothing to say why. Set your own
short-lived marker cookie when they solve, then:

```php
public function onChallenged(RequestChallenged $event): void
{
    $cookies = $event->getRequest()->cookies;

    if ($cookies->has('my_solved_marker') && !$cookies->has('fw_challenge_pass')) {
        $event->addNotice('Your browser did not send back the verification cookie, so you are being asked again. Check that cookies are allowed for this site.');
    }
}
```

- **Plain text.** Every notice is escaped when the page is written; it can't add markup.
- **Order.** `challenge.notice` first, then listener notices in the order they were added.
- **Every built-in provider** shows them above the form, in a `role="status"` region.
- **A custom provider** gets them as `notices` in the render context. Read them with
  `InterstitialRenderer::notices($context)`, and escape them if you write the page yourself.
- **In `mode: exception`,** they're in `ChallengeRequiredException::getRenderContext()`, and
  `renderInterstitial()` includes them.
- **A refused submission** is answered with a fresh challenge carrying `challenge.notice`.
  No `RequestChallenged` is dispatched for it, so listener notices aren't added there.
- **Pantheon:** its edge only forwards cookies whose names match its own patterns. Start
  `challenge.cookie_name`, and your marker's name, with `STYXKEY_`, or neither comes back.
  [`presets/challenge-pantheon.yml`](../presets/available.md#challenge-pantheonyml) sets the
  cookie name, and `firewall-doctor` reports one without the prefix on Pantheon.

## Wording, language and styling

The page's title, heading, intro, button, error message, language and CSS are set under
`challenge.page` (#451). Every key is optional, and an unset key keeps the built-in page:

```yaml
challenge:
  page:
    lang: fr-CA
    title: "Vérification requise"
    heading: "Vérification rapide"
    intro: "Merci de confirmer que vous êtes humain."
    button: "Continuer"
    error_message: "La vérification a échoué. Réessayez."
    styles: |
      .card { border-top: 4px solid #0b5; }
      button { background: #0b5; }
    stylesheet: /themes/custom/site/firewall.css
```

| Key | Default | |
|---|---|---|
| `lang` | `en` | The page's `lang` attribute. A language tag: `en`, `fr-CA`, `zh-Hant-TW` |
| `title` | `Verification required` | The browser tab's title |
| `heading` | `Quick verification` | The heading on the card |
| `intro` | the provider's own | The line under the heading |
| `button` | `Continue` | The submit button's label |
| `error_message` | the provider's own | Shown when a submission is refused |
| `styles` | *none* | CSS added after the built-in rules, so yours win at equal specificity |
| `stylesheet` | *none* | A `<link rel="stylesheet">`, after the built-in CSS |

- **Text is plain text,** escaped when the page is written, like a notice. It can't add
  markup.
- **`styles` is CSS,** written as is, and it can't contain a closing `style` tag, which would close
  the block. A logo goes here, as a `background-image`, or in your stylesheet.
- **`stylesheet` is a path on this site** (`/css/firewall.css`) or an `https:` URL. A
  protocol-relative `//host/...` URL, `http:`, and other schemes are refused.
- **A value that can't be used stops the firewall starting** with a `ConfigurationException`
  naming every problem, as long as any rule uses `response: challenge`. That includes an
  unknown key, so a typo like `buton` gets reported, not ignored. `firewall lint` reports the
  same problems before you deploy.
- **The widget's own text** (ALTCHA's "I'm not a robot", Turnstile's and reCAPTCHA's) comes
  from the widget, not from this page. ALTCHA's "Fetching a new one…" retry message is
  also still English.
- **The block and lockdown pages** are built on the same card and stylesheet, so the
  same `styles` and `stylesheet` theme them. See
  [Block and lockdown pages](../configuration/global.md#block-and-lockdown-pages).
- **A custom provider** gets the values as `page` in the render context. Pass
  `ChallengePage::fromContext($context)` to `InterstitialRenderer::render()` as `page`, and
  it is applied and escaped for you.
- **In `mode: exception`,** `ChallengeRequiredException::getRenderContext()['page']` has
  the validated values, for a host rendering its own page, and `renderInterstitial()`
  applies them.

### Colours

Every colour on the built-in pages is a CSS custom property (#454). Set the ones you want
in `styles`, or in your stylesheet, and every rule using them changes on the challenge,
block and lockdown pages alike:

```yaml
challenge:
  page:
    styles: ":root { --fw-accent: #0b8f5a; --fw-accent-hover: #087448; --fw-accent-disabled: #9fd3bd; }"
```

| Property | Default | Used for |
|---|---|---|
| `--fw-bg` | `#f5f6f8` | The page behind the card |
| `--fw-text` | `#1a1a1a` | Body text and the heading |
| `--fw-card` | `#fff` | The card |
| `--fw-card-shadow` | `rgba(0,0,0,0.08)` | The card's shadow |
| `--fw-muted` | `#555` | Paragraphs: the intro and the block page's message |
| `--fw-accent` | `#1f6feb` | The button |
| `--fw-accent-hover` | `#1858c4` | The button under the pointer |
| `--fw-accent-disabled` | `#9bb8e6` | The button before a widget has a token |
| `--fw-accent-text` | `#fff` | The button's label |
| `--fw-error` | `#b42318` | The error line under the button |
| `--fw-notice-bg`, `--fw-notice-border`, `--fw-notice-text` | `#fff8e6`, `#d4a017`, `#3d2e00` | [Notices](#a-notice-on-the-challenge-page) |
| `--fw-input-border` | `#ccc` | The math provider's answer box |

These names are the supported way to theme the pages. Selectors like `.card` and
`button` still work in `styles`, but they belong to the markup and can change between
releases. A [`template`](../configuration/global.md#your-own-template) brings its own CSS,
so these don't apply to it.

## Single-use solutions

A stateless provider verifies a solution purely from the posted payload, so the same payload keeps verifying until it expires. For a proof-of-work challenge that quietly defeats the point: an attacker solves one challenge and hands the payload to as many clients as they like, each minting its own IP-bound pass token, and the per-solve cost is amortised to nothing.

Providers can opt out of that by implementing `Kanopi\Firewall\Challenge\SingleUseSolutionInterface`, which hands the firewall an identifier for the solution in the current request. The firewall records it in the configured storage backend and refuses any later submission carrying the same identifier. `altcha` and, since 2.40.0, `math` implement this; a solved payload is accepted exactly once.

Two consequences worth knowing:

- **The challenge flow now writes to storage.** Records are small (one per solved challenge) and expire on their own when the underlying challenge would have gone stale. With `InMemoryStorage` they do not survive the process, so use a shared backend if you serve challenges from more than one worker.
- **Spending a solution is one atomic step.** Every built-in storage backend implements `AtomicAddInterface`, so of two submissions of one solution arriving in the same instant, exactly one passes. Before 2.39.0 the check was a read and then a write, and posting one solution in parallel turned it into several passes (#486). A [custom storage](../how-to/custom-storage.md#optional-an-atomic-add) that does not implement the interface gets that read-then-write, which still closes reuse over seconds or minutes. If the store cannot be asked at all, the solver is let through rather than everyone being refused for the length of the outage.
- **A refused submission needs a fresh challenge, not a retry.** The payload in the page is spent, so clicking Continue again re-posts something that cannot succeed. Every single-use provider therefore recovers on failure: `turnstile` and `recaptcha` reset their widgets, which fetches a new token from the remote service. `altcha` cannot do that — its challenge is embedded in the page, so resetting the widget re-solves the same one — and instead sends the visitor back to the page they wanted, which serves a new interstitial. If you write a single-use provider, give it a `submit_failure` snippet that does one or the other; without one, a single refusal locks the visitor out until they reload.

- **A cached interstitial breaks this for everyone.** A cache that serves one copy of the interstitial gives every visitor to that URL the same challenge. The first to solve it spends it, and everyone after is refused and sent back to the same cached page. The firewall sends `Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0`, with `Pragma`, `Expires`, `Surrogate-Control` and `CDN-Cache-Control`, on every response it writes, because some CDNs (Pantheon's Global CDN among them) cache a response marked only `no-store`. If a spent solution comes back from a *different* client, the firewall logs a `warning` saying the challenge page is probably being cached. In `mode: exception`, send `Kanopi\Firewall\Utility\NoStore::HEADERS` yourself; see [Error Handling](../reference/error-handling.md).
- **One submission at a time.** The interstitial ignores Continue while a submission is in flight, so a double click can't post the same solution twice.

Before 2.40.0 `math` did not implement it: its state was an expiry signed together with the answer, and with only seventeen possible answers two visitors served in the same second routinely shared one, so spending it would have refused legitimate solvers. Its state now carries a random salt per render, so no two are the same (#511).

### A cap on answers per challenge

A challenge with a small answer space can be passed by guessing. Providers that implement `Kanopi\Firewall\Challenge\AttemptLimitedSolutionInterface` hand the firewall an identifier for the challenge being answered and a number of answers it accepts; the firewall counts answers in storage and refuses the next one **without checking it**, right or wrong. `math` implements this, with a default of three (see [`max_attempts`](#built-in-providers)).

Each answer is counted before it is checked, by claiming one numbered record with the same atomic `add()` that spends a solution, so posting every guess at once gets no more of them checked than posting them one after another. A storage without `add()` gets a check-then-write per record, which still caps guesses sent in sequence. Records expire with the challenge. The refusal is logged and dispatched as `ChallengeFailed` with the reason `too_many_attempts`.


## Per-plugin providers

`challenge.provider` sets the default. Any individual rule can override it with `metadata.challenge_provider`:

```yaml
challenge:
  provider: math                # what every rule gets unless it says otherwise
  secret: '%env(FIREWALL_CHALLENGE_SECRET)%'
  provider_options:
    recaptcha:                  # keyed by provider name — see below
      site_key: '%env(RECAPTCHA_SITE_KEY)%'
      secret_key: '%env(RECAPTCHA_SECRET_KEY)%'

plugins:
  # A broad, low-confidence heuristic: a math question is proportionate.
  - plugin: "Kanopi\\Firewall\\Plugins\\Asn"
    response: challenge
    weight: -10
    config:
      - "asn:AS14618"

  # A high-confidence rule on a route that matters: worth the friction.
  - plugin: "Kanopi\\Firewall\\Plugins\\RateLimit"
    response: challenge
    weight: -20
    metadata:
      default_expiration_time: 900
      challenge_provider: recaptcha
    config:
      - "path@starts_with:/user/login|limit:5|window:60"
```

Different rules deserve different friction. A cheap math challenge suits a broad heuristic; brute force on a login path warrants something that costs a bot real money. Before this existed, choosing reCAPTCHA for one rule imposed a third-party round trip — and its privacy cost — on every other one too.

The value is a `challenge.provider` string: a built-in short name, or a FQCN implementing `ChallengeProviderInterface`. A plugin that names nothing gets `challenge.provider`, so existing configuration is unaffected.

Plugin classes can also name a provider in PHP by implementing `Kanopi\Firewall\Challenge\ChallengeProviderAwareInterface`. `AbstractPluginBase` already does, which is where the `metadata` key is read.

### Options for more than one provider

With a single provider, `provider_options` was flat and all of it belonged to that provider. That still works. Once a plugin names a *different* provider, that provider needs its own block, keyed by name:

```yaml
provider_options:
  turnstile:
    site_key: '%env(TURNSTILE_SITE_KEY)%'
    secret_key: '%env(TURNSTILE_SECRET_KEY)%'
  altcha:
    widget_src: /assets/altcha.min.js
    widget_integrity: 'sha384-…'
```

A block keyed by the provider's name always wins. A flat block is handed to `challenge.provider` **only** — a plugin-named provider gets nothing rather than another service's keys, since Turnstile's `secret_key` reaching reCAPTCHA would look configured right up until Google rejected every solution.

### Every named provider is built at startup

A plugin naming a provider that cannot be resolved — a typo, a class that is not a provider, a remote provider whose `site_key` is missing — is a `ConfigurationException` from `Firewall::create()`, not a 500 for the first visitor to trip that rule. Both remote providers already refuse to construct without their key pair; warming them up at startup is what turns that into a startup failure.

The exception is a provider named only from PHP: it cannot be seen in configuration, so it is built when the plugin first matches and a bad name surfaces then.

### One challenge per provider

Tokens are scoped strictly to the provider that issued them (see [Scoping tokens](#scoping-tokens-across-instances)). A client that trips two rules with different providers therefore solves **two** challenges and ends up holding two tokens, each opening only its own rule.

That is deliberate. The alternative — ranking providers so a "stronger" token covers a "weaker" rule — would mean the firewall imposing an ordering on services it does not control, and would leave custom providers with no place on the ladder. Order your rules by weight so the cheapest challenge a visitor can satisfy is the one they meet first.

## Scoping tokens across instances

A pass token attests "this client solved *a* challenge" — so if two Firewall instances share a `challenge.secret`, they would accept each other's tokens without further scoping. That matters when the challenges differ in strength: a token earned on the trivial `math` challenge could otherwise be replayed against a route protected by `altcha`, and the weakest challenge in your deployment would set the effective security of every route that shares the secret.

Tokens therefore carry an `aud` claim, which defaults to the configured provider name and is covered by the signature. A `math` token will not verify against an `altcha` instance.

The same problem exists *within* one instance once rules use different providers, and `aud` cannot solve it — every rule in an instance shares one audience. Tokens therefore also carry a `prv` claim naming the provider that was actually solved, and a rule only accepts a token earned against its own provider. Both claims are covered by the signature, so neither can be re-scoped by its holder.

If you run **the same provider** in several places with the same secret — say a low-value public route and a sensitive admin area — the default audiences are identical, so set them apart explicitly:

```yaml
challenge:
  provider: altcha
  secret: '%env(FIREWALL_CHALLENGE_SECRET)%'
  audience: admin-portal   # defaults to the provider name
```

The alternative is to give each instance its own `challenge.secret`, which isolates them just as effectively.

> **Upgrade note.** Pass tokens minted before the `aud` claim existed are rejected, because verification fails closed rather than treating a missing audience as a match. The visible effect is that everyone holding a live pass token is challenged once more after deploying. Tokens are short-lived (default one hour), so this clears on its own.
>
> A token minted before the `prv` claim existed is treated differently, and does **not** cost anyone a re-challenge: it can only have come from `challenge.provider`, so it is honoured for rules served by that provider and refused for every other one.

## Built-in providers

Four providers ship with the firewall — set `challenge.provider` to a short name:

=== "math"

    ![The built-in math challenge interstitial, showing the question "What is 2 + 7?" above an answer field and a Continue button](../assets/images/challenges/math-interstitial.png "The math provider's interstitial — no JavaScript bundle, no external requests")

    A single-digit addition question rendered server-side. Nothing loads from a
    third party, so it works under a restrictive CSP and adds no latency.

=== "altcha"

    ![The ALTCHA challenge interstitial, showing the widget in its "Verifying..." state above a disabled Continue button](../assets/images/challenges/altcha-interstitial.png "The ALTCHA widget while the browser brute-forces the proof-of-work — Continue stays disabled until it resolves")

    The ALTCHA widget solves a proof-of-work in the background and enables
    **Continue** on its own. The visitor clicks nothing; a bot pays CPU for
    every solve.

=== "turnstile"

    Cloudflare's Turnstile widget, verified server-side against their
    siteverify API. The strongest bot resistance of the four, and one of two
    that depend on a third party being reachable — from the visitor's
    browser *and* from your server.

=== "recaptcha"

    Google's reCAPTCHA, in either the v2 "I'm not a robot" checkbox (the
    default) or the invisible, score-based v3. Verified server-side against
    Google's siteverify API.

The math and ALTCHA screenshots come from the [demo application](../getting-started/demo.md), which serves each provider on its own route.

Which to pick is mostly a question of what you are willing to depend on:

| | `math` | `altcha` | `turnstile` | `recaptcha` |
|---|---|---|---|---|
| Third-party script | none | CDN (self-hostable) | Cloudflare only | Google only |
| Outbound call from your server | none | none | one per submission | one per submission |
| Subresource Integrity | n/a | yes, pinned | not possible | not possible |
| Bot resistance | only clients that never read the page | CPU cost per solve | highest | high |
| Fails if the third party is down | n/a | interstitial degrades | nobody can pass (default) | nobody can pass (default) |

- **`math`** — asks "What is A + B?" with single-digit operands. No JS bundle, no external script load, trivial for a human, and nearly as trivial for a script: the question is in the page, so anything that parses the page can answer it. It stops clients that never read the page, and nothing else. It is the default when `challenge.provider` is not set, and `bin/firewall-check --lint` warns about every rule it answers; prefer `altcha`.

  The answer is never in the page. The hidden `challenge_state` field is the expiry, a random salt, an HMAC over the expiry and salt, and an HMAC over the answer, expiry and salt, all keyed with `challenge.secret`; verification recomputes the last from the posted answer. Before 2.39.0 the state carried the answer itself, so a script could post it back without reading the question (#487).

  Since 2.40.0 a question is also limited, through the firewall's storage (#511):

  - **Single use.** A solved question is spent, so it cannot be posted again or handed to another client. See [Single-use solutions](#single-use-solutions).
  - **Three answers.** A question takes at most `max_attempts` answers, right or wrong, and refuses the next without checking it. With at most 17 possible sums, guessing every one now means fetching a new page every three guesses instead of 17 posts against one. A visitor who uses them up is sent back for a new question automatically.

  ```yaml
  challenge:
    provider: math
    provider_options:
      max_attempts: 3   # 1 to 20; the default. Nested form: provider_options: { math: { max_attempts: 3 } }
  ```

  `max_attempts` follows the same rule as every provider option: a flat value belongs to `challenge.provider`, and once a rule names a different provider, use the nested `math:` block (see [Options for more than one provider](#options-for-more-than-one-provider)). A value outside 1 to 20 stops the firewall from starting, and `bin/firewall-check --lint` reports it as an error.

  An interstitial rendered by an earlier version is refused once after the upgrade, and the visitor is asked again.
- **`altcha`** — embeds the [ALTCHA](https://altcha.org/docs/v2/) v2 widget with a pre-computed challenge (no server round-trip to fetch one). The visitor's browser brute-forces `SHA-256(salt + N) == challenge`; the salt embeds an expiry and the challenge is HMAC-signed with `challenge.secret`, so the server stays stateless. Privacy-respecting, and imposes a per-solve CPU cost on bots. Solved challenges are single-use — see [Single-use solutions](#single-use-solutions).

  The widget script is pinned to an exact version and served with a Subresource Integrity digest. To self-host it, or to serve it from a host your CSP already allows, set both options — supplying `widget_src` without `widget_integrity` emits no `integrity` attribute, since a digest that does not match the bytes would block the script entirely:

  ```yaml
  challenge:
    provider: altcha
    provider_options:
      widget_src: /assets/altcha.min.js
      widget_integrity: 'sha384-…'   # openssl dgst -sha384 -binary altcha.min.js | openssl base64 -A
  ```

  The bundle is an ES module, so it is loaded with `<script type="module">`. If you host it yourself, keep that in mind: a classic script tag fails with `Unexpected token 'export'`.

- **`turnstile`** — renders the [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) widget and verifies the token it produces against Cloudflare's siteverify API. Free and unmetered, and the widget adapts on its own from an invisible check to an interactive one based on how suspicious the client looks.

  Create a widget in the **Turnstile** section of the Cloudflare dashboard, add the hostnames it may run on, and configure both keys:

  ```yaml
  challenge:
    provider: turnstile
    secret: '%env(FIREWALL_CHALLENGE_SECRET)%'     # pass-token HMAC key — NOT a Turnstile key
    provider_options:
      site_key: '%env(TURNSTILE_SITE_KEY)%'        # public; rendered into the page
      secret_key: '%env(TURNSTILE_SECRET_KEY)%'    # private; only ever sent to Cloudflare
  ```

  Two names worth reading twice. `challenge.secret` signs pass tokens and has nothing to do with Cloudflare — it is still required. And despite looking like a pair, `site_key` is public while `secret_key` must never reach the browser; the provider never renders it.

  Both keys are required. Omitting either throws `ConfigurationException` at startup rather than serving a widget every visitor would fail.

  Optional settings:

  | Option | Default | Purpose |
  |---|---|---|
  | `theme` | `auto` | Widget colour scheme: `auto`, `light` or `dark`. |
  | `timeout` | `2` | Seconds to wait for siteverify, clamped to 1–10. |
  | `on_error` | `block` | What happens when siteverify cannot be reached — see below. |
  | `send_remoteip` | `false` | Forward the visitor's IP to Cloudflare. |
  | `widget_src` | Cloudflare's URL | Override to serve the bundle through a first-party proxy. |

  **When Cloudflare cannot be reached, the default is to refuse the submission.** A verdict you could not obtain is not a pass, and failing open would turn any disruption of siteverify — an outage, a DNS failure, egress filtering on your host — into a bypass for every challenged route, available to anyone who can cause it. The cost of that choice is real, though: while siteverify is unreachable, challenged routes are impassable. Set `on_error: allow` if you would rather absorb the risk than lock visitors out. It only governs unreachability — a token Cloudflare actively rejects is always refused.

  **`send_remoteip` is off for a reason.** Forwarding the client IP sharpens Cloudflare's signal, but `getClientIp()` is only trustworthy when [`global.require_trusted_proxies`](../configuration/global.md) is configured. Behind an unconfigured proxy it returns whatever `X-Forwarded-For` claimed, so a spoofed header sends Cloudflare an address unrelated to the visitor and can fail verification for legitimate people. Turn it on only once your proxy configuration is right.

  **Two limitations to plan around.** Cloudflare serves the widget from an unversioned, mutable URL, so unlike `altcha` there is no Subresource Integrity digest to pin — a digest would block the script the first time Cloudflare ships a change. And your Content-Security-Policy needs Cloudflare in two directives:

  ```
  script-src https://challenges.cloudflare.com;
  frame-src  https://challenges.cloudflare.com;
  ```

  Replay needs no configuration: Cloudflare answers `timeout-or-duplicate` to a token that has already been validated, so a solve cannot be redistributed. That is why this provider does not implement [`SingleUseSolutionInterface`](#single-use-solutions) or touch storage at all.

  For local development, Cloudflare publishes [dummy keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) — `1x00000000000000000000AA` with secret `1x0000000000000000000000000000000AA` always passes. The siteverify call still goes over the network, so they do not make the flow work offline.

- **`recaptcha`** — renders a [Google reCAPTCHA](https://developers.google.com/recaptcha/) widget and verifies the token it produces against Google's siteverify API. Shares its shape with `turnstile`; the differences are that it offers two incompatible versions and that one of them returns a score rather than a verdict.

  Create a site at [google.com/recaptcha/admin](https://www.google.com/recaptcha/admin), pick the version there, add the domains it may run on, and configure both keys:

  ```yaml
  challenge:
    provider: recaptcha
    secret: '%env(FIREWALL_CHALLENGE_SECRET)%'     # pass-token HMAC key — NOT a reCAPTCHA key
    provider_options:
      site_key: '%env(RECAPTCHA_SITE_KEY)%'        # public; rendered into the page
      secret_key: '%env(RECAPTCHA_SECRET_KEY)%'    # private; only ever sent to Google
  ```

  As with Turnstile: `challenge.secret` signs pass tokens and has nothing to do with Google, and despite looking like a pair, `site_key` is public while `secret_key` must never reach the browser. Both keys are required; omitting either throws `ConfigurationException` at startup.

  **The keys and the `version` must agree.** A v2 key pair registered at Google returns no score, and a v3 pair does not render a checkbox. The provider refuses a scoreless response on `version: v3` rather than treating "well-formed token" as "trustworthy visitor", and logs it at `error` with a hint — that message means the keys are v2.

  Optional settings:

  | Option | Default | Applies to | Purpose |
  |---|---|---|---|
  | `version` | `v2` | both | `v2` (checkbox) or `v3` (invisible, scored). |
  | `theme` | `light` | v2 | Widget colour scheme: `light` or `dark`. reCAPTCHA has no `auto`. |
  | `size` | `normal` | v2 | `normal` or `compact`. |
  | `min_score` | `0.5` | v3 | Lowest score that passes, 0.0–1.0. Clamped into range. |
  | `action` | `firewall` | v3 | Action name minted and required back. See below. |
  | `timeout` | `2` | both | Seconds to wait for siteverify, clamped to 1–10. |
  | `on_error` | `block` | both | What happens when siteverify cannot be reached. |
  | `send_remoteip` | `false` | both | Forward the visitor's IP to Google. |
  | `use_recaptcha_net` | `false` | both | Serve and verify via `www.recaptcha.net` instead of `www.google.com`, for networks where google.com is blocked. Moves both halves together. |
  | `widget_src` | Google's URL | both | Override to serve the bundle through a first-party proxy. On v3 the `render` parameter is appended unless the URL already has one. |

  `on_error` and `send_remoteip` behave exactly as they do for `turnstile`, and for the same reasons — read those two paragraphs above; they apply here unchanged.

  **Prefer v2 unless you have a reason not to.** v3 never asks the visitor for anything, which sounds strictly better and is not: `success: true` on v3 only means the token was well-formed and unspent, and the actual accept/reject is your `min_score` threshold. A human who scores below it has no puzzle to solve and no retry that helps — they simply cannot reach the route. Pick the threshold from observed traffic rather than from the 0.5 in Google's documentation, and think twice before putting v3 in front of anything real people need.

  **`action` is a security control on v3, not a label.** A v3 token is minted by the site key, not by a page, so without binding it to an action a token produced by *any other* reCAPTCHA v3 call on your site — a newsletter signup, a search box, anything an attacker can trigger without friction — would satisfy the firewall challenge too. The provider requires the `action` Google echoes back to equal the configured one. Google drops characters outside alphanumerics, slashes and underscores, so the configured value is filtered the same way before it is compared.

  **v2 and v3 instances sharing a `challenge.secret` need an explicit `audience`.** The `aud` claim defaults to the `challenge.provider` config string, which is `recaptcha` for both versions — so a pass earned on a v3 route would open a v2 route, and a v3 pass is the weaker claim of the two. Set [`challenge.audience`](#scoping-tokens-across-instances) on at least one of them:

  ```yaml
  challenge:
    provider: recaptcha
    audience: recaptcha-v3   # keeps v3 passes out of v2-protected routes
    provider_options:
      version: v3
  ```

  **Content-Security-Policy** needs Google in two directives, and one host more than you would expect — api.js bootstraps a second bundle from `gstatic.com`:

  ```
  script-src https://www.google.com https://www.gstatic.com;
  frame-src  https://www.google.com;
  ```

  Substitute `https://www.recaptcha.net` for `https://www.google.com` if you set `use_recaptcha_net`.

  Replay needs no configuration: Google answers `timeout-or-duplicate` to a token that has already been redeemed or has aged out, so a solve cannot be redistributed. That is why this provider does not implement [`SingleUseSolutionInterface`](#single-use-solutions) or touch storage at all. Tokens also go stale about two minutes after they are minted — the interstitial handles that itself, via v2's expiry callback and a periodic re-execute on v3.

  For local development, Google publishes [test keys](https://developers.google.com/recaptcha/docs/faq) — site key `6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI` with secret `6LeIxAcTAAAAAGG-vFI1TnRWxMZNFuojJ4WifJWe` always passes, and the widget renders with a visible testing warning. They are v2 only; there is no v3 test pair, and the siteverify call still goes over the network.

For hCaptcha or anything else, implement `Kanopi\Firewall\Challenge\ChallengeProviderInterface` and set `challenge.provider` to its FQCN.

## Writing a custom provider

A provider owns both halves of the round-trip: rendering the interstitial, and verifying what comes back. Providers must be **stateless** — embed whatever you need to verify the answer in the interstitial itself (a hidden field, signed with the shared `TokenManager`) rather than storing a per-challenge record. That is what lets the firewall scale horizontally without a shared session store.

```php
<?php

namespace App\Firewall;

use Kanopi\Firewall\Challenge\ChallengeProviderInterface;
use Symfony\Component\HttpFoundation\Request;

class HCaptchaProvider implements ChallengeProviderInterface
{
    // Parameters are matched by declared type: a TokenManager parameter
    // receives the shared HMAC manager, an array parameter receives
    // challenge.provider_options. Declare only what you need.
    public function __construct(private readonly array $options = [])
    {
    }

    public function getName(): string
    {
        return 'hcaptcha';
    }

    public function renderInterstitial(Request $request, array $context): string
    {
        // $context carries: submit_url, redirect_to, ttl, cookie_name,
        // header_name, provider_token, and notices and page when set.
        // Echo redirect_to, ttl and provider_token back as hidden fields — the
        // Firewall reads them off the POST to size and target the pass token,
        // and to know which provider is being answered.
        $siteKey = htmlspecialchars($this->options['site_key'], ENT_QUOTES, 'UTF-8');
        $submitUrl = htmlspecialchars($context['submit_url'], ENT_QUOTES, 'UTF-8');
        $redirectTo = htmlspecialchars($context['redirect_to'], ENT_QUOTES, 'UTF-8');
        $ttl = htmlspecialchars($context['ttl'], ENT_QUOTES, 'UTF-8');
        $provider = htmlspecialchars($context['provider_token'] ?? '', ENT_QUOTES, 'UTF-8');

        return <<<HTML
        <!DOCTYPE html>
        <html lang="en"><body>
          <form method="post" action="{$submitUrl}">
            <div class="h-captcha" data-sitekey="{$siteKey}"></div>
            <input type="hidden" name="redirect_to" value="{$redirectTo}">
            <input type="hidden" name="ttl" value="{$ttl}">
            <input type="hidden" name="challenge_provider" value="{$provider}">
            <button type="submit">Continue</button>
          </form>
          <script src="https://js.hcaptcha.com/1/api.js" async defer></script>
        </body></html>
        HTML;
    }

    public function verifySolution(Request $request): bool
    {
        // Read from the raw bag: InputBag::get() throws on a non-scalar, and
        // this method runs on attacker-controlled input.
        $token = $request->request->all()['h-captcha-response'] ?? '';

        // Verify server-side against the provider's siteverify endpoint.
        // Return FALSE on any failure — never throw.
        return is_string($token) && $token !== '' && $this->verifyWithHCaptcha($token);
    }
}
```

```yaml
challenge:
  provider: "App\\Firewall\\HCaptchaProvider"
  secret: '%env(FIREWALL_CHALLENGE_SECRET)%'
  path: /_firewall/challenge
  provider_options:
    site_key: '%env(HCAPTCHA_SITE_KEY)%'
    secret_key: '%env(HCAPTCHA_SECRET_KEY)%'
```

For a fuller worked example of this shape — widget rendering, server-side verification, timeouts, and what to do when the remote service is unreachable — read [`TurnstileChallengeProvider`](https://github.com/kanopi/firewall/blob/2.x/src/Challenge/TurnstileChallengeProvider.php).

Requirements and gotchas:

- **Escape everything you interpolate.** `redirect_to` originates from the request URI. The built-in providers run every substitution through `InterstitialRenderer::escapeHtml()`; do the same. Values landing inside a `<script>` block need `escapeJs()` instead — HTML entities are not decoded there.
- **Echo back `redirect_to` and `ttl`** as form fields named exactly that. `redirect_to` is read from the POST to decide where to send the visitor. `ttl` is **no longer read** from it as of 2.32.0 — see below — but keep emitting it: it is still the value to render if your page shows a visitor how long their pass will last, and omitting it is one less thing to change if you ever build `provider_token` yourself.
- **Echo back `provider_token`** too, in a hidden field named `challenge_provider` (`ChallengeProviderInterface::PROVIDER_FIELD`). It is a signed `name|ttl.signature` triple telling the submission handler which provider to verify with, and how long the pass it mints should last — the matched plugin is long gone by then. `InterstitialRenderer::render()` emits it for you from the `provider_token` part. **Omitting it locks the visitor out** if any rule names its own provider: the submission is verified by `challenge.provider` instead, and the pass token is scoped to that — so the rule that demanded the challenge refuses it and serves the same interstitial again, forever. It is safe to omit *only* when the global provider is the only one in play.
- **`verifySolution()` must never throw.** It runs on attacker-controlled input; return `false` for anything you don't like. Note that `$request->request->get()` raises `BadRequestException` on an array value, so read hostile fields off `->all()` instead.
- **Register via FQCN**, not a short name. `challenge.provider` resolves `math`, `altcha`, `turnstile` and `recaptcha` as built-ins; everything else must be a loadable class implementing the interface, or `create()` throws `ConfigurationException`.
- **Declare the collaborators you want.** `ChallengeProviderFactory` matches constructor parameters by declared type — a `TokenManager` parameter gets the shared manager, an `array` parameter gets `challenge.provider_options`, and a provider needing neither can declare no constructor at all. Untyped parameters receive the `TokenManager`, so providers written against the older fixed `new $class($tokenManager)` signature keep working unchanged.
- Use `$tokenManager->sign()` / `verifySignature()` if you need tamper-proof state in the form. You do **not** need to mint the pass token — the Firewall does that once `verifySolution()` returns `true`.
- **Reuse the shared interstitial** via `InterstitialRenderer::render()` rather than hand-rolling a document. It owns the submit JS, the two token-delivery paths, and the escaping rules those depend on. Providers whose solution is spent by an attempt **must** pass a `submit_failure` snippet — either resetting the widget, or sending the visitor back for a new challenge. See [Single-use solutions](#single-use-solutions).

## How dispatch interacts with allow / block

| Visitor state                          | Result                                       |
|----------------------------------------|----------------------------------------------|
| Matched by an `allow` plugin           | Allowed (challenge skipped).                 |
| Holds a pass token earned against the matched rule's provider | Allowed. |
| Holds a pass token from a *different* provider | Challenged again — a token is worth only the challenge it was earned on. |
| No token, matches a `challenge` plugin | Interstitial served; original URL is remembered for the post-success redirect. |
| Matches a `block` plugin               | Blocked, even if a valid pass token is held. |
