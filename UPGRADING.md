# Upgrading

What a release asks of the operator, from 0.1.50 on.  `CHANGELOG.md` has
every change; this page keeps the actions.  For releases before 0.1.50, read
the changelog's "Upgrade note" paragraphs.

Still 0.x: a patch release can rename or remove a settings key, and most
releases ask nginx for a reload or a restart.  The table says which.

## Every upgrade

- Back up before you start: `unmask backup`.
- Upgrade the unmask packages as one set.  `unmask-plugin-nginx` and the
  `unmask-web-*` packages are pinned to the daemon's exact version, so the
  package manager moves them together.  The `unmask` package restarts the
  daemon itself.
- nginx: every upgrade re-renders the nginx configuration, and the package
  output says what that left to do.  "To apply: sudo nginx -s reload" when
  the render changed something nginx has to load, or an earlier change still
  waits for its reload: run `nginx -t` and reload nginx.  "Nothing to apply"
  when it changed nothing of the kind and no earlier change waits.  Where it
  cannot tell (nginx is not running, for one) it names the reload.  The admin
  pages show a notice until nginx has loaded a changed configuration.  When
  the module itself changed, a reload keeps the old module: the plugin
  package's output says either "module unchanged -- left in place; nginx
  does not need a restart" or "The module file changed: restart nginx".  When
  an earlier upgrade changed it and nginx has not been restarted since, the
  output of the next one says that too.  A testing-channel (rc) build prints
  the same.  (Through 0.1.63 the output named the reload, and called a
  restart required, after every upgrade.)
  unmask never reloads a running nginx by itself.  To automate that reload
  (after an upgrade or a settings save alike): `systemctl enable --now
  unmask-nginx-reload.timer`.  The timer ships disabled with
  `unmask-web-nginx`; every five minutes it reloads nginx when a render
  changed the configuration and `nginx -t` passes, at most once per ten
  minutes, and never restarts it.  While the nginx master still maps a
  shared library an OS update has replaced, it reloads nothing and writes to
  the journal that a restart is needed: the workers a reload forks on that
  master crash on the old copy.  Without systemd, run
  `/usr/share/unmask/nginx-reload-if-stale.sh` from cron.
- When the output says that unmask is NOT in place, or that the fail-safe
  took the module out, do not reload or restart nginx yet.  An nginx that
  was running before the upgrade still has the module loaded and goes on
  protecting the sites; the configuration on disk is the one without it.
  `unmask doctor` names the cause; fix it and run
  `sh /usr/share/unmask/plugin/place-module.sh`, which brings unmask back.
- Schema: the daemon applies a short schema update when it starts.  An index
  build that would take long is left for the operator: the package output,
  the admin and `unmask doctor` announce it, and `unmask migrate` runs it
  while the challenge keeps being served.
- Afterwards, run `unmask doctor` (from a shell, or from the admin): it
  reports what the upgrade left to do, and whether nginx has loaded the
  rendered configuration.

## Release by release

One line per release; the section of the same name under Details says what
each cell means.  "Restart" is a restart of nginx (a reload keeps the module
it has loaded); "Reload" is `nginx -t` and a reload after the package's
render.

| Release | nginx | Sign-in | Settings keys | Schema |
|---|---|---|---|---|
| **0.1.65** | Reload; restart on OpenSSL 4 (Ubuntu 26.10, Fedora 45) | -- | -- | 0058 (SQLite) |
| **0.1.64** | Reload | -- | 1 new; 15 new values, optional | 0057 |
| **0.1.63** | -- (forward-auth: see Details) | -- | -- | -- |
| **0.1.62** | Reload; restart on nginx 1.30.9 | Signed out once | 2 removed; 3 new, optional | 0056 |
| **0.1.61** | Reload | -- | 2 new values, optional | -- |
| **0.1.60** | Restart | -- | 1 new, optional | 0054, 0055 (MariaDB) |
| **0.1.59** | Restart | -- | 2 new, optional | 0052, 0053 |
| **0.1.58** | Restart | -- | 1 renamed; 1 new and 1 new value, optional | -- |
| **0.1.57** | Reload | -- | 1 new, optional | 0051 |
| **0.1.56** | Reload; restart where the module changed | -- | -- | -- |
| **0.1.55** | Restart | Signed out once | 9 new, all optional | 0050 |
| 0.1.54 (tagged, not published) | -- | -- | -- | -- |
| **0.1.53** | Restart | Signed out once | 8 new, all optional | 0046, 0048, 0049 |
| **0.1.52** | Reload | -- | 1 renamed | index builds, on a large database |
| **0.1.51** | Reload | -- | 1 removed, 4 renamed | -- |
| **0.1.50** | Reload | -- | -- | -- |

## Details

### 0.1.65

- **An nginx newer than the package keeps unmask.**  nginx loads a module only
  when it carries nginx's own version, so a patch release of nginx ran without
  unmask until the `unmask-plugin-nginx` with a module for it.  Before such an
  nginx starts, the module of the release before it is now tried with it, on a
  configuration of its own and as the daemon's user, and is put in place when
  every answer is right.  That takes about three seconds, once for an nginx,
  and nginx waits for it: the first restart after such an update keeps the
  sites away for that much longer.  Under systemd there is nothing to do.
  Elsewhere (Alpine, CentOS 6) run `sh /usr/share/unmask/plugin/place-module.sh`
  between the update of nginx and its restart, as for any update of nginx.
  `unmask doctor` names the module in use, and a later package replaces it.
  Where the two do not work together nginx starts without unmask, as before,
  and the package output, `unmask doctor` and the admin say why.  They are
  tried again when nginx starts a day or more later, or as soon as you run that
  script.  A new branch of nginx (1.32) still needs the package that knows it.
- **An nginx on OpenSSL 4 (Ubuntu 26.10, Fedora 45) runs with unmask.**  0.1.64
  has no module for it and leaves such an nginx without unmask.  This package
  has one, from nginx 1.22 on.  The update puts it in place: restart nginx
  once.  An upgrade of the system from Ubuntu 26.04 to 26.10 with this package
  on it needs nothing more: the module is exchanged before nginx starts.
- **Web Bot Auth and Privacy Pass let nobody past a rule of the site's own.**
  This is about an install with either on; both are off by default.  A request
  with a signature or a token, a made-up one included, used to leave the server
  block to be verified and to come back to a location: the rules you have in the
  server block below `server.inc` were not asked about it, and an `internal`
  location was open to it.  It goes through your configuration as any other
  request does now, and once verified a second time.  nginx: reload once.
  Three things to know:
  - They need nginx 1.11.7 or later.  On an older one (CentOS 6 comes with
    1.10), and where the daemon finds no nginx on its host to ask the version
    of, neither is in force after the upgrade: signed agents and attested
    devices get the challenge.  The settings pages and `unmask doctor` say so.
    In the second case `nginx.rate_compose_mode: always` in `config.yml` says
    that yours is 1.17.6 or later.
  - On a site in monitor mode nothing is verified, and a signed request counts
    among those that would have got the challenge.
  - An upload over 4 MB is not verified: it gets the challenge.
- **While the daemon is down, your server block's own rules hold.**  A request
  that would have been challenged is let through to the site then.  It went to
  its location straight away, past whatever stands in the server block itself:
  an address refused there (`if ($request_uri ~ "^/internal/") { return 403; }`),
  a sign-in asked for by a rewrite.  Now it starts over at the top of the server
  block.  And where `protect.inc` stands above `server.inc`, a banned or denied
  client was let through as well; it is turned away now.  nginx: reload once.
- **While the daemon is down, a site with `protect.inc` behind its `try_files`
  is served.**  With `location / { try_files $uri @app; }` and `protect.inc` in
  `@app`, a visitor without a pass got nginx's 502 then, where nginx is 1.17.6
  or later: the request came back to a location that has no `protect.inc` and
  was sent to the daemon once more.  It gets the page now.  nginx: the same
  reload.  Two ways of writing `error_page` do not go with a request that comes
  back like this; `unmask doctor` names them, with the line that puts each
  right.
- **On an nginx before 1.17.6 a visitor is checked where a newer nginx checks
  one.**  (RHEL 8's own 1.14 and CentOS 6's 1.10; also
  `nginx.rate_compose_mode: never`, and a daemon that finds no nginx on its host
  to ask the version of.)  There the check was a rewrite, ahead of whatever your
  own configuration says.  It comes after that now, by the module, as it has
  from 1.17.6 on.  nginx: reload once.
  - A rate limit with `deny` turns a client away before it is challenged, and a
    visitor without a pass counts towards the limits.
  - While the daemon is down, your `internal` locations stay closed as well.
  - **What your configuration answers by itself goes out unchecked:** a
    `return`, or a redirect, in a location that includes `protect.inc` or in the
    server block.  A file and an application are behind the check as before.
    Look for a `return 200` that says something not meant for everybody.
  - An `internal` location answers a visitor without a pass with 404, where it
    showed the challenge.  A request nginx makes itself for a page
    (`auth_request`, SSI) is let through: the visitor's own is the one checked.
  - While the daemon is down, a client over a limit gets a 502, where it got a
    429.
- **No rate limit counts the requests for unmask's own pages.**  With
  `protect.inc` in the server block, the challenge page's script and its calls
  used up the visitor's limit as well, and before nginx 1.17.6 a visitor over a
  limit got the CAPTCHA page without its script.  The admin UI is counted as
  before.  nginx: reload once.
- **rpm, from a pre-release of 0.1.64: `dnf update 'unmask*'`.**  The module
  and the nginx snippets of those builds asked for the core's version without
  its release, so `dnf update unmask` moves the core alone from one build of
  0.1.64 to another, the final one included.  From the released 0.1.64 to
  0.1.65 either command moves all three, and from 0.1.65 on always.
- **In monitor mode a site keeps the `$1` of its `server_name`** outside the
  locations with `protect.inc`, as it does without the mode.  With
  `server_name ~^(.+)\.example\.com$;` and `root /srv/$1;`, every page was
  looked for in `/srv/` in that mode.  In either mode, a request behind
  `protect.inc` still goes without it, and so can one that a row of yours
  names: a `deny` row, an exempt path, a custom rule.  A named capture holds
  for all of them: `server_name ~^(?<site>.+)\.example\.com$;` and
  `root /srv/$site;`.  nginx: reload once, if you use monitor mode.
- **A custom rule's rate limit counts for that rule alone.**  nginx: reload
  once, if a custom rule of yours has one.  A rule's action has always gone to
  the first rule whose conditions hold, but every rule that held counted the
  request against its own limit: a partner's 600 a minute above a general 60
  was 60 for the partner as well.  The limit is the deciding rule's now.
  **Look at the rules that stand above one with a rate limit and have none
  themselves:** the visitors they decide on are no longer held to the lower
  rule's.  Give such a rule a limit of its own where you want one.  On a path
  that is let through without a check, what a rule answers does nothing, and
  one that has only an answer leaves the limits below it as they are.
- **A custom rule with a key on a condition line that unmask does not know is
  not applied.**  This is about rules written into `config.yml` by hand.  A
  `not: true` beside `kind: country` was dropped with a line in the log, and a
  deny for every country but one was a deny for that one.  The whole rule is
  left out now, and its card under Settings > Custom rules, `unmask doctor` and
  the log name the key.  nginx: reload once, if you have such a rule; it is
  applied until then.  There is no "not" for a condition: write the rule the
  other way round.  A note of your own goes into `memo`.
- **A custom rule says that the database it goes by is not there.**  A
  condition on the country goes by the GeoIP country database, one on an AS
  number or a hosting company by the ASN database.  Without it the rule holds
  for nobody, which nothing said: a deny refused no one, and the lighter check
  for your own country was nobody's.  The rule's card, the notification list,
  `unmask doctor` and the log say it now, and the daemon goes on asking for the
  file every hour where the download is on.  nginx: reload once, if you have
  such a rule without its database.
- **Before going back to 0.1.64, look at the rules with a condition on the
  hosting company.**  0.1.64 does not know the kind: it leaves such a rule out,
  whole, and says so on the rule's card.
- **Mails for a password reset or a new account may lose their link.**  Where
  Settings > Network has no public address for the admin, and the hostnames it
  allows are patterns only, the mail gives the path
  (`/unmask/admin/reset-password?...`) and no host: the link used to be built
  on the host name the request came with.  Set the public address, or list one
  host by its full name, for a whole link.
- **Community Bans: the hub is told your handle name once.**  An install that
  reports or fetches sends the name it shows in the settings after the
  upgrade, an empty one included, which goes back to the derived name.  Names
  on reports, comments and votes sent before stay.
- **The AI advisor with Ollama and no endpoint starts to work.**  It was taken
  for not set up, though the field says that an empty one is Ollama's own
  address (this host, port 11434).  If you left the switch on for that reason,
  look at Settings > AI advisor before the upgrade.
- **Geo and ASN filters: a tab's default action is what visitors get.**  With
  the default for networks without a rule on CAPTCHA only, a visitor had to
  solve a proof of work before the CAPTCHA, and so had one of no known country
  under the default for countries without a rule.  It is the CAPTCHA alone
  now, as the setting says, and statistics count both under `asn` and `geo`
  instead of `none`.  A default is for whoever no rule names: a visitor whom a
  row of the UA filter or a custom rule names as well gets that rule's page,
  and is counted under it, where the countries' default used to come first.
  Where the default asks for a CAPTCHA and the rule for a proof of work alone,
  that page is the proof of work with the CAPTCHA behind it.
  Hours counted before the upgrade keep their figures.
- **Settings > UA filter > Header-integrity check: look at it, if you switched
  it off.**  Where both actions of the Operating mode were unset as well, the
  switch did not reach `config.yml`, and the check was on again from the next
  start.  Switch it off once more where you want it off: it stays off now.
- **GeoIP: with both monthly updates off, the daemon downloads nothing at its
  start either.**  A missing file was fetched all the same, whatever the two
  switches on Settings > Network said.  An `ipgeo.auto_fetch: true` written by
  hand beside two updates that are off fetches nothing any more:
  `unmask install-ipgeo` does.
- **Over-block breaker: `auto_passthrough: true` leaves the pages that end in
  a CAPTCHA alone.**  It is off unless you wrote it into `config.yml`.  It
  opens when visitors are stuck at a proof of work, for the pages that ask for
  nothing more, and closes about an hour after the last of them.  A page that
  ends in a CAPTCHA is shown as ever, and clients that fail one raise the alert
  without opening anything.  The pass it hands out counts as a solved proof of
  work, as it did: whoever holds one is not asked for the CAPTCHA of a rate
  limit.  The alert says whether the pass-through is open, and comes once more
  where it opens later.
- **Webhook: a ban on a fingerprint has an empty `ip`.**  Such a ban holds from
  any address, and `ban_created` named the one it was raised for; `ja4` says
  what is banned.  In the hour's `ban_summary` it stands among the `ips` as
  `JA4 t13d...`.
- **Statistics: "Abandoned" comes out a little lower and "bots blocked" a
  little higher.**  A visitor who solved the proof of work and left before the
  page went on was counted as passed and as gone.  With PoW only as the Geo
  filter's default action it is the other way round: a visitor under it who
  leaves counts as abandoned now, as one under the Operating mode does, and no
  longer as a blocked bot.  Hours counted before the upgrade keep their
  figures.
- **EL 9: rpm is given the second OpenPGP key by this update.**  0.1.64 was to
  do that a minute after its own, and did not on AlmaLinux 9 and its kin where
  `unmask-release` was updated together with the other packages: the step ended
  in `unmask-release-key.service: Failed` in the journal, and rpm has the first
  key only.  Nothing is signed with the second one yet, so nothing was missed.
  There is nothing to do but to update `unmask-release` with the others.

### 0.1.64

- **nginx: reload once.**  The rendered configuration changed in several
  places; the module did not.  The changes to path rules, Cloudflare and bans
  below are in force once nginx has loaded it.
- **Four changes wait for your go-ahead** where config.yml says
  `upgrade_review_policy: review`, as it does on an install set up with
  0.1.26 or later: the CAPTCHA for one browser from dozens of a cloud's
  addresses, `deny` refusing, a crawler on "Stop" at its vendor's own
  addresses, and a gateway's list of hostnames on port 80.  Each has a section
  below.  Until you have applied them, unmask does what it did in 0.1.63, with
  a reload or without.  The dashboard lists the ones your settings have, with a
  button, and so does `sudo unmask upgrade-review` (`--apply` applies them);
  reload nginx after that.  The first is on by default, so every such install
  has it to apply.  Until you do, a `deny` or a "Stop" that you set on the
  settings page after the upgrade waits as well; once nothing is left to
  apply, such a setting is in force as soon as nginx has loaded it.  Any other
  install has the first from the upgrade on, and the other three from the
  reload on.
- **One browser from dozens of a cloud's addresses gets a CAPTCHA.**  When the
  challenge page has gone to one User-Agent at 60 or more of a hosting
  provider's addresses within 24 hours, and hardly any of them (one in twenty
  at most) was sent by a search or another site, its visitors from that provider
  get a CAPTCHA behind the proof of work.  That goes for every challenge page, a
  protected path in `pow` mode too: a pass from one page opens the whole site.
  The daemon does this by itself, with no reload, and needs an ASN database.
  Settings > ASN lists what it found, and the notification list says when.
  Dozens of people who open a site from their bookmarks through a VPN or
  virtual desktops in a cloud can look like that too, and so can browser tests
  of your own that run in one.  To leave a provider out, tick its row on that
  tab and pick `skip`; for one browser, make a custom rule on its ASN and
  User-Agent, with no path in it and the action `pow_only`.  The box above the
  list switches the whole rule off.
- **The built-in CAPTCHA passes at 0.8 by default, not 0.5.**  An install that
  has `builtin_score_threshold` in its config.yml, as those set up before have,
  keeps its value.  Settings > CAPTCHA and `unmask doctor` name the new
  default; type it in there, and one sign of a machine is enough for the sum
  (a + b).  A config.yml without the key passes at 0.8 from the upgrade on.
- **Rate limits: every zone's mode works now.**  The daemon goes by it from
  the upgrade on, so look them over under Settings > Rate limit right after
  it.  The mode of a named zone, and of a second row of the default card, had
  no effect unless it was `deny`.  A zone whose mode is left empty follows the
  default card's IP row; where that one is `deny`, from the reload on.
  - With more than one row of the default card on, the strongest mode among
    them applies whichever was exceeded: an IP row on `pow_only` beside a JA4
    row on `captcha_only` asks for the CAPTCHA.  Give them the same mode where
    that is too much.
  - A zone cannot give a path more room than the default, and never did:
    every zone that matches counts, and the page now says so.  Raise the
    default, and add zones for the paths that need less.
  - A named zone saved with a burst of 0 shows the burst it has been running
    with.  Set it to 1 where you meant "none".
  - Named zones take 11 MB of shared memory each instead of 10, which is what
    lets a running nginx take the change with a reload.  Their counters start
    from zero with it.
- **`deny` refuses now where it showed a challenge.**  As the action of the
  operating mode, of a honeypot row or of the outdated-browser check, it led
  to the proof of work: a client that solved it got in, and one that held a
  pass was not asked.  Such a request gets a 403 now, with or without a pass,
  wherever `protect.inc` is included; the admin itself is never refused, and
  a site in monitor mode refuses nobody.
  Before it is in force, look for `deny` in these places, and pick a challenge
  where you do not mean to turn people away:
  - Settings > Operating mode.  `deny` for known browsers closes the site to
    every visitor no rule names.  `deny` for other User-Agents turns people
    away as well: many browsers inside iOS apps do not name Safari in theirs.
  - Settings > UA filter, the outdated browsers' action.  A real visitor on
    an old browser has no way in then.
  - Settings > Rate limit, the default row's mode.  Honeypot rows and JA4
    verdicts without an action of their own follow it where their tab has no
    default: with `deny` there a honeypot row refuses, and a verdict does
    where it showed a challenge.  Pick an action on the honeypot tab and on
    the JA4 tab to keep a challenge.
- **Honeypot: where rows overlap, the strongest action applies**, to the
  request and to the ban, in the order `deny`, `pow_then_captcha`,
  `captcha_only`, `pow_only`.  Until now the first match decided, the presets
  ahead of your own rows: a row of yours that denies did nothing under a
  preset that challenges.  To keep a path on the weaker action, switch the
  preset off or narrow the stronger row's pattern.
- **A trap that ends in a CAPTCHA asks for one from a client with a pass too.**
  The pass of a solved proof of work opened every trap that does not deny.  A
  browser's request is not banned for tripping one, so that nobody is banned
  for a link they were sent, and a scanner that passed for a browser had the
  site's own answer every time.  A trap on `captcha_only` or
  `pow_then_captcha` opens for a CAPTCHA solved at the same address now, and
  for nothing else; on a protected path, that path's own mode decides, as
  before.  This goes for every trap that is on: the group of SQL injection
  signatures is, unless you switched it off, and the action is
  `pow_then_captcha` where you chose none.  It does not wait for your go-ahead
  (`upgrade_review_policy`): it is in force from the reload on.  **Look at
  Settings > Honeypot if pages of your site send requests that a trap
  matches**, such as a database tool with the statement in its address, or a
  path of a group you switched on.  A visitor who has solved a proof of work
  alone gets the CAPTCHA there, and a page's own script a 403 until its visitor
  has solved one.  Set such a trap to `pow_only`, or name the path under
  Settings > Bypass paths.
- **Country and ASN filters, JA4 rows and rate limits: look these over before
  the reload.**
  - **A rate-limit row with a site** limits that site alone.  It limited every
    site.  Clear its site where that is what you want.  It counts whatever the
    site's server block answers for, an alias and the bare address among them,
    where the site is the first name in its `server_name`.
  - **A JA4 row that reads "contains"** matches anywhere in the fingerprint,
    not at its start alone, so a row that blocks can stop more visitors.
    Where the start was meant, switch the row to "regex": the text stays.
    One set to `deny` refuses whichever row stands before it.
  - **A cloud's row on the ASN tab stops at the cloud.**  The rows of Amazon,
    Google, Vultr, Oracle, Alibaba and Huawei went by a part of the name, which
    other companies and the same company's other networks share.  They go by the
    networks machines are rented out on now.  Where a row was meant for more
    than the cloud, add the AS number as a row of your own.  The row of
    QuadraNet had found nothing since that network changed its name, and does
    what it says again.
  - **An AS number in a custom rule** no longer takes that network out of the
    ASN filter.  An organisation row or a preset that denies it does so again.
  - **A filter without its database rests.**  Where the default action was to
    refuse, everyone was refused while the database was missing; now everyone
    gets in.  `unmask doctor` names a filter at rest: run it after the
    upgrade.
  - **A country or network row that says `skip` takes no default rate.**
    Write a rate on the row itself to keep it limited.  One that takes `skip`
    from the tab's default is limited as before.
  - **Exempt and bypassed paths are not counted** by the rates of countries,
    networks and custom rules, whatever the row says.  To limit a path that is
    on the bypass list, write a custom rule with a condition on the path: that
    one counts there.
- **A crawler on "Stop" is stopped at its vendor's own addresses too.**  Until
  now, "Stop" on the UA filter tab, for one crawler or for its group, reached
  only those who borrowed the name: while the vendor's range preset was on,
  the genuine crawler got in.  Two or three minutes after the reload it is
  refused as well.  Look over what is on "Stop" before you reload, a search
  engine above all.  To let the genuine crawler in and give its name no weight
  elsewhere, set it to "Normal checks" and leave the preset on.  `unmask
  doctor` names Googlebot, bingbot, DuckDuckBot and Applebot where they are on
  Stop.
  - Where the vendor's other crawlers use the same list, as Anthropic's do,
    they pass where name and address both fit, and as far as any crawler that
    passes on its name: GET and HEAD, 30 requests a minute from one address
    unless you changed that, and your country, network and custom rules and
    protected paths apply.  Any other request from those addresses is judged
    like anyone's.
  - A monitoring service whose range preset you switched on, with its name on
    "Stop", is stopped from the upgrade on, not from the reload.
  - While a crawler is on Stop, a change in the addresses its vendor publishes
    can ask for a reload; the admin says when.
  - An address in your own rows on the Bypass IPs tab goes on passing
    everything.
- **A range preset you turn off lets its addresses through until nginx has
  loaded the new configuration**, and a few minutes longer.  Reload nginx, as
  after any change; the Bypass IPs tab and `unmask doctor` ("bypass list
  freshness") name the lists that wait.
- **Protected paths: where rows overlap, the strongest mode applies.**  The
  order is `pow`, `captcha`, `pow_then_captcha`; until now the patterns' sort
  order decided.  A row for one site no longer weakens a row or a preset that
  applies to every site.  To keep a page on the weaker mode, switch the
  preset off or narrow the stronger row's pattern.
- **Path rules look at the path that was asked for**, before nginx rewrites
  it: protected paths, bypass paths, and the paths exempt from the country
  and ASN rules.  This matters where `protect.inc` is in the PHP location
  alone.  A rule that names the script there no longer holds for a page that
  only ends in it: `^/index\.php` matched every page, and
  `^/pay/callback\.php$` a request for `/pay/callback`.  Look over the rows
  that name a script -- a payment service's notification on the bypass list is
  challenged otherwise -- and name the path the client asks for.
- **`protect.inc` inside a location covers that location alone.**  If you
  moved it from the server level into `location / { }` because `unmask
  doctor` asked for it, run doctor again: "nginx protect.inc scope" names the
  locations that answer without it, on a PHP site usually `location ~
  \.php$`.  Put the include back at server level, right below the one of
  `server.inc` and above the server's own `rewrite` and `break` lines, or add
  it to the locations named, and reload nginx.
- **Behind Cloudflare alone, the visitor's address comes from
  CF-Connecting-IP**, where unmask takes it from the load balancer's header.
  Nothing to do.  If nginx.conf sets `real_ip_header` itself, unmask leaves
  that alone: `real_ip_header CF-Connecting-IP;` is what Cloudflare
  recommends.  If a Worker of your own on another zone (or on workers.dev)
  stands in front of the site, every visitor through it has one address, the
  Workers': give the Worker a route on the site's own zone, and they have
  their own again.
- **Amazon CloudFront: look at Settings > Network.**  If you had put
  `cloudfront` under `nginx.trusted_lb_presets` in config.yml and saved that
  tab since 0.1.53, the entry is gone, and where the visitor's address is
  taken from the load balancer's header, visitors have had CloudFront's
  addresses since the next reload.  Tick "Amazon CloudFront", save, and
  reload nginx.  The older entry, `aws_cloudfront`, is only for a site whose
  own function at CloudFront sets `X-Client-JA4` on every request: without
  such a function, visitors can choose the JA4 they are judged by.
  That entry follows Amazon's published ranges now.  It had 15 of its own,
  and most of the addresses CloudFront connects to your server from were
  outside them.  From the reload on, the header is read and the visitor's
  address found for all of them, so JA4 rules and bans reach visitors they
  missed, and a visitor whose address changes with it is checked once more.
  A row of your own that filled the gap still works, and can go.
- **Your own rows under "trusted LB / CDN"** with an id or an address range
  that cannot be used stop the tab from saving, and the message names the
  row.  They were left out of nginx's configuration, and dropped by the next
  save, without a word.
- **Bans.**
  - If you edited manual bans on the Bans page with 0.1.53 to 0.1.63, look
    them over: what was not entered again in the dialog was lost (a `deny`,
    the reason, the fingerprint, the end).
  - The BAN buttons on the Bot hunt, Let through and Ban candidates pages ban
    the /64 of an IPv6 address unless you choose "This address only".  An
    address many people share, such as an exit of iCloud Private Relay, is
    banned alone.  Bans placed before stay on the one address.
  - No automatic ban goes on a trusted load balancer's address any more, and
    on a private address only together with the client's TLS fingerprint.
    Bans by hand are not affected.
  - Nodes that share a database hold each other's bans.  Until now a node
    took up the others' only when it had a change of its own, or was
    restarted.  If a ban was meant for one node alone, look through the Bans
    page before you upgrade.
  - Bans placed by a trap follow the rate limit's default action when the
    honeypot tab has none of its own, as the tab says; they used
    `pow_then_captcha`.  Only an install that changed
    `rate_limit.default.challenge_mode` and left the honeypot tab's default
    unset sees a difference: pick an action on the honeypot tab to keep the
    old one.
- **Statistics: "human" comes out lower and "blocked" higher** on an install
  that stops clients holding a pass.  A request stopped by a ban, a deny rule
  or a rate limit counts as blocked now, whatever pass it carried; for bans
  and deny rules that begins with the reload.  In the 30-day chart,
  HeadlessChrome and outdated Chrome versions no longer count as human.  With
  `protect.inc` at server level, "challenges fired" and "blocked" come out
  lower, as the challenge page's own calls leave them.  Hours counted before
  the upgrade keep their figures, so a chart across it shows a step that is
  no change in traffic.
- **Statistics: a page's refused parts are counted apart.**  A picture or a
  `fetch` that arrives without a pass gets a 403, and was counted as a
  challenge served to a bot.  "Blocked" and the funnel's served and silent
  columns come out lower by them, and the Stats page gives their number under
  the funnel.  The figures made of events change with the upgrade, those made
  from the access log once nginx has reloaded.
- **A host disabled under Settings > Sites is no longer counted** in the
  figures made of events, on any page or by `unmask stats`, from the upgrade
  on.  What the statistics had counted by the hour before it stays in them
  until it is a month old.  The figures made from the access log (requests,
  challenges fired, bot requests blocked) are not kept per host and still have
  it.  The setting belongs to one instance, and any of the instances that
  share a database may do the hourly aggregation: disable the host on each of
  them.
- **In monitor mode, "bot access unmask would have stopped" can rise** once
  nginx runs the new configuration: it takes in the requests a ban or a deny
  rule would have stopped.  Those a rate limit would stop are still not in
  it, as this mode counts nobody against a limit.
- **A form sent without a pass is answered with the challenge page** (403)
  where it was sent to; since 0.1.53 it was sent back to the form's page
  (303) and recorded nowhere.  These challenges are counted and listed like
  any other now.  A visitor who passes is told that the form has not been sent
  yet, with a link back to it, where what they typed still is.  Where the
  form's own page can be protected too, visitors pass there, and the form goes
  through at the first try.
- **A visitor whose address changed goes on without a page in between.**  The
  pass follows them to the new address through a redirect to the same URL
  (307), and so it does for what an open page asks for by itself, pictures
  and `fetch`, which got a 403 until the next page.
  - One change of address counts once against `rebind.max_rebinds` (16) and
    `rebind.max_rebinds_per_hour` (10), however many requests it brings.  One
    that begins with a picture or a `fetch` counts against a cap of its own,
    half of each: as shipped, one solve can reach 24 addresses, 15 of them in
    an hour.  If you set the two lower as a hard limit, set them to two thirds
    of it.
  - A visitor whose every connection leaves from another address of one IPv4
    /24, as behind the web filter of some schools, gets through now: one solve
    is carried this far, and the next one takes over from it.  With a
    challenge page of your own (`challenge_html_path`) copied from an earlier
    release the next one does not, until you copy the new `challenge.html`
    again.  The pass budget and the automatic bans count such a solve at the
    address its page went to.  As before, nothing carries a pass on a
    protected path whose action is `pow`, where no JA4 reaches unmask, or with
    `rebind` switched off: there such a visitor solves until a connection
    leaves by an address they solved at, and after a hundred solves the page
    says that it did not work.  And the built-in CAPTCHA has to be answered
    from the address its page went to.
  - On a site with a `proxy_redirect` of its own, reload nginx right after
    the upgrade: until then that line can rewrite where the redirect goes.
  - In the bot hunt, `bv_rebind` is one row per change of address, and
    `bv_rebind_reject` can say `not_taken`: the pass was handed over, and the
    client came back without it.
- **A single sign-on *or* an address, in the server block.**  unmask's own
  pages are not behind the site's sign-on any more.  With `satisfy any`, an
  address list or a password, and `auth_request` together at server level, the
  address list (or the password) is all that is left there: a visitor from
  elsewhere gets nginx's 403 (or a password prompt) where the challenge would
  be, signed in or not.  Before you upgrade, take these lines out of the server
  block and write them in the site's own locations.  `unmask doctor` names such
  a server.
- **A config.yml made from an exported settings file** may hold the mask in
  place of its keys: `grep REDACTED /etc/unmask/config.yml`.  Where that
  finds one, the host has signed its passes with a word anyone can read.  The
  upgrade gives it a key of its own.  Reload nginx right after it, as no pass
  is taken until then, and enter the masked passwords again (mail, database,
  the CAPTCHA provider's secret key).  Until you do, each of them stays
  `***REDACTED***` in the file, what needs it is off, and the admin and
  `unmask doctor` name it.
- **A copy of config.yml's passwords and keys is kept now**, in
  `/var/lib/unmask/config_secrets` (mode 0600, the daemon's user's alone).
  With it, a settings file downloaded from the admin, whose passwords are
  masked, can take the place of config.yml while unmask is stopped.  Look
  after a copy of that directory as you do after config.yml.  Before you go
  back to 0.1.63 or older, enter what `unmask doctor` names as masked: those
  versions take the mask for the value.
- **nginx's access log switched off (Settings > Log management): some bans
  are stopped, and always were.**  They are the honeypot's, those of forged
  crawlers, the auto-ban rule for missing paths and part of the pass budget.
  The page said that only charts would go.  Where the switch is off and one
  of them is on, the admin, the notification list and `unmask doctor` name
  what is stopped.  Switch it on and restart unmask, then reload nginx, to
  have them back.
- **The public test page of a chosen site** (`/unmask/test/site/<site>/`) asks
  for the test pages' password, and is a 404 where those pages or the choice
  of a site are off.  A check of your own that opens it needs the password.
- **A config.yml written by hand: run `unmask doctor` after the upgrade.**  It
  names each row that is not applied as written.
  - A country or network rule whose action is not one of the known words
    takes the default action for rules, where it did nothing.  `pass`,
    `allow`, `none`, `off` and `monitor` go on doing nothing, and `Deny` is
    read as `deny`.
  - A custom rule with a condition of an unknown kind, or with none of its
    values readable, is not applied; it used to be applied without that
    condition.  One such value among others is left out.
  - `server.base_path` is read as `/unmask`, whatever it says: another value
    never worked behind nginx.  If you reach the admin directly under another
    path (a tunnel to the daemon's port), use `/unmask/admin/`.
- **A row for one site whose name is longer than 64 characters** is refused at
  the next save of its tab.  nginx applied such a row, and the daemon did not
  know it.
- **A CAPTCHA provider without its secret key** is not used: visitors get the
  built-in CAPTCHA until the key is set.  Until now nobody could pass it.
- **Users.**  On MariaDB or MySQL, if saving a user ended in "set profile:
  user not found", the role chosen in that save was stored and the password
  was not: look over the roles under Users, and set such a password again.
  An invitation or a reset link ends when the account's password is set
  another way, its address changes, or it is disabled; send the setup link
  again where the person still needs one.
- **`unmask doctor` exits with 1 in more cases:** where `nginx -t` refuses the
  configuration, where the daemon does not answer, where no site includes
  unmask's files, and while a database change this version needs is not
  applied (`sudo unmask migrate` applies it).  A script that goes by the exit
  code hears of them now.  A line marked `[SKIP]` is a check doctor could not
  make, with the command to look yourself; it is no fault.  doctor also warns
  of a `break` or `rewrite` of your own above `protect.inc`, and on MariaDB of
  events older than your retention, neither of which it could see before.
- **Commands: look over what cron and your scripts run.**
  - A word a command does not know ends it with exit code 2 and nothing done.
    Until now it went on without that word and all that came after it.
  - `unmask config-init -out FILE` fails when `FILE` exists: a script that
    runs it has to look first.
  - `unmask backup` refuses to start where the disk has no room for the copy
    (`-skip-space-check` goes on).  Its archive also holds the keys that are
    kept beside the database, and the certificates pasted under Settings >
    Gateway with their private keys: look after it as you do after
    config.yml.
  - `unmask stats -limit` takes 1 to 200; a higher number used to give 30
    rows.  `unmask install-ipgeo -kind all` no longer takes `-path`.
  - `unmask render-nginx -dry-run` prints the configuration without the
    signing key: to put the files elsewhere, use `-out-dir`.
  - A second `unmask serve` does not start on the log socket of a running
    one: give it an `nginx_log.socket_path` of its own.
- **A script that asks an admin address without a session gets 401** where it
  got a 302 to the login page: a request that takes JSON, a post that does not
  take a page for an answer (curl's, unless told otherwise), or one a browser
  marks as made by a page's script.  A GET of a page, a monitor's too, is
  still sent to the login page.
- **An image, or a chroot, with unmask in it.**  The package enables the
  daemon's unit there now, so the daemon starts when the image boots.  The
  config.yml and the setup token made in the image are the same on every host
  that boots from it, and whoever has the image has them.  Where each host is
  to have its own, put its `config.yml` in place and run `unmask render-nginx`
  before nginx starts there.  And take `/var/lib/unmask/.setup-token` out of
  the image: the daemon of each host makes a token of its own at its first
  start, and its log names the file.  Whoever knows the token can make the
  admin account before you do.
- **A container whose config volume was kept and whose data volume is new**
  asks for the setup token, as a new one does, and its log names the file the
  token is in.  Until now there was none to be had.
- **A container set up before 0.1.64: give it a name, once.**  Its events are
  recorded under the container's hostname, a new one with every update of the
  image, and the host filter lists each as a host of its own.  Settings >
  Sites / Hosts > "Set a specific id", save, and restart the container.  One
  set up from now on writes down the name it has at its first start.
- **Gateway container with "Only these hostnames": look over the list before
  it is in force on :80.**  A container first started with names in
  `UNMASK_SERVER_NAME` has such a list, under Settings > Gateway.  It was
  read on :443 alone; now :80 refuses every other hostname as well, with a
  421.  The container's log names the list at every start, and the Gateway tab
  the hostnames that were refused, with how often.
  - Where a load balancer ends TLS and forwards to :80, the list had no
    effect until now, so a name may be missing without anybody having
    noticed.  Compare it with the sites on the dashboard and add every name
    the balancer forwards, or pick "Any hostname".
  - A load balancer's health check goes on if it asks for `/unmask/healthz`.
    On another path it goes on when it asks by address, for `localhost` or
    with no Host, and either the HTTPS redirect's exemptions know it
    (Settings > Network) or it comes straight from a trusted load balancer.
    One that asks for a hostname needs that name on the list.
  - The admin UI and `/unmask/metrics` asked for by address on :80 are
    refused where they were served: add the IPv4 address to the list, or use
    a listed name.
- **Only where `nginx -t` says `"map_hash_bucket_size" directive is
  duplicate`** (or `map_hash_max_size`), which a line of your own in `conf.d`
  could bring about since 0.1.57: the upgrade brings nginx back.  Where nginx
  reads your file after `conf.d/00-unmask.conf` it runs without unmask, and
  nothing is challenged, until you move the line to the top of `http { }` in
  `nginx.conf`, above its `include` lines, run `sh
  /usr/share/unmask/plugin/place-module.sh` and restart nginx.
- **A gateway container that restarts over and over** with `"real_ip_header"
  directive is duplicate` in its log starts again with this image.
- **UA filter: your own rows come before the bundled groups.**  A white-list
  row you added passes a client even where a group set to Stop matches its
  name too (python-requests, okhttp and the like).  Since 0.1.53 such a
  client was stopped, and the page said the opposite.  A black-list row of
  your own still wins over both.  In force once nginx has loaded the new
  configuration.  Look through the white-list rows you added if one of them
  is wider than the tool it was written for.
- **AhrefsBot, UptimeRobot, Pingdom, CCBot and MistralAI-User pass only from
  their vendors' addresses.**  Each passed on its name, which any client can
  send.  From the reload on, the name counts only on a request from the
  addresses its vendor publishes (AhrefsSiteAudit's are AhrefsBot's); a
  request with the name from anywhere else is judged like any client's, by
  the honeypot too.  The genuine ones go on passing, with nothing to set.
  This holds while "Where an IP range can verify a bot, ignore its UA and
  match the address" is on (it is unless you turned it off) and the UA
  filter has the name on Pass.
  - To pass one of these names from any address again -- checks that reach
    the site through a proxy of your own, say -- add a row for it under UA
    filter > "White list -- custom UA patterns".
  - CCBot and MistralAI-User pass by address alone now, as GPTBot does.
    Each has a row under Bypass IPs > Official IP range presets
    (`nginx.bypass_ip_enabled_presets`: `ccbot`, `mistralai-user`), which an
    existing install shows as "auto (from UA policy)".
  - AhrefsBot, UptimeRobot and Pingdom pass with a GET or a HEAD, as
    before.  A check that sends a POST was never passed on the name: to pass
    everything from the vendor's addresses, check its row in the same place
    (`ahrefs`, `uptimerobot`, `pingdom`).  Those rows are off unless you
    check them, as any customer of the vendor can have requests sent from
    there.
  - The lists come with the release, and the daemon refreshes them with the
    other published ranges: half a minute after it starts, then once a day.
  - Those of AhrefsBot, UptimeRobot, Pingdom and Google-Agent are part of
    nginx's configuration, so a change in one asks for a reload, and the
    admin says so.  Until the reload, a check from an address the vendor has
    just added is challenged, and the monitor can report the site as down.
    `unmask-nginx-reload.timer` (under "Every upgrade") does these reloads by
    itself.
- **Google-Agent, Amzn-SearchBot, Amzn-User and MistralAI-Index are named
  crawlers.**  They were on no list, and the genuine ones met the challenge.
  Amazon's two and Mistral's pass from their vendors' addresses, by a row
  each under Official IP range presets (`amzn-searchbot`, `amzn-user`,
  `mistralai-index`).  Google-Agent, which uses a site for whoever asked it
  to, passes once nginx has reloaded, by its name and its address together
  and as far as any crawler goes on its name: with a GET or a HEAD, within
  the budget on the UA filter tab (30 requests a minute from one address, as
  shipped).  A form it sends still meets the challenge where a visitor's
  would.  To pass all of it, check the row `google-agent`, which is off
  otherwise.  To have one of the four challenged as before, set its name to
  "Normal checks" in the UA filter.
- **The AI advisor uses Claude Opus 5.5 where no model was picked.**  It
  used Claude Opus 5.  This touches only an install that has the advisor on
  with Anthropic and left the model to unmask: its questions and reviews go
  to Claude Opus 5.5, whose tokens cost a fifth less and which answers at
  medium effort where Opus 5 ran at high, and the Ban candidates page starts
  without a review until the next run (a review is kept per model).  To stay
  with Claude Opus 5, pick it under Settings > AI advisor.
- **The AI advisor uses GPT-6 Luna where OpenAI is the provider and no model
  was picked.**  It used `gpt-4o-mini`, which OpenAI shuts down on January 14,
  2027.  `gpt-6-luna` is the replacement OpenAI names: its tokens cost less,
  and it thinks before it answers, which is billed as output.  Here too the
  Ban candidates page starts without a review until the next run.  **If you
  picked `gpt-4o`, `gpt-4o-mini`, `gpt-4.1` or `gpt-4.1-mini`, pick another
  model before that day**: OpenAI ends all four, and unmask does not change a
  model you picked.  An OpenAI-compatible server of your own is asked for
  `gpt-6-luna` as well where no model was picked: pick one that it serves.
- **Ask AI shows higher costs with Anthropic.**  Since 0.1.52 the tokens and
  the estimate under an answer left out the prompt cache, which holds most of
  what a question sends.  They are counted now; what Anthropic bills has not
  changed.  Questions asked before the upgrade keep their low figures, so the
  month's total, and the 30-day one on the Ban candidates page, come right
  once those questions are out of them.
- **The AI advisor keeps its lists current by itself.**  While it is on, the
  daemon fetches the provider's model list once a day, with your API key
  (listing models costs nothing), and -- unless the provider is Ollama --
  unmask.sh's list of model prices and default efforts.  `sync_disabled`
  stops the second, as it does the crawler ranges.  With the advisor off,
  neither is requested.
- **The admin counts the pages AI crawlers read.  Reload nginx once for it
  to begin.**  "Read by AI", linked from the "AI / crawler traffic" card on
  the Stats page, shows how often a page went out to an AI's crawler, which
  pages, for what, and how many people came from a link in an AI's answer.
  It rests on two fields the access-log line nginx sends the daemon gains
  with this release's configuration: nothing is counted before nginx has
  loaded it, nor after the fact, and a period is compared with the one
  before it once the record reaches back that far.  The counts are kept for
  93 days, in three new tables (0057) the daemon creates when it starts; of
  a person who came from an AI a digest is kept, not the address.  Nothing
  is decided by them: who is let through, challenged or banned is as before.
- **A privacy notice you wrote from the list on Settings > Page design: check
  it.**  The list, under the footer text, said that the path of a page is kept
  without its query.  The query is kept: the event log has the first 200 bytes
  of the address asked for, the first 300 of the referrer's, and the value of
  the pass cookie, for `events_retention_days` days.  Nothing about what is
  kept has changed; the list names it all now.  The AI advisor's list of what
  it sends was short as well (Settings > AI advisor): the busiest addresses,
  fingerprints and User-Agents of the window go to the model with the
  candidates, ordinary visitors among them.
- **`unmask-release` brings a second OpenPGP key.**  A later release will be
  signed with it; this one, and its repositories, are signed with the key you
  have.  Nothing to do where `unmask-release` is updated with the other
  packages: apt has both keys from then on, and a host whose rpm trusts the
  present key is given the second one a minute or so after the update (EL 9:
  after the update to 0.1.65, see there).
  - Why: until 2026-12-25 a debug log on the machine that signs held the
    private half of the present key, and other accounts of that machine
    could read it.  There is no record of who did, so a new key takes over.
  - Without systemd (EL 6), or where that did not happen (`rpm -qa
    gpg-pubkey` shows the keys rpm has), run `sudo rpm --import
    /etc/pki/rpm-gpg/RPM-GPG-KEY-unmask` once.  A host that updates
    unattended, by `dnf-automatic` or `yum-cron`, stops at the first package
    signed with a key its rpm does not have, with every other update behind
    it.
  - A host that holds `unmask-release` back, or takes the packages from a
    mirror without it, needs the new key by hand before that release.
  - A first install with `dnf` asks about each of the two keys.  Their
    fingerprints are on https://unmask.sh/keys/ and in the README.

### 0.1.63

- **forward-auth's files are gone from the packages.**  0.1.62 removed
  forward-auth; this release stops shipping what it was wired with.  Take
  the forward-auth lines out first, as the 0.1.62 section says: `unmask
  doctor` reports any it still finds, as an error.
  - `unmask-web-nginx` no longer carries `/etc/unmask/forward-auth/server.inc`
    and `protect.inc`.  rpm and apk delete them in the upgrade (an edited one
    stays: as `.rpmsave` with rpm, in place with apk); dpkg keeps them until
    the package is purged.  An nginx that still includes a deleted one goes
    on running, but fails `nginx -t`, and so its next reload or restart.  The
    package output names the files that include them.
  - `unmask-web-apache` is no longer built, and the `unmask` package takes it
    off: dnf and yum in the upgrade itself; apt with `apt full-upgrade` or
    `apt install unmask`, as `apt upgrade` holds the unmask packages back;
    apk refuses the upgrade while it is installed, so run `apk del
    unmask-web-apache` first.  Its conf that served `/unmask/` through httpd
    goes with it, and so does the `/etc/httpd/unmask.lua` link
    (`/etc/apache2/unmask.lua` on Debian; on Alpine the link stays, pointing
    at nothing).  Apache answers 500 to every request of a site whose
    `LuaHookAccessChecker` line still names it.
  - The forward-auth snippets in `/usr/share/unmask/snippets/` are gone from
    the `unmask` package.
- **Crawler range data no longer expires.**  Once the range data was more
  than 30 days old, unmask stopped checking crawler names against the vendor
  ranges it had switched on from the crawler policy, and `DatadogSynthetics`
  against Datadog's addresses: those names passed from any address again.
  The check now goes on with the data it has, as it always did for a range
  preset you enabled yourself.  Nothing changes on an install whose daily
  pull works.  One that does not pull (`sync_disabled`, or a hub it cannot
  reach) keeps checking against what it has, and a crawler that arrives from
  an address its vendor added since then is checked like any other visitor:
  take a current copy now and then, with a newer release or `unmask
  update-iprange -file`.  `unmask doctor` warns once the data is more than
  30 days old, as before.

### 0.1.62

- **forward-auth was removed: a site still on it is no longer protected.**
  The daemon no longer decides anything for forward-auth -- nginx's
  `auth_request`, through the packaged `/etc/unmask/forward-auth/server.inc`
  and `protect.inc` or a snippet, or Apache's `mod_lua` hook.  It lets every
  such request through: no challenge, no ban, no rate limit.  The site keeps
  serving, the dashboard shows a notice while those requests arrive, and
  `unmask doctor` reports an error.  `/unmask/api/check` stays only for the
  module's Web Bot Auth and Privacy Pass checks.  Nothing the packages
  install changes in this release: `unmask-web-nginx` keeps the two include
  files as they were, and its output names the files of nginx's
  configuration that still use forward-auth; `unmask-web-apache` is built
  once more, with the same files, as a transitional package, so that the
  packages still upgrade as one set.  A later release removes both, and an
  nginx that still includes those files will then not load its
  configuration.  Move off forward-auth, before the upgrade where you can:
  - nginx: install `unmask-plugin-nginx` and put the module's two includes
    where the forward-auth lines stand, as in the install guide
    (<https://unmask.sh/install/>), then `nginx -t` and reload nginx.
  - Apache, or an nginx that cannot load a module: put the gateway
    container in front of the server
    (<https://unmask.sh/install/#gateway>), then remove the
    `LuaHookAccessChecker` lines and reload Apache.
- **nginx: reload.**  The rendered configuration names two more crawlers
  that pass by name, Qwantbot and HatchFeed.  Until nginx reloads, the admin
  says "nginx is still running the previous configuration", and those two
  get the challenge as before.  The module did not change, but the plugin
  now carries one for nginx 1.30.9 (released on 9 December), which the
  earlier plugin lacked: a host whose nginx moved to 1.30.9 before this
  release has run without the module, and loads it with a restart of nginx.
- **Sign-in.**  Every operator signs in again once after the upgrade.
  Each account now has a random session stamp (schema update 0056), which
  the admin session carries where it carried the account's session
  generation: a session is good while its account holds the stamp, and a
  sign-out, a password change or a suspension draws a new one.  Nodes that
  hold the same `admin_secret` and keep their own SQLite therefore no
  longer take each other's sessions.  The rule from 0.1.61 stands all the
  same, each such node its own `admin_secret`: the setup wizard of a node
  with no account yet, or of a daemon waiting for its database, still goes
  by the session's signature alone.  Nodes on one MariaDB: upgrade them
  together.  Until they all run this release, a sign-out, a password
  change or a suspension made on a node still on 0.1.61 does not end the
  sessions an upgraded node issued.
- **Ban notifications.**  With ban notifications on, each clock hour's
  first five bans are still sent one by one; the rest of the hour's bans
  go out when the hour ends, as one alert with their count by source and
  the first few addresses -- in the generic webhook payload, the event
  `ban_summary`.  A consumer of the generic payload that counts
  `ban_created` events should add the `count` of `ban_summary`.
- **Challenge endpoints: refused answers are counted.**  The CAPTCHA's answer
  endpoint (`/unmask/api/verify`) refused a call with no page behind it -- a
  body that is not the page's JSON, a page token that is missing, forged, run
  out or another client's -- however often it was sent.  Those refusals are
  now counted per address, to the challenge's per-address limit (Settings >
  Challenge, "Debug payload rate";
  `challenge.default.debug_rate_limit_per_5min`, 20 unless set): an address
  that reaches it is answered 429 by the answer endpoint and by the question
  endpoint (`/unmask/api/captcha/new`), whatever it sends, until the
  five-minute window is over.  A page that works sends no such call, and what
  another site's page can have a visitor's browser send is not counted.
  Nothing to configure; a script of your own that probes the answer endpoint
  meets the 429.
- **Settings keys.**  `nginx.trust_forwarded_site` and `window_sec` (in
  `rate_limit.default`, the `rate_limit.zones` rows and
  `rate_limit.ip_limit` / `ja4_limit` / `ipja4_limit`) were read by
  forward-auth alone.  Both are ignored and named at startup; delete them
  from config.yml to silence the warning.
  Three are new and optional: `auto_ban.probe_api`, `auto_ban.pass_no_page`
  and `auto_ban.pass_rate`, the rules BAN > Auto ban gains in this release.
  They count what the daemon sees itself, with or without the access log:
  calls to the challenge page's endpoints that no page sends; proof-of-work
  passes that come with no sign of the page having run in a browser (no
  request carrying the `Origin` header a browser puts on the page's own
  posts); and new passes earned in a short time.  Each takes `mode`, `key`,
  `action`, `ban_minutes`, `count` and `window_minutes`, and is off until
  its `mode` is set (`observe` lists whom it would have banned, `ban`
  bans): an install that sets nothing bans nobody this way.
- **Schema.**  0056, the session stamp per account.  An account that
  exists at the upgrade gets its stamp at its first sign-in; while a schema
  update or a compaction holds the database's writes, that sign-in is asked
  to come back when it has finished.

### 0.1.61

- **nginx: reload.**  The module did not change.
- **forward-auth is deprecated: this is the last release that carries it.**
  forward-auth mode -- nginx's `auth_request`, or Apache's `mod_lua`, asking
  the daemon about every request -- has taken bug and security fixes only
  since October, and goes away with the release after this one: the decision
  endpoint as those two use it, the packaged
  `/etc/unmask/forward-auth/server.inc` and `protect.inc`, the snippets in
  the source tree and the `unmask-web-apache` package.  Nothing changes for
  an install that uses it in this release, beyond the two fixes in the next
  item.  Before the release after it:
  - nginx: install `unmask-plugin-nginx` (it places the module for the
    nginx you run), put `include /var/lib/unmask/nginx/server.inc;` and
    `include /var/lib/unmask/nginx/protect.inc;` where the two forward-auth
    includes stand, then `nginx -t` and restart nginx.
  - Apache, or an nginx that cannot load a module: put the gateway
    container in front of the server
    (<https://unmask.sh/install/#gateway>).

  `unmask doctor` warns on a host where it finds forward-auth wired (an
  `auth_request /_unmask/check;` in nginx's configuration, or Apache's
  `LuaHookAccessChecker`), and the installer's messages no longer offer it.
- **forward-auth: the packaged configuration clears the headers only the
  module sets, and the decision reads the fingerprint from `X-Client-JA4`
  alone.**  The daemon takes a set of request headers as nginx's word (the
  key a pass is bound to, the rule that decided a request, a TLS
  fingerprint); on the forward-auth path nothing cleared them, so a client
  could send them.  `/etc/unmask/forward-auth/server.inc` and the nginx and
  Apache snippets now clear all of them, and the daemon no longer reads a
  fingerprint from `X-Original-JA4` at all.  The daemon's half needs
  nothing.  For the configuration's half: a `server.inc` you edited is kept
  on upgrade, with the new one beside it (`.rpmnew`, `.dpkg-dist` or
  `.apk-new`) -- take its `proxy_set_header ... "";` lines over; a snippet
  you pasted into a site is yours to update from `snippets/`; then reload
  nginx or Apache.
  The nginx module's own configuration always overwrote these headers and
  is not affected.
- **Docker: a new gateway container binds the daemon to the loopback.**
  The image's entrypoint wrote `server.bind: 0.0.0.0` into the
  `config.yml` it generates on a first start, which left the daemon's own
  port (9477) open to the container's network beside nginx's.  A container
  created from this release binds `127.0.0.1` while nginx runs in the same
  container, and `0.0.0.0` only when `UNMASK_DAEMON_ADDR` says nginx
  reaches the daemon from elsewhere; `UNMASK_BIND` sets the address
  outright.  A volume from an earlier release keeps the file it has: the
  entrypoint says so at every start while that file still binds every
  interface with nginx beside it.  Set `server.bind: 127.0.0.1` in the
  volume's `config.yml` and restart the container -- unless something
  outside the container reaches port 9477 on purpose (a published port, a
  metrics scrape, an nginx on the host), in which case start it with
  `UNMASK_BIND=0.0.0.0` to say so.
- **The name `DatadogSynthetics` passes only from Datadog's addresses.**
  The crawler list has the word among its monitors, which pass on their
  name, and a Datadog browser test sends it at the end of a browser's
  User-Agent -- as any client can.  From this release the rendered
  configuration takes it for the name only on a request from the addresses
  Datadog publishes for its test locations; from any other address the
  request is judged like any client's.  What the name gets is what it got:
  a GET or HEAD skips the challenge, and every other rule applies.  Those
  addresses are not bypassed.  It is in effect once nginx has reloaded,
  while "Where an IP range can verify a bot, ignore its UA and match the
  address" is on (it is unless you turned it off) and the name is set to
  Pass; the UA filter shows it as "address-checked", and `unmask doctor`
  reports it.  The list is refreshed with the other published ranges.
  - Browser tests from a **private location** leave from your own network:
    add its addresses to Bypass IPs before the reload, or they are
    challenged after it.  Where you cannot list them, a row for
    `DatadogSynthetics` under UA filter > "White list -- custom UA
    patterns" passes the name from any address again, as before this
    release.
  - API tests (`Datadog/Synthetics` by default) were never passed on the
    name, and are not now.  To pass everything Datadog's test locations
    send -- API tests and requests with a body included -- check the new
    "Datadog" row under Bypass IPs > Official IP range presets
    (`nginx.bypass_ip_enabled_presets`: `datadog-synthetics`).  It is off
    unless you check it: any Datadog account can send from those addresses.
  - A forward-auth install is unchanged: there the name passes as before.
- **OpenAI's OAI-AdsBot passes from OpenAI's addresses.**  The crawler that
  reads the landing page of an ad submitted to ChatGPT is a named crawler
  now, with a preset of its own under Bypass IPs > Official IP range
  presets (`nginx.bypass_ip_enabled_presets`: `openai-adsbot`).  A fresh
  install has it on.  An existing one gets it without a save while the UA
  filter passes the advertising crawlers (the default): the row then shows
  "auto (from UA policy)".  Ranges you added to Bypass IPs by hand for this
  crawler can go once the row is on.
- **A render into another directory leaves the bypass list in use alone.**
  `unmask render-nginx -out-dir` into a directory other than
  `nginx.output_dir`, `render-nginx -dry-run` and `unmask doctor` used to
  rewrite the bypass list nginx's module reads as it runs (`bypass-ip.txt`,
  beside the ban file) from the configuration they were given; they leave
  it alone now, and a preview's list is written beside its other files.
  If your nginx includes the rendered files from a directory you pass with
  `-out-dir` and `nginx.output_dir` names another, set `nginx.output_dir`
  to that directory: the render into it is the one that keeps the list up
  to date.
- **A trap no longer bans a request over plain HTTP.**  A browser says
  where a request came from (the Sec-Fetch-* headers) only to an HTTPS
  site, so over plain HTTP a link somebody was sent, or an image on
  somebody else's page, arrived saying as little as a scanner does -- and
  the ban, with no TLS fingerprint to go by, held the visitor's whole
  address.  Such a request now gets the trap's answer and no ban, whatever
  "Redirect plaintext HTTP to HTTPS" says (`nginx.https_redirect`); the
  automatic bans' rules do not count it either.  A scanner that also
  probes over HTTPS is banned there as before.  A site with no HTTPS at
  all gets the trap's answer and no ban.  There is no setting.  The daemon
  alone makes this change: nginx needs no reload for it.
- **The automatic bans leave a crawler's name, a bypass and a verified
  link preview alone on a location without the gate.**  On a location that
  does not include `protect.inc` the log said only that no gate saw the
  request, and the rule counted a crawler passed on its name, a bypass
  address or path, and a link preview checked by its network, there too.
  It reads what the configuration makes of the client from the line now: a
  crawler passed on its name is counted only while "Count crawlers passed
  on their name alone too" is on
  (`auto_ban.probe_4xx.count_named_crawlers`), a bypass and a verified
  preview never.  A client that holds a pass is counted as before,
  whatever name its User-Agent wears.  The line carries a new field for
  the bypass (`bx=`), so this takes the reload above; until then a bypass
  on such a location is counted as before.
- **A trap no longer bans a request that carries an `Origin` header.**  A
  browser's WebSocket handshake carries no Sec-Fetch-* header and no
  Referer, only `Origin`, so a page anywhere could open a WebSocket to a
  trap URL and have its visitor banned as a scanner.  The access-log line
  says now whether the request carried the header (`og=`, never its
  value), and such a trip gets the trap's answer and no ban; the automatic
  bans' rules do not count it either.  A forward-auth install reads the
  request's own header and needs nothing more.  The log line changed, so
  nginx needs the reload above for this one; until then a trip is judged
  as before.
- **A trap does not fire on a bypass path.**  The settings page says a
  bypass path is let through every check, the trap included, and nginx
  kept that for its answer -- but the access-log line said a trap had
  matched for any URL that fit a trap pattern, and the daemon bans from
  that line.  A client that called a bypass path with such a URL (the
  query counts: an API consumer, a webhook sender, your own server
  passing on a visitor's search text) was answered by the site and then
  banned on every URL for the length of the trap's ban.  The line says no
  trap on a bypass path now, with or without the gate.  A POST to a path
  bypassed for GET, HEAD and OPTIONS only is judged as before, and so is
  a trap URL on a location that merely has no gate.  The log line
  changed, so nginx needs the reload above for this one; until then such
  a request is banned as before.  If callers of a bypass path were banned
  by a trap, remove those bans on the bans page: their reason names the
  trap and the URL.
- **The automatic bans do not count a streaming video's files.**  The 4xx
  rule leaves out the files a page is made of when a request names no
  Sec-Fetch-Dest.  Playlists (`.m3u8`, `.mpd`), segments (`.ts`, `.m4s`,
  `.aac`) and subtitles (`.vtt`) are on that list now, so a player that
  meets an expired or removed stream is not taken for a scanner.  There is
  no setting, and nginx needs no reload for it.
- **An automatic ban no longer replaces a ban you placed.**  The ban list
  holds one ban per address and fingerprint, and every automatic ban -- a
  trap's, the pass budget's, a forged crawler's, an escalation to the
  whole address -- was written over whatever stood there.  A client you
  had banned for good, or with the action deny, got a trap's ban that ends
  in a day instead the first time it requested a trap URL, and your reason
  was gone.  A ban an operator placed now stays as placed until an
  operator changes or lifts it.  Between automatic bans the later end and
  the stricter action are kept.  If you rely on manual bans, look through
  the bans page once: one that was replaced before this release shows the
  trap as its source and an end within a day, and has to be placed again.
  There is no setting, and nginx needs no reload for it.
- **The list of automatic bans is bounded.**  A client that is banned
  already as a whole address, or as an IPv6 /64, no longer adds a row for
  every new TLS fingerprint or address it shows to a trap: the ban that
  covers it is refreshed instead, at most once an hour (or half the ban's
  length when that is shorter).  And the automatic bans stop at 50,000
  rows, 5,000 of them on a prefix: past that, the ones that end soonest
  make room for new ones.  Bans an operator placed are never counted or
  dropped.  `/metrics` counts the dropped ones
  (`unmask_ban_auto_dropped_total`), and the daemon's log says so once a
  minute while it happens.  With a long list, where one write of the ban
  file takes long, a stream of new bans is written out less often (the gap
  is ten times the write, at most five seconds), so a new ban can take a
  few seconds to reach nginx then.  There is no setting, and nginx needs
  no reload for it.
- **Four shipped patterns bound what they repeat.**  The two rows that read
  Safari's User-Agent, the notification-preview entry of the crawler list
  and one row of the WordPress honeypot preset left "any characters" open
  in their middle; each now allows a bounded stretch there.  What stops
  matching: a User-Agent with more than 200 bytes between `Version/x ` and
  `Safari/` is not read as Safari's (it is judged without a browser
  family, which contradicts nothing); a notification extension whose name
  and `CFNetwork` are more than 100 bytes apart is not passed as one; a
  theme URL with more than 200 bytes before `.php` does not trip the
  WordPress trap.  Patterns you wrote are not touched.  The rendered maps
  change, so this takes the reload above.
- **The challenge page's endpoints refuse a POST that is not the page's.**
  `/unmask/api/verify`, `/unmask/api/debug` and `/unmask/api/bvj` answer
  415 to a body that is not `application/json` and 403 to a request the
  browser marks cross-site.  The challenge page always sent JSON; a script
  of your own that posts to these endpoints (a monitor, a test) must send
  `Content-Type: application/json`.  A challenge page left open across the
  upgrade completes as before, except that a proof of work solved on it
  gets no roaming credential (`_bvj`) until the page is loaded again.  The
  daemon alone makes this change.
- **A pass that ends as a download says so.**  When the address a visitor
  passed the check for answers with a file, the browser keeps the page
  that asked for it on screen -- the challenge page, or the relay page
  that follows it -- and that page went on saying "Loading this site".
  It now says that the download has started, and links to the page before
  and to the same address once more.  There is no setting.
  - **nginx tells the page, once it has reloaded.**  The rendered
    `http.inc` adds one `Set-Cookie` to an answer that is a file -- sent
    with `Content-Disposition: attachment`, or of a type no browser shows
    (an archive, an installer, `application/octet-stream`) -- when the
    request is the one a challenge page left with: that request carries a
    cookie of the page's, `_bvd`, and the answer returns it.  No other
    answer gets a header, and neither cookie lasts longer than twenty
    seconds.  The page then says "Your download has started." at once.
  - **Some visitors are also taken back.**  On a desktop Chromium (Chrome,
    Edge) with a mouse, on an HTTPS site, a visitor who followed a link or
    opened the address themselves is taken back a moment later to the
    page they were on -- where the browser leaves a visitor who follows a
    link to a file with no check in between; the download runs on.
    Everyone else is shown the line and the link back: other browsers,
    touch screens, a tab opened for the file, and a visit the page before
    started by a refresh of its own.  Where the page before was the
    result of a form sent with POST and the browser has not kept it,
    Chrome shows its "Confirm Form Resubmission" page in its place, and
    sends nothing by itself.  A challenge page of your own
    (`challenge_html_path`) copied from an earlier release takes nobody
    back until you copy the new `challenge.html` again.
  - **Where that header does not reach.**  It is one `add_header` at the
    `http` level, and nginx inherits an `add_header` only into a block
    that declares none of its own.  A `location` that has an `add_header`
    (a cache policy, a frame policy), or whose `server` has one (HSTS),
    answers without the cookie, and the page goes by the clock as below.
    To have nginx's word there too, put the same line into the block that
    answers with the file, below its own `add_header` lines:
    `add_header Set-Cookie $unmask_dl_cookie;`.  Below, because the line
    reads the answer's headers as nginx comes to it: a
    `Content-Disposition` the block adds itself has to stand above it.
    For a file an application hands over with `X-Accel-Redirect`, the
    block is the one that serves the file.  From nginx 1.29.3,
    `add_header_inherit merge;` in the `server` block brings the line into
    every block below it as well -- together with the other headers of the
    levels above, which those blocks then send besides their own.  In a
    `location` alone it is not enough when the `server` has an
    `add_header`: the `server` has lost the line already.  unmask
    does not write the line into `server.inc` or `protect.inc`: there it
    would be the first `add_header` of a block that inherits yours, and
    would end that.  The gateway container needs nothing.  A forward-auth
    install does not read `http.inc` and goes by the clock.
  - **Without nginx's word the page goes by the clock**, with or without
    the reload.  Still on screen two seconds after it left for an address
    that ends as a file's does (`.zip`, `.pdf` and the like), or five
    seconds for any other, it says "If this was a file, your download has
    started." above the same two links.
  - **The `Referer` of a file's request.**  An address that ends as a
    file's does leaves without the relay page, so its request carries the
    challenge page's own address as `Referer`, where 0.1.53 to 0.1.60
    kept the referring site's: a rule of your own that reads the `Referer`
    of a download (hotlink protection, a report from the log) sees the
    site's own address for a visitor who passed a check there.

  If you let a download path through without a check because of the page
  that stayed, that entry can go.
- **The pass budget bans the /64 that spent it, and keeps its counts when
  its table fills.**  For an IPv6 client the budget counts a /48, and the
  ban used to land on the /64 that happened to show the pass over the
  budget.  It now goes to the /64 that brought more than half of the day's
  passes; where none did, nobody is banned and the daemon logs a line.  So
  a /48 whose passes are spread over many /64s is no longer banned by the
  budget.  One address is counted under at most 64 TLS fingerprints, and a
  full table drops its lowest counts instead of starting over;
  `unmask_pass_budget_evicted_total` on `/metrics` counts those drops.
  IPv4 is unchanged.  There is no setting, and nginx needs no reload for
  it.
- **The pass budget keeps counting when the log reader's table of the day
  is full.**  The reader records the passes each address showed in a day
  (200,000 addresses, 500,000 passes), and it told the budget of a pass
  only while that table had room.  A pass it has no room to record is now
  reported all the same, so on a site busy enough to fill the table the
  budget may place bans late in the day that it did not place before.  The
  statistics are unchanged.  There is no setting, and nginx needs no
  reload for it.
- **`/metrics` says how full the pass budget's table is.**  Two new
  gauges: `unmask_pass_budget_clients` (the clients the table holds, of
  200,000) and `unmask_pass_budget_passes` (the passes it holds for
  them).  Nothing else changes.
- **The admin UI no longer takes a link-local IPv6 peer for the unix
  socket.**  A web server that reaches the daemon over TCP from an `fe80::`
  address had its `X-Real-IP` and `X-Forwarded-Host` believed, as the
  socket's are.  They are not believed now: the admin allowlists and the
  sign-in lock see that server's own address.  Nothing changes for a
  daemon reached on the loopback or the unix socket (the package's
  default).
- **Several nodes: `admin_secret` goes with the accounts.**  A rule for the
  configuration; nothing in this release changes.  The key signs the
  admin's sessions, and a session names its account by the account's
  number in the database.  Nodes that hold the same key and each keep
  their own SQLite can therefore accept each other's sessions, as
  whichever account has that number there, and a sign-out or a password
  change on one node does not end the session on another.  What every
  node of a site shares is `bv_secret` and `captcha_secret_base`, the keys
  of the visitor's pass and of the CAPTCHA.  Where a whole `config.yml`
  was copied from node to node, give each node that keeps its own SQLite
  its own `admin_secret` (any random string); the operators sign in again
  on that node once the daemon has read the file.  Nodes on one MariaDB
  share the accounts and may share the key: an admin reached through one
  address in front of several nodes needs both.
- **The over-block breaker counts only what the daemon itself saw.**  It
  used to take a failed answer and a pass as the challenge page reported
  them.  A failed answer now counts only when the daemon's own verify
  refused it; a pass only as the daemon read it off the pass report's own
  request -- a pass it vouches for, or one that verifies for nothing (the
  loop of a site behind a proxy whose addresses nginx was not told to look
  through); and an IPv6 address counts as its /64.  A browser that reports
  a pass and presents no cookie at all is no longer counted: the daemon
  cannot tell it from a crawler that keeps none.  So the numbers in the
  breaker's notification can be lower than before for the same traffic;
  its thresholds are unchanged.  Behind a balancer, an answer refused by
  one node and reported to another is not counted.  There is no setting,
  and nginx needs no reload for it.
- **The live page's refusals come from the daemon's own record, and a
  beacon nested deeper than the page sends is refused.**  The challenge
  page's beacon is stored with the page's JSON as its payload, and a
  client could put the daemon's own marks into it: the live page then
  counted refusals the daemon never made, under reasons the client
  named, and kept every distinct reason in memory.  The live counter now
  reads a refusal only from the daemon's own record of a served request,
  and keeps a bounded number of reasons a minute.  A beacon nested deeper
  than eight levels is answered 400: one such row made the statistics
  queries that read the payload in SQL fail on SQLite for as long as the
  row was in their range.  A row like that stored before this release
  still does; if statistics cards show "data incomplete" with a
  `malformed JSON` line in the daemon's log, the row leaves with the
  event retention.  There is no setting, and nginx needs no reload for
  it.
- **A range from a feed is checked and written in one spelling.**  The
  floor on how wide a crawler's published range may be (a /8, or a /16 for
  IPv6) was read past by a range whose prefix length is written with a
  leading zero: the check did not read it as a range, and nginx did.  The
  check now reads a range as nginx reads it, and the daemon writes every
  range it took from a feed in the canonical spelling.  A range file on
  disk that holds another spelling of a range is rendered differently
  once, so `unmask render-nginx` reports a change the first time and the
  reload above takes it in; the ranges themselves are the same, less any
  that was too wide.
- **Crawler verification by reverse DNS compares addresses, not their
  spellings.**  With `crawler_verify` on (it is off by default) and a
  listener that takes both address families, nginx names an IPv4 client
  as `::ffff:a.b.c.d`; the forward lookup answers `a.b.c.d`, the two
  strings differed, and a genuine crawler outside the published ranges
  was taken for a forged one and banned.  On such a server, look through
  the bans of IPv4 addresses whose reason reads `forged <name> (rDNS)`
  and remove the ones that should not be there.  There is no setting,
  and nginx needs no reload for it.

### 0.1.60

- **nginx: restart.**  The module changed: restart nginx once the plugin
  package has been upgraded; a reload keeps the module it has loaded, and
  the admin says so.  The change: a ban on one IPv4 address now holds on a
  client nginx sees as `::ffff:a.b.c.d` -- on a listener that takes both
  address families (`listen [::]:443 ipv6only=off`), or behind a proxy that
  writes the address so -- and a ban typed that way holds on the plain
  address.  Until the restart nginx goes on with the module it has: such a
  client is held by a ban on a range around it, not by one on its address
  alone.
- **Security: the rendered configuration closes two ways round a limit.**
  They are in the files unmask renders, which nginx reads when it reloads
  or restarts; the restart above brings them.
  - A rate-limit zone with path patterns counts a request by the path nginx
    serves as well as by the request line as sent: `/wp-login%2Ephp` was
    not counted by a zone for `^/wp-login\.php`.  A pattern written against
    the request line -- one that names the query, or an escape -- matches
    as it did.  A zone may now count requests it did not: those that reach
    its paths under another spelling.
  - Where unmask's challenge is a rewrite (nginx older than 1.17.6,
    `nginx.rate_compose_mode: never`, or a daemon that found no nginx on
    its own host to ask the version of) and your own configuration sets a
    `limit_req` or `limit_conn` at server scope: a client over that limit
    was let through to the page it asked for, with no challenge.  It is now
    answered with your limit's own 503.
- **Security: a daemon that answered is no longer taken for one that is
  down.**  When nginx cannot reach the daemon it serves the page asked for,
  unchallenged (fail-open).  It did the same for every 502 of its own from
  the daemon's location, and one of those is an answer whose header did not
  fit `proxy_buffer_size` (4096 bytes unless you set it): a form posted with
  a Referer of about 4 KB -- and, with Privacy Pass on, any request under a
  Host of about 3 KB -- was passed to the site with no challenge.  Two
  changes close it.
  - The daemon holds what it repeats of a request to a length, and sends no
    response header nginx's default buffer cannot hold.  In effect as soon
    as the package has restarted the daemon, on every nginx.
  - The rendered configuration replays a request only for a daemon nginx
    could not connect to (nginx 1.15.7 and later), or one that sent nothing
    back (1.11.4 to 1.15.6); an older nginx has no way to tell and replays
    as before.  `unmask doctor` says which your nginx has ("daemon-down
    fail-open").  In effect from the restart above.  A request that was
    passed in that state is now answered 502, "unmask admin answer
    unusable": nginx's error log names the cause beside it (`upstream sent
    too big header`, `upstream prematurely closed connection`).  If your
    own configuration sets `proxy_buffer_size` below 4k for the server,
    look for that line after the upgrade.
  To see whether it was used before the upgrade: BAN > Let through lists
  the addresses passed with the reason "down" (from 0.1.59), and nginx's
  error log has `upstream sent too big header` for each such request.
- **Schema (MariaDB only).**  0054 widens the category column of the three
  crawler tables and 0055 the key column of the two hourly rollups.  Both
  are applied when the daemon starts, and InnoDB widens such a column in
  place.  Until this release, on MariaDB, a request from Apple's
  notification-preview fetcher stopped the access-log counters until the
  daemon was restarted, and a challenge that named a rule of some 110
  characters or more stopped the hourly rollup; statistics that stood
  still for either reason move again from this upgrade on.  SQLite needs
  neither change.
- **The daemon classifies a request by the first 512 bytes of its
  User-Agent**, as nginx logged it.  A crawler names itself well within
  that.  A client that names one only further in is no longer counted as
  that crawler, and a honeypot trip by it bans it.
- **The honeypot bans a request that says nothing of where it came from,
  and no other.**  A trip a page caused has banned nobody since 0.1.53.  A
  trip the browser says its user started -- a typed address, a bookmark, a
  link opened from a mail or chat app, whatever those redirect to -- now
  bans nobody either: a link to a trap got whoever opened it banned.  Every
  trip is answered as the trap says, as before.  What you may notice: a
  scanner that drives a real browser, or sends a browser's `Sec-Fetch-Site`
  header, is no longer banned by a trap; and opening a trap's URL in your
  own browser to try it bans nobody -- request it with `curl`.  In effect
  as soon as the package has restarted the daemon.
- **Settings keys: one new, optional.**  `auto_ban` holds the rules of BAN >
  Auto ban, which ban a client by themselves from what the access log shows.
  The first, `auto_ban.probe_4xx`, bans one that asks for many different
  paths the site answers 4xx for.  Every rule is off until its `mode` is set
  (`observe` lists whom it would have banned, `ban` bans): an install that
  sets nothing bans nobody this way.  The rule reads each request's status
  from the line nginx logs to the daemon, which the rendered configuration
  writes from this release on (`st=`, and the path of a pass holder's
  request the site answered 4xx).  It counts nothing until nginx runs that
  configuration -- the restart above brings it -- and the page says so
  while it does not.

### 0.1.59

- **nginx: restart.**  The module changed: restart nginx once the plugin
  package has been upgraded; a reload keeps the module it has loaded, and
  the admin says so.  The change is inside the module: its parsers check
  their pointers before they use them.  Nothing it does at run time is
  different, so until the restart nginx goes on serving with the module it
  has, as it did before the upgrade.
- **Security: the restart also closes a way round bans.**  Up to 0.1.58 a
  banned client, or one a deny rule refuses, reached the site by writing its
  path as `/unmask/../...`.  The fix is in the configuration unmask renders,
  which nginx reads when it reloads or restarts: until then a ban can still
  be walked round.
- **The challenge page loads its script from a file.**  On an install that
  uses the nginx module, the page no longer carries `challenge.js`: it names
  `/unmask/static/challenge.<hash>.js`, which a browser keeps for a year, and
  a client that runs no script is sent the page alone, a fifth of what it
  was.  Nothing is asked of you.  What to know:
  - A browser that cannot load the file -- an extension, a proxy, a
    connection that dropped -- is given the page with the script inside, as
    before: the page sets a cookie, `_bvi`, for an hour and loads itself
    once more.  `unmask stats -kind script` counts the serves answered that
    way against all serves: where they are a large share, something in
    front of the site is keeping the file from your visitors.
  - A CDN or cache in front may keep `/unmask/static/challenge.*.js`: the
    name changes with the content.  A rule there that blocks the path, or
    rewrites scripts on the way through, sends every browser to the page
    with the script inside; the challenge still works, at the old size.
  - Settings > Challenge has a box, "Put the script inside the page on
    every serve", which restores the page as it was; a site can be given
    its own answer there.  In `config.yml` it is `challenge_js_inline`
    under `challenge.default`.
  - Your own page (`challenge_html_path`), copied from a release before
    this one, keeps the script inside until you copy the new
    `challenge.html` again: the script that watches the file is part of the
    page.  Your own script (`challenge_js_path`) is served under a name of
    its hash like the built-in one, and as you wrote it.
  - Forward-auth and Apache installs serve the page they always did.
- **The daemon compresses the challenge page.**  On an install that uses
  the nginx module, a client that reads gzip is sent the page compressed by
  the daemon, a third of its size.  Before, that was nginx's to do: it took
  `gzip on` in your configuration, `gzip_proxied` as well behind a load
  balancer or a CDN, and the 429 page of a rate limit was never compressed.
  Nothing is asked of you.  What to know:
  - An nginx that compresses the page smaller than gzip does (brotli), or
    that rewrites it on its way out (`sub_filter`), is no longer given the
    page as it is.  Untick "Compress the page (gzip)" on Settings >
    Challenge to hand it over as before; a site can be given its own
    answer there.  In `config.yml` it is `challenge_page_gzip: false` under
    `challenge.default`.
  - Forward-auth and Apache installs are sent the page uncompressed, as
    before.
- **The built-in challenge script is served without its comments**, in the
  file and in the page.  The code is the same, line for line; if you read
  the script in the browser's developer tools, the commented source is
  `/usr/share/unmask/challenge/challenge.js`.
- **The admin lists who got pages without a challenge.**  BAN > Let through
  shows, by the ground each passed on, the addresses behind the requests
  the site answered without a challenge, with a ban beside each.  It is fed
  by two fields the rendered configuration adds to the line nginx logs to
  the daemon (`why=`, `lp=`): the list fills once nginx runs the new
  configuration -- the restart above brings it -- and is empty until then.
  The `unmask` log format, for an access log of your own, now ends in
  `why=`; a parser of yours that reads the line to its end has one more
  field to expect.
- **Schema.**  0052 adds two tables, the counts and the addresses behind
  that list, and 0053 an index to the second, for the list's read.  Both
  are applied when the daemon starts.

### 0.1.58

- **nginx: restart.**  The module changed: restart nginx once the plugin
  package has been upgraded; a reload keeps the module it has loaded, and
  the admin says so.  From the restart on, the module reads the bypass list
  from `bypass-ip.txt`, which the daemon writes beside the ban file at every
  render: a saved Bypass IPs row, and crawler ranges as they are fetched,
  take effect within a second, with no reload and no reload notice.  And
  nginx holds a pass to the cookie windows of the site it is presented on
  (Settings > Challenge, a site's own values): until now it applied the
  default's on every site, so a site set shorter kept its passes too long
  at nginx and one set longer lost them early.  If a site of yours has its
  own windows, they start to apply at this restart.  Two more things follow
  it.  A pass of proof-of-work grade or less -- the one the math fallback
  gives a client that typed nothing, the one given while the over-block
  breaker has enforcement suspended -- is held to the proof-of-work window,
  no longer the CAPTCHA one.  And of two banned ranges an address lies in,
  the narrower decides, as it does in the daemon's own reading of the list;
  an IPv4 range also holds for a client nginx sees as `::ffff:a.b.c.d`.
- **Settings keys.**  `rate_limit.reuse.pass_per_hour` became
  `rate_limit.reuse.pass_requests`, with `pass_minutes` beside it: one
  pass's budget is so many requests every so many minutes, and the window
  is yours to set (Settings > Rate limit).  The default, 500 every 60, is
  what nginx was given before, so an install that never set the key sees no
  change.  The old key is ignored and named at startup: an install that set
  it runs the default until the figure is written as `pass_requests` (the
  log line gives the line to write) or entered on the settings page -- look
  for it if you raised the figure for a site whose pages call an API many
  times a minute.  A shorter window stops a burst sooner: 100 every 5
  minutes lets one pass spend 100 at once and 20 a minute after that.  The
  figure is at least the minutes -- nginx refills a whole request a minute
  at the least -- and the settings page refuses anything else.
- **`unmask doctor`** now warns of four things it let pass before:
  - a public range in a `set_real_ip_from` of nginx's own files that no
    trusted load balancer covers: a client in that range chooses the
    address unmask sees.  Narrow it to the load balancer's own addresses,
    or add them to unmask as a trusted load balancer (Settings > Network).
  - `server.bind: ""` in `config.yml`, which listens on every interface.
    Leave the key out for 127.0.0.1.
  - crawler range files that were written lately from a document generated
    more than 30 days ago: the pull works and its source has stopped, a
    mirror or a cache that keeps answering with an old copy.  The age of
    the range data is now the document's own, not the day it was fetched
    or imported, so an install that imports by hand
    (`unmask update-iprange -file`) takes a current copy at least that
    often.  Past 30 days the range presets unmask switched on by itself
    from the crawler policy stand down, as before, and those crawlers are
    passed by their name (until 0.1.63, which keeps checking: see its
    section).
  - a MariaDB on another host reached without TLS, which is the default:
    the database password and every event row cross the network as they
    are.  Set `db.mysql_tls` in `config.yml` (`true`, the path of the CA's
    PEM file, or `skip-verify` for a self-signed server) and restart
    unmask.
- **Admin pages load from their own origin only.**  The admin's
  Content-Security-Policy now also carries `default-src 'self'; img-src
  'self' data:; style-src 'self' 'unsafe-inline'`.  Nothing in a stock
  install is affected.  A proxy in front that adds an image, a stylesheet or
  a font from another origin to the admin's pages (a banner or a web font
  put in with `sub_filter`) will find it refused by the browser: exclude
  `<base>/admin/` from it.  Each refusal is a line in the daemon's log
  (`admin csp violation: ...`), as for scripts since 0.1.56.
- **Pass signatures can be 128 bits.**  A pass's signature was the first
  64 bits of its HMAC.  The daemon and the module now also verify the first
  128 bits of HMAC-SHA256, and `secret.sig_hash: sha256-128` in
  `config.yml` issues it.  Nothing changes on an upgraded install until you
  set it; do so once every nginx that verifies the site's passes runs the
  0.1.58 module, restarted onto it -- every node, where several share one
  `bv_secret`.  Passes signed before stay good for their window.  The
  module says in the access log what it verifies (`mc=`, its
  `$unmask_module_caps`), and while a line says the module in front of the
  daemon does not verify the form, the daemon holds it back and signs as
  before, so a setting made ahead of the restart refuses nobody;
  `unmask doctor` reports it as not in effect yet.  A new install is set to
  `sha256-128` by `unmask config-init` and by the container's first start.
  A later release makes it the default, and a later one still stops
  accepting the 64-bit signatures and HMAC-SHA1.
- **Community Bans: a list not confirmed for 30 days is no longer
  enforced.**  An install whose pulls fail -- a firewall, a certificate the
  host no longer trusts -- went on enforcing the list of its last good pull
  for as long as that lasted.  Now a shared ban leaves at its own expiry
  whether or not the hub answers, and once no pull has reached the hub for
  30 days the whole list is set aside (the daemon's log says how many
  entries); it is applied again when a pull succeeds.  Your own bans are
  not part of it.
- **SysVinit hosts: the daemon's log is 0640.**  `/var/log/unmask.log` and
  its rotated copies become `unmask:unmask` 0640 at the service's next
  start; they were readable by every local user.  A log shipper that reads
  the file as another user needs the `unmask` group.
- **Mail: STARTTLS, where it is on, is required.**  With STARTTLS switched
  on (Settings > Notifications; `smtp.starttls: true`), the daemon sent in
  the clear when the relay did not offer it.  It now sends nothing and logs
  why, and the settings page's test send shows the same message.  A relay
  on the same host (loopback) is still sent to in the clear.  If your relay
  is on another host and takes no STARTTLS, switch the setting off, or the
  password-reset, invitation and alert mail stops with the upgrade.  Port
  465 is not affected.

### 0.1.57

- **nginx: reload.**  The module file is the one 0.1.56 shipped, so the
  plugin package says "module unchanged" and nginx needs no restart.  The
  rendered configuration changes: run `nginx -t` and reload.  The reload is
  what brings this release's nginx-side fixes in -- the Google Cloud preset
  and the untrusted JA4 header below, the SQL-injection trap's pattern that a
  crafted URL could hold a worker on, the access-log line's fields, and the
  static-assets bypass preset, which now passes the sitemaps a sitemap index
  names and `/llms.txt` (GET, HEAD and OPTIONS).
- **Google Cloud load balancer.**  The `gcp` trusted-LB preset no longer
  trusts 35.227.0.0/16, most of which is Google customers' machines.  It
  trusts the load balancer's proxy ranges and reads past 35.227.192.0/18 in
  `X-Forwarded-For`, where global load balancers' own addresses are: nothing
  to do when your load balancer's address (its forwarding rule's) is in that
  range.  One elsewhere -- another range, IPv6, a regional load balancer --
  had to be listed as a trusted LB of your own before, and still does.  If
  your own `nginx.conf` sets `set_real_ip_from 35.227.0.0/16`, narrow it to
  35.227.192.0/18 or to your load balancer's address.  `unmask doctor` now
  warns when every request of the last hour from outside the load balancer's
  ranges came from one address.
- **A JA4 header from an untrusted address.**  With a trusted-LB preset on,
  a request that reached the origin directly and carried the load
  balancer's JA4 header is judged by its own connection's fingerprint, no
  longer recorded as `NOT_TRUSTED`.  Nothing to do but the reload.
- **nginx is no longer a dependency of the rpm and deb packages.**
  `unmask-plugin-nginx` and `unmask-web-nginx` suggest it: on a host without
  nginx, install it first.  Where `dnf` installed nginx as a dependency of
  an earlier unmask, run `sudo dnf mark install nginx` so that `dnf
  autoremove` leaves it.  apt keeps a suggested package installed.
- **An nginx built from source.**  New: the plugin runs on an nginx no
  package installed -- built by hand or by a hosting panel -- when it is
  built `--with-compat`.  The packages keep the module and their include
  files in their own directories and print the two `include` lines to add
  to that nginx's `nginx.conf` (README, "Requirements").  Nothing changes
  for an nginx installed from a package.
- **systemd.**  Picking the module for the installed nginx version is now a
  unit of its own, `unmask-place-module.service`, started before nginx's
  service (as a step of that service it ran after the distributions' own
  `nginx -t`, and a host nginx upgrade kept nginx from starting).  The
  plugin package installs it and a drop-in that has `nginx.service` want it;
  nothing to do.
- **SysVinit and OpenRC (CentOS 6, Alpine).**  The package adds the unmask
  user to the group nginx's workers run in, and the access-log socket is
  shared with them by group, no longer with every local user.  On SysVinit
  it also installs `/etc/logrotate.d/unmask` (weekly, eight kept) when no
  such file exists; if you already rotate `/var/log/unmask.log` with a file
  of your own, keep one of the two.
- **Apache.**  Copy this release's `apache-unmask.lua` over your
  `unmask.lua` again, as at install: a visitor who passes the challenge then
  lands on the page they asked for, no longer on the site's top page.
- **Settings to look at.**
  - The public test pages' site picker came back on at every daemon start;
    if you had turned it off, turn it off again.
  - A save of a site's own challenge or design form stored the built-in
    value of every field left unset -- a seven-day PoW cookie where the
    global setting said one day.  Open each site's form, where inherited
    fields are now marked, and clear what should follow the global setting.
    A display style saved for a site takes effect from this release.
  - A bypass path of your own gains a methods picker (`safe_methods_only`):
    existing rows keep passing every method.
  - `unmask doctor` names patterns in `config.yml` that nginx cannot compile
    (the settings page now refuses them), and regex locations whose `$1`
    unmask's maps empty (use a named capture there).
- **config.yml.**  The daemon re-reads the file seconds after it changes --
  an edit, or `unmask upgrade-review --apply` -- and renders; reloading
  nginx stays yours.  A malformed address or socket path in it now stops the
  render and keeps the previous files (the log and `unmask doctor` say
  which), and a malformed range of a custom load balancer is left out with a
  warning.
- **Bans on a relay's exit.**  No automatic ban is placed on an address in
  the relay list (iCloud Private Relay, web gateways): one visitor's trap hit
  banned everyone behind that exit.  Bans placed by hand apply as before;
  automatic ones placed earlier run until they expire.
- **Schema.**  0051 adds one table, the per-site crawler counts behind the
  crawler card's site picker and its CSV.  It is created when the daemon
  starts.

### 0.1.56

- **nginx: restart on older systems, reload elsewhere.**  The module files
  for OpenSSL 1.1, OpenSSL 1.0 and glibc 2.12 hosts (RHEL 8 and its
  rebuilds, Debian 11, Ubuntu 20.04, CentOS 7, CentOS 6) are now built with
  the stack protector, RELRO and `BIND_NOW` the current build already had,
  so the module changes there: restart nginx after the plugin package has
  been upgraded.  On other hosts the plugin package's output says whether
  the module file changed, as on every upgrade.
- **Forward-auth.**  The decision endpoint no longer answers on
  `/unmask/api/<site>/check`; no shipped configuration used that path, and
  through the copy-paste nginx snippet it let a visitor get another address
  banned.  The daemon upgrade closes it.  If your own configuration points
  `auth_request` at that path, point it at `/unmask/api/check`.  If you
  pasted `/usr/share/unmask/snippets/nginx-forward-auth.conf`, paste its
  PART 2 again: its locations now set the `X-Original-*` headers themselves.
  The packaged `/etc/unmask/forward-auth/server.inc` gains a location for
  `/unmask/readyz`; an edited copy is kept on upgrade, so add it by hand
  (copy the healthz block) to reach readyz through nginx.
- **Monitoring.**  `unmask_event_total` changes meaning: it is the number of
  events this daemon has written since it started (0 at every start), no
  longer the last 24 hours of the event table.  `rate()` and `increase()`
  over it need no change -- the shipped dashboard uses them -- but a rule
  that read the raw value as "events in the last 24 hours" must become
  `increase(unmask_event_total[24h])`, and on nodes sharing one MariaDB each
  daemon now exports its own writes (`sum()` is the total).
  `unmask_event_unique_ip` is an estimate from the hourly rollup and has no
  sample while the daemon has no database or has not finished its first
  rollup pass.  `unmask_db_query_seconds` is a summary.  New:
  `unmask_db_up`, `/unmask/readyz` (200 with the database, 503 without;
  keep a load balancer's health check on `/unmask/healthz`, which is
  unchanged), two alert rules (`UnmaskDaemonDown`, whose `job` label you set
  to your scrape job's, and `UnmaskDatabaseUnavailable`) and a dashboard
  tile: import the dashboard again.
- **A daemon without its database.**  On an install that is set up, a daemon
  that cannot open its database at start no longer sends the admin to the
  setup wizard: admin pages answer 503, the daemon retries, and it restarts
  itself in place (same PID) when the database answers.  Nodes sharing one
  MariaDB take a named lock (`unmask_aggregate:<database>`) while they fold
  events into the hourly statistics; counts an earlier release doubled are
  not corrected, and leave with the rollup's 32-day window.
- **Admin pages.**  The script policy that 0.1.54 published report-only is
  enforced: `Content-Security-Policy: ...; script-src 'nonce-...'
  'report-sample'; report-uri <base>/admin/csp-report`.  Nothing in a stock
  install is affected.  Anything that adds a script to the admin's pages
  from outside is now refused by the browser -- a proxy in front that
  injects or rewrites scripts (an optimiser, an analytics snippet added with
  `sub_filter`), a userscript, an extension that writes a script into the
  page: exclude `<base>/admin/` from it.  Each refusal is one line in the
  daemon's log (`admin csp violation: ...`, at most 20 a minute); on a stock
  install such a line is a bug in the admin to report, or an injected script
  that was stopped.  `POST <base>/admin/csp-report` is new, takes no session
  (the browser sends it on its own) and writes nothing but that line; a
  front proxy that lets only known admin paths through has to let it
  through as well, or the reports are lost.  The install wizard's pages now
  send the admin's security headers too.
- **Passwords.**  Every page that sets an admin password now refuses fewer
  than eight characters, as the setup wizard always did.  Existing shorter
  passwords still sign in.
- **config.yml.**  A pattern the settings page would not have taken -- one
  that does not compile, or that nginx's regex engine could take exponential
  time on -- is now named in the daemon's log at start and by `unmask
  doctor`.  Nothing is changed in the file or in what is rendered.
- **Alpine.**  The plugin now places `load_module` in
  `/etc/nginx/modules/50-mod-unmask.conf`; an install that has the line in
  nginx.conf keeps it there.  To go back to 0.1.55 or older, remove the
  plugin package and install the older one (an in-place downgrade would load
  the module twice).  Alpine 3.22 and older: Alpine's own nginx package is
  built without `--with-compat` and has never loaded the module; use
  nginx.org's package there, or Alpine 3.23.
- **Uninstalling.**  Removing the packages now lists the `include` lines
  left in your own server blocks and prints what `nginx -t` answers
  (README, "Uninstall").  With dnf, leave out `-q` to see it.

### 0.1.55

0.1.55 is 0.1.54 with one fix: the module file is built without fortified
libc calls, so Alpine's nginx (musl, loading the glibc build through
`gcompat`) loads it again.  0.1.54 was tagged but never published; every
item under 0.1.54 below applies to an upgrade from 0.1.53 to 0.1.55.

### 0.1.54 (not published)

- **Sign-in.**  The admin session, its CSRF tokens and the sign-in form's
  token are signed with a new `secret.admin_secret` that only the daemon
  holds; every operator signs in again once after the daemon restarts.
  Nothing to configure: an install whose `config.yml` has no `admin_secret`
  gets one generated and kept at `/var/lib/unmask/admin_secret` (0600, the
  daemon's user).  To carry the key in `config.yml` instead (a backup, or a
  second daemon host on the same database behind one admin address) set
  `secret.admin_secret` to any random string; `unmask config-init` writes
  one on a fresh install.  The key must never reach nginx's files;
  `unmask doctor` reports it if it does.
- **nginx: restart, and re-render.**  Besides the module changes above, the
  plugin's ban lookup now reads `$unmask_ban_ja4`, which the new `http.inc`
  defines on `$effective_ja4` (an older plugin ignores the map), so JA4 bans
  hold behind a balancer that forwards the fingerprint.  With
  `nginx.https_redirect` on, the rendered `server.inc` changed too: re-render
  (`unmask render-nginx`, or any save) and reload.
- **A posture that ends in a CAPTCHA.**  On a site whose operating-mode
  bucket (`known_browser_action` or `unknown_ua_action`) is
  `pow_then_captcha` or `captcha_only`, a visitor holding only a
  proof-of-work pass clears the CAPTCHA once after the upgrade; a
  CAPTCHA-grade pass carries over.  Clearing such a posture already mints a
  CAPTCHA-grade pass, so an ordinary visitor on it is unaffected: what is
  asked again is a pass obtained another way (a `pow_only` bucket, a rate zone
  or a protected path set to `pow`, or a cookie a client minted itself).
  Known browsers on `pow_only` are not touched.
- **Challenge in flight.**  A challenge page served by the previous version
  carries a token the new verify refuses as stale; the page reloads itself
  once and the visitor sees the check again.  The token is now bound to the
  client and names the chain, and a `pow_then_captcha` page sends its
  proof-of-work with the CAPTCHA answer.
- **Runtime directory.**  `/run/unmask` is 0750 and owned by the web
  server's group (the sockets in it already were); the service unit, the
  init script and the container set it.
- **nginx: restart.**  The module changed: it reads the ban list on a change
  instead of on every request, accepts a quoted `_bv` cookie, keeps the
  main-request marker across an internal redirect, encodes the compose
  redirect's query, and is built with a stack protector and full RELRO.
  Restart nginx once the plugin package has been upgraded; a reload keeps the
  module it has loaded, and the admin says so.
- **Challenge page.**  The challenge is served with a Content-Security-Policy
  of its own (a nonce for its inline scripts, `blob:` workers, the CAPTCHA
  provider's origin).  A site that adds its own policy in the same `server`
  block has to allow the same; the FAQ has the details
  (https://unmask.sh/docs/faq/#content-security-policy).
- **Access-log socket.**  `/run/unmask/log.sock` changes from 0666 to 0660
  owned by the web server's group on the first start of the new version.
  The service unit already puts the daemon in that group
  (`SupplementaryGroups=`), so a package install needs nothing.  Where the
  daemon is not a member of the worker's group, or no `nginx` / `www-data` /
  `http` group exists, the socket stays at 0666 and the daemon log and
  `unmask doctor` say so; set `nginx_log.socket_group` (and add the daemon
  user to that group) to share it by group.
- **Outbound connections.**  A webhook, feed or AI endpoint on the host's
  loopback address needs `outbound.allow_loopback: true` from this version;
  the SMTP relay and a local AI model keep loopback without it.  The cloud
  metadata addresses are refused everywhere.  `outbound.deny_private: true`
  closes the private ranges as well.
- **Settings keys.**  New and optional: `secret.admin_secret` (see
  Sign-in), `nginx_log.socket_mode`, `nginx_log.socket_group`,
  `outbound.deny_private`, `outbound.allow_loopback`, `server.access_log`
  (`"off"` silences the line per request), `db.max_conns` (MariaDB, custom
  profile), `db.mysql_tls` (TLS to MariaDB) and the challenge branding's
  `privacy_url`.  Nothing is renamed or removed.
- **Schema.**  Update 0050 adds the table the login lockout counts in; it is
  small and runs at start.
- **Admin pages.**  Every response carries a report-only script policy
  (`Content-Security-Policy-Report-Only`); nothing is blocked, and the
  browser console lists what an enforced policy would stop.  The sign-in
  form now carries a CSRF token: a sign-in page left open from before the
  upgrade must be reloaded once.
- **Plugin.**  The placer puts in only the module built for exactly the
  host's nginx version; nginx loads no other, and the "closest match" of
  the same branch it used to pick never loaded.  With no module for the
  host's version it prints the version, the versions bundled and the ways
  out, and exits 1 (the package install still succeeds; nginx starts
  without the module, as before).  A host whose nginx the bundle does not
  cover should pin the nginx package to a bundled version.

### 0.1.53

- **nginx: restart.**  The plugin and the daemon must move together: the
  pass cookie is bound through nginx's new `$unmask_bind_key`, the reuse
  cap's per-pass tier is keyed on its new `$unmask_bv_id`, and the module
  also changed its ban-file check and the `_bv` cookie budget.  Restart
  nginx once the plugin package has been upgraded.  forward-auth: the nginx
  and Apache snippets changed too; reload nginx / restart httpd so the
  updated snippets are read.  The Apache snippet needs mod_setenvif, which
  the distributions' httpd packages load by default.
- **Sign-in.**  Schema update 0046 gives each account a session generation;
  every admin session is signed out once by the upgrade.  Password-reset and
  invite links sent by an earlier build stop working; send them again.  A
  reset link is now built on `nginx.admin_public_url`; without it, on the
  first hostname in `nginx.admin_allowed_hosts`; with neither, the mail
  carries the path alone.
- **Settings keys, new and optional.**  `nginx.trusted_lb_realip` (the
  visitor's address from X-Forwarded-For behind the trusted LB / CDN set);
  `nginx.cdn_egress_extra` (your own CDN origin-facing ranges);
  `nginx.cdn_egress_ban` (ban CDN egress after all);
  `nginx.admin_public_url` (the admin's own address, used for the links in
  mail); `notifications.critical_url`,
  `notifications.critical_min_severity` and `notifications.critical_format`
  (a second webhook for the critical alerts, with a format of its own);
  `secret.sig_hash` (`sha1`, the default, or `sha256`; below).
- **Schema.**  0046, a session generation per account.  0048 widens
  `cookie_bv` on MariaDB; on a large table it is left for the operator
  (`unmask migrate -status`).  0049, the pass cookies each address presented
  in a day.
- **Defaults and behaviour.**  New checks on by default, held for review on
  an install that reviews its upgrades: the UA-TLS consistency tier, the
  proof-of-work pass budget, and the reuse cap's per-pass budget.  The
  default bypass presets pass GET, HEAD and OPTIONS only.  A crawler passed
  on its name alone meets traps, rules and limits, and a per-address budget.
  With a third-party CAPTCHA configured, a verify without its token is
  refused.  Changing the SMTP host or the AI endpoint clears the stored
  credential.  Forwarded headers count only from a trusted proxy, for
  `/metrics` too.  The data directory is 0751 so nginx's worker reads the
  ban list (no ban held in nginx before).  No automatic ban lands on a CDN's
  origin-facing address (CloudFront, Cloudflare, Fastly); a CloudFront
  preset joins the trusted LB / CDN set.  `nginx.admin_allowed_hosts`, when
  set, guards every admin page, not only sign-in and password reset: list
  every name you reach the admin under before upgrading.  Logging out ends
  every session of the account, on every device.  A pass re-bound to a new
  address ends with the window of the solve behind it (seven days for a
  proof-of-work by default); a visitor whose pass was being carried past
  that window meets a challenge again.  A browser whose Accept-Language
  names neither ja nor en gets the challenge, deny and admin pages in
  English; they were Japanese.  The access log carries the pass cookie
  (`bv=`) once the plugin verified it, and the stats page ranks the passes
  behind each address -- how many in a day, and the busiest hour of one --
  from the moment nginx runs the rendered configuration.
- The pass-cookie reuse cap counts in two tiers now.  The new first tier is
  per pass: one pass (one browser on one network) holds 500 requests an hour
  by default (`rate_limit.reuse.pass_per_hour`), so the people behind an
  office proxy or a carrier NAT each have a budget of their own, and a
  solved CAPTCHA is a new pass with its own.  The address's budget (10,000 a
  day, 2,000 at once) stays as the second tier; a new pass does not reset
  it.  An install that reviews its upgrades runs the address tier alone
  until 0.1.53 is acknowledged.  A site whose pages call its API many times
  a minute from one browser can raise the hourly figure; the stats page's
  "busiest hour of one pass" column shows what the visitors reach.  (From
  0.1.58 the key is `pass_requests`, with the window beside it.)
- The admin's "nginx is still running the previous configuration" notice
  now tells a module upgrade apart: every access-log line carries the hash
  of the module file nginx loaded (`mo=`, the module's `$unmask_module_id`),
  and while the file on disk is newer, the notice asks for a restart in
  place of a reload -- a reload keeps the old module.  It needs the new
  module to say so; this one upgrade still relies on you to restart.
- Cookie signatures and the proof-of-work seed can be HMAC-SHA256.  The
  daemon and the module now verify both HMAC-SHA1 (what every release so
  far signed with) and HMAC-SHA256; what is issued stays SHA-1 until you set
  `secret.sig_hash: sha256`, which is safe once every nginx that verifies
  the site's cookies runs the 0.1.53 module (restarted onto it).  A later
  release makes sha256 the default, and a later one still stops accepting
  sha1.  Cookies signed before the switch stay good for their window.
  `unmask doctor` warns when sha256 is set while nginx still logs lines
  without a module id (an older module, or an older configuration).
- nginx's error log, and `unmask doctor`, now say when the module's TLS
  callback was replaced by another module (every request then runs without
  a JA4): one callback per SSL context is OpenSSL's rule, not a bug to fix
  on either side; load one of the two.

### 0.1.52

- **nginx: reload.**
- **Settings keys.**  `audit_retention_days` became
  `audit_log_retention_days` (the retention tab; 0 keeps the log), with
  `notice_retention_days` for the notification list.  The old key is ignored
  and named at startup; delete it from config.yml to silence the warning.
- **Schema.**  On a large database the upgrade leaves the index builds to
  you -- the stats page's per-visitor card indexes, and 0039 (the Community
  Bans count): run `unmask migrate` when convenient, or start it from the
  admin's notice; the challenge keeps being served meanwhile.  Bans work
  during the build; account and profile edits wait.
- **Behaviour.**  The settings page takes the admin role; a viewer gets the
  dashboard, statistics and bot hunt.

### 0.1.51

- **nginx: reload.**  Native installs need it for path normalization,
  challenge counting and monitor mode.
- **Settings keys.**  `global.passthrough` (pass-through mode) is gone and
  ignored.  If it was on, enforcement is back on; monitor mode
  (`challenge.default.observe_only`) is the switch, and on a module install
  it is rendered into nginx (`render-nginx` + reload after turning it on).
  `search_bots.upstream_disabled` and `upstream_ua_enabled` are replaced by
  `search_bots.upstream_pattern_mode`: crawlers still listed in
  `upstream_disabled` pass again until each is set to Normal checks in its
  group's Detail on the UA filter tab (stored as
  `upstream_pattern_mode: {<pattern>: none}`); the startup log names them.
  `upstream_ua_enabled` needs nothing.  The over-block alarm's `min_serves`
  / `max_serves_per_ip` became `min_stuck_ips` / `stuck_percent`.
- **Behaviour.**  Crawler modes read Pass / Normal checks / Stop (were
  White / Neutral / Black).  The admin shows a notice while nginx runs an
  older configuration.

### 0.1.50

- **nginx: reload.**
- **Schema.**  `unmask migrate` ends at the last index and can be
  interrupted; `unmask db-vacuum` builds the query statistics, and
  `migrate -status` and the upgrade notice point to `unmask db-vacuum -plan`
  for a fragmented database file.
- **Behaviour.**  The SQL-injection honeypot preset is on by default, held
  for review on an install that reviews new enforcement; its patterns now
  match encoded probes.  A site whose search echoes SQL itself can switch it
  off.

## Rolling back

The schema only moves forward: a release's schema updates are not undone,
and an earlier daemon is not run against a later schema.  Going back to an
earlier version therefore starts from the backup taken before the upgrade
(`unmask backup`; `unmask backup -h` has the restore steps).  Without one,
the database stays as the later version left it, and the earlier daemon
starts against it at your own risk.

1. Stop the daemon: `systemctl stop unmask` (`rc-service unmask stop` on
   OpenRC).
2. Put back `config.yml` and, on SQLite, the database file from the
   archive, after removing the `-wal` and `-shm` files next to it; the
   `branding/` files to `/var/lib/unmask/branding/`; the `nginx/` files
   (certificates pasted for the gateway) to `nginx.output_dir`; `chown` all
   of them to the daemon's user (`unmask`).  On MariaDB, restore the
   `mysqldump` taken with the backup.  Settings keys the earlier version does
   not know are named at its startup and ignored.
3. Install the earlier version, the three packages as one set (the plugin
   and the web snippets are pinned to the daemon's exact version).  The
   repository carries the current release only; the package files of every
   release are on its release page,
   https://github.com/unmask-sh/unmask/releases, under the version's tag.
   - rpm: `sudo dnf downgrade ./unmask-<version>-*.rpm ./unmask-plugin-nginx-<version>-*.rpm ./unmask-web-nginx-<version>-*.rpm`
   - deb: `sudo apt install --allow-downgrades ./unmask_<version>-*.deb ./unmask-plugin-nginx_<version>-*.deb ./unmask-web-nginx_<version>-*.deb`
   - apk: `sudo apk add ./unmask_<version>-*.apk ./unmask-plugin-nginx_<version>-*.apk ./unmask-web-nginx_<version>-*.apk`
   - the gateway container: pin the image to the version in the compose
     file (`image: unmask.sh/unmask:<version>`; the registry keeps every
     released tag, `latest` moves) and `docker compose up -d`.  The
     `/etc/unmask` volume holds the config and the database: put the
     backup's files back there before starting the container.
   The `unmask` package starts the daemon again; otherwise `systemctl start
   unmask`.
4. nginx: the plugin package placed the earlier module file, and a reload
   keeps the one loaded: `nginx -t`, then restart nginx.  The daemon's
   start re-rendered the configuration for the earlier version.
5. `unmask doctor` reports what is left: the rendered configuration nginx
   runs, the module it loaded, and the schema.

Sessions signed out by the later version stay signed out; sign in again.
