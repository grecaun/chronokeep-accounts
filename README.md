# Chronokeep Accounts

One login for the Chronokeep APIs. Accounts, passwords, logging in and out, and locking accounts
after too many wrong passwords all live here, so the results and remote APIs (and any added later)
don't each need their own.

## How it fits together

1. An app logs in here with `POST /account/login` and gets an access token and a refresh token.
2. The app sends the access token to results or remote as `Authorization: Bearer <token>`, the same
   as before.
3. Results or remote passes that token to this API's internal `POST /verify`, which says whose token
   it is and what type of account it is on that API, or refuses it.
4. When the access token expires (after 15 minutes) the app gets a new one with
   `POST /account/refresh`.

Each login is its own session, so an account can be logged in on more than one device. Logging out,
an admin locking the account, an admin changing its password, or the account being deleted ends
sessions straight away, because every check goes through `/verify`.

Too many wrong passwords lock an account for a while, but that only stops new logins: the account's
sessions keep working and refreshing, so someone guessing a password can't log its owner out.

### Emails

Emails are compared ignoring case, so `Jane@example.com` and `jane@example.com` are the same account,
and only one account that hasn't been deleted can have an email. A deleted account's email can be
used for a new account.

### The first account and the last admin

The first account (the one with the lowest id) can't be locked, deleted or demoted by anyone, and only
it can change its own email and password. The last admin who can log in can't be locked, deleted or
demoted either, so there's always an admin left.

### Account types

An account is either an `admin` or a `user`. Admins manage accounts here and are an admin on every
API. A user has a type for each API it can use, such as `paid` on results and `free` on remote, and
can't use an API it has no type for. The APIs and the types each one knows about are listed in
`types.ServiceTypes`; adding a new API means adding it there.

| API | Types |
|---|---|
| `results` | `admin`, `free`, `paid`, `registration` |
| `remote` | `admin`, `free`, `paid` |

### Tokens

Access tokens are JWTs signed with an Ed25519 key (`SIGNING_KEY`). Refresh tokens are random strings,
and only their hashes are stored. Access tokens carry the account's id, email, session, type and the
type on each API.

For now the other APIs ask `/verify` about every token. Since the tokens are signed with a public-key
algorithm and carry everything an API needs, an API could later check them itself with the key from
`GET /key` instead. That would save a call per request, but logging out would then take up to 15
minutes to reach that API.

## Public API

| Route | Who | Description |
|---|---|---|
| `POST /account/login` | Anyone | `{email, password}`, returns `{access_token, refresh_token}`. Rate limited. |
| `POST /account/refresh` | Anyone | `{refresh_token}`, returns new tokens. Each refresh token works once, even when two refreshes with it arrive together. Rate limited. |
| `POST /account/logout` | Logged in | Ends this session only. |
| `POST /account` | Logged in | `{email}` (admins only for other accounts), or `{}` for your own account. |
| `GET /account/all` | Admin | Every account. |
| `POST /account/add` | Admin | `{account: {name, email, type, access}, password}`. 409 if the email is taken. |
| `PUT /account/update` | Admin or owner | `{account: {name, email, type}}`. Only admins can change the type. |
| `PUT /account/access` | Admin | `{email, service, type}`. An empty `type` takes access to that API away. |
| `PUT /account/password` | Admin or owner | `{old_password, new_password}` for your own account; admins send `{email, new_password}`. Ends the account's other sessions. |
| `PUT /account/email` | Admin | `{old_email, new_email}`. Ends the account's sessions. 409 if another account has the new email. |
| `POST /account/lock` | Admin | `{email}`. Locks the account until an admin unlocks it, and ends its sessions. |
| `POST /account/unlock` | Admin | `{email}`. Ends a lock from wrong passwords or from an admin. |
| `DELETE /account/delete` | Admin or owner | `{email}`. |
| `/health` | Anyone | |

## Internal API

Served on its own address (`INTERNAL_HOST:INTERNAL_PORT`, `127.0.0.1:8114` by default), which the
firewall should keep everyone but the other APIs away from. Every call also needs the
`X-Internal-Key` header set to `INTERNAL_KEY`.

| Route | Description |
|---|---|
| `POST /verify` | `{token, service}`. Returns `{account, type}`: 401 for a bad, expired or logged out token, 403 if the account can't use that API. |
| `POST /account` | `{email}` or `{id}`. Returns `{account}`. |
| `GET /accounts` | Every account. |
| `POST /accounts/inactive` | `{service}`. Returns `{accounts}`, the ids of accounts that were deleted, were locked by an admin, or can't use that API. Results and remote ask for this every minute and stop taking those accounts' API keys. A lock from wrong passwords isn't included. |
| `POST /account/add` | `{name, email, password, service, type}`. Adds an account that can only use that API, as that type, such as a registration account results makes to link to someone's. It can't add admins. 409 if the email is taken. |
| `GET /key` | The public key that checks access tokens. |
| `/health` | Needs no key. |

## Configuration

Settings come from environment variables.

| Variable | Required | Description |
|---|---|---|
| `DB_CONNECTOR` | | `postgres` (default), `mysql` (MySQL or MariaDB) or `sqlite`. |
| `DB_NAME` | Yes | Database name, or the file for SQLite. |
| `DB_HOST`, `DB_PORT`, `DB_USER` | Postgres, MySQL | Database server and user. |
| `DB_PASSWORD` | | Database password. |
| `PORT` | | Port for the public API. Defaults to `8113`. |
| `INTERNAL_HOST` | | Address for the internal API. Defaults to `127.0.0.1`. |
| `INTERNAL_PORT` | | Port for the internal API. Defaults to `8114`. |
| `INTERNAL_KEY` | Yes | Shared with the other APIs. At least 20 characters. |
| `SIGNING_KEY` | Yes | Signs access tokens. Make one with `./accounts -genkey`. |
| `VERSION` | | `production` for production. Anything else runs in development mode, which logs request and response bodies (with secrets hidden). |
| `AUTOTLS` | | `enabled` to serve HTTPS with a Let's Encrypt certificate. |
| `DOMAIN` | With `AUTOTLS` | The domain the certificate is for. |
| `ADMIN_EMAIL`, `ADMIN_NAME`, `ADMIN_PASS` | First run | Used to create the first admin account when there are no accounts. Not needed with `-import`, which brings over the admins from results and remote. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_FROM`, `ALERT_EMAIL` | | Email for alerts when an account is locked again and again, the same as remote. Without `SMTP_HOST`, alerts are only logged. |
| `BAN_ALLOWLIST` | | IPs or CIDRs, separated by commas, that are never banned for probing. |
| `IMPORT_RESULTS_DB`, `IMPORT_REMOTE_DB` | `-import` | Postgres connection strings for the results and remote databases. |

## Running

```sh
go build
./accounts -genkey   # once, put the output in SIGNING_KEY
./accounts
```

The database's tables are created on first run and upgraded automatically when a new version needs
it.

`deploy/accounts.chronokeep.com.nginx.conf` is the nginx site.
Behind nginx, every request reaches the API from the loopback address, so nginx has to pass the
client's address on for the login rate limit and probe bans to tell clients apart:

```nginx
proxy_set_header X-Forwarded-For $remote_addr;
```

Use `$remote_addr`, not `$proxy_add_x_forwarded_for`, so clients can't add addresses of their own.
The API only reads `X-Forwarded-For` from loopback connections and ignores it from anywhere else.
The internal API shouldn't be proxied at all.

The API serves plain HTTP on `PORT` (8113 on the server), so the firewall has to keep that port
closed, leaving nginx as the only way in. Otherwise passwords and tokens could be sent to it
unencrypted.

## Deployment

On the server the program lives in `/chronokeep/accounts/` and runs as the `chronokeep-accounts`
systemd service (`deploy/chronokeep-accounts.service`), started by a `run.sh` there that sets the
settings above and writes its logs to `/chronokeep/accounts/logs/` (`deploy/run.example.sh` is one
with placeholders for its secrets). Pushing a tag builds a GitHub release with the program and
`version.txt`, and `update.sh` (from `deploy/`, like `zip-logs.sh`) installs the latest release
there and restarts the service.

To install it the first time, make `/chronokeep/accounts/logs/`, put `deploy/update.sh` in
`/chronokeep/accounts/` and run it, which installs the latest release. Then write `run.sh`, copy the
service file to `/etc/systemd/system/` and enable it. Run the import below before starting it the
first time: with no accounts it only starts when `ADMIN_*` is set.

Root's crontab can then run `update.sh` every hour and restart the service at 00:01 each day, so each
day's log is its own file, and run `zip-logs.sh` at 04:00 on the 1st
to archive the previous month's logs, the same as results and remote.

`deploy/fail2ban/` has fail2ban jails that block, in the server's firewall, IPs the API bans for
probing and IPs that keep failing to log in. Its README says how to install and check them.

## Moving accounts over from results and remote

```sh
IMPORT_RESULTS_DB=postgres://... IMPORT_REMOTE_DB=postgres://... ./accounts -import
```

This copies every account that hasn't been deleted from both databases, matching them by email
(ignoring case). When an email is in both, the results name and password are kept. An account gets
access to each API with the type it had there, and an admin on either API becomes an admin here.
Running it again brings the accounts back in line with results and remote, so a password changed
here since would be put back. Sessions aren't copied, so everyone logs in again.

## Testing

```sh
go test ./...
```

The Postgres and MySQL tests need databases named `accounts_test` on `database.lan` (MariaDB for
MySQL), with user and password `accounts_test`. The SQLite tests and the rest use temporary files.
Every Postgres and MySQL test fails if a connection is left checked out of the pool.
