# Blocking IPs with fail2ban

Chronokeep Accounts has two jails:

- **`chronokeep-accounts-probes`** takes the IPs the API bans for asking for paths only an exploit
  scanner would ask for (`.env`, `.php`, `.git`, `wp-admin` and so on). The API's own ban lasts
  24 hours and is cleared when the service restarts. This one blocks them in the server's firewall
  for 7 days, growing for repeat offenders, and survives restarts. It's the same as the jails
  results and remote have, and uses the same filter.
- **`chronokeep-accounts-logins`** blocks an IP that sends 20 failed logins in 10 minutes, for an
  hour, growing for repeat offenders. The API already locks an account after wrong passwords and
  slows each IP to ten tries a minute, but that doesn't stop one address guessing at many accounts.
  The API doesn't log who a failed login came from, so this one reads nginx's access log.

Both block the IP on every port, so their traffic never reaches the API. DigitalOcean's Cloud
Firewalls can't do this, since they only have allow rules. fail2ban runs on the droplet itself.

## Install

Releases only contain the program, so fetch these files from the repository. On the server,
as root:

```sh
apt install fail2ban nftables
BASE=https://raw.githubusercontent.com/grecaun/chronokeep-accounts/main/deploy/fail2ban
curl -fL $BASE/filter.d/chronokeep-probe-ban.conf -o /etc/fail2ban/filter.d/chronokeep-probe-ban.conf
curl -fL $BASE/filter.d/chronokeep-accounts-login.conf -o /etc/fail2ban/filter.d/chronokeep-accounts-login.conf
curl -fL $BASE/jail.d/chronokeep-accounts.conf -o /etc/fail2ban/jail.d/chronokeep-accounts.conf
```

On a server that also runs results or remote, the probe filter is the same file, so it only needs
to be there once.

Before starting it, edit `/etc/fail2ban/jail.d/chronokeep-accounts.conf`:

- **`ignoreip`**, in both jails: add your own IPs and any networks in the API's `BAN_ALLOWLIST`,
  such as race venues or timing networks. A venue where many people log in from one address could
  reach the login limit. Anything not listed can be blocked on every port, SSH included.
- **`logpath`** of the probe jail: it reads `/chronokeep/accounts/logs/*.log`. If the service's
  output goes to the systemd journal instead, switch to the commented `journalmatch` lines.
- **`logpath`** of the login jail: it reads `/var/log/nginx/accounts.chronokeep.com.access`, the
  `access_log` in `deploy/accounts.chronokeep.com.nginx.conf`. Change it if the site logs elsewhere.

Then:

```sh
systemctl enable --now fail2ban
systemctl reload fail2ban
```

fail2ban only looks for log files matching `logpath` when it starts or reloads. The service starts
a new log file when it restarts at 00:01 each day, so add a reload of the probe jail just after that
to root's crontab, or fail2ban keeps reading the previous day's file. The login jail reads nginx's
log, which keeps its name, so it doesn't need one.

```
5 0 * * * fail2ban-client reload chronokeep-accounts-probes >/dev/null 2>&1
```

## Check it

The API has to see each client's real address for its own bans and login limits, and fail2ban
bans whatever address is in the log. Make a failed login from a phone off your network, then:

```sh
tail -n 3 /var/log/nginx/accounts.chronokeep.com.access
fail2ban-regex /var/log/nginx/accounts.chronokeep.com.access /etc/fail2ban/filter.d/chronokeep-accounts-login.conf
```

The login line should start with the phone's address and the second command should count it as a
match. For the probe jail:

```sh
fail2ban-regex /chronokeep/accounts/logs/<file>.log /etc/fail2ban/filter.d/chronokeep-probe-ban.conf
```

`fail2ban-client status chronokeep-accounts-probes` lists the files the jail is reading, so you
can check it moved to the new day's file after the reload.

See what's banned, and unban an address:

```sh
fail2ban-client status chronokeep-accounts-logins
fail2ban-client set chronokeep-accounts-logins unbanip 203.0.113.5
```

An IP unbanned from the probe jail may still be banned in the API until its 24 hours run out or
the service restarts.
