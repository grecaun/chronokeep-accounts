#!/bin/bash
# An example of the run.sh that chronokeep-accounts.service starts. Copy it to /chronokeep/accounts/run.sh
# and fill in the values, which are secrets: the real run.sh is never committed.

export DB_CONNECTOR="postgres"
export DB_NAME="chronokeep_accounts"
export DB_HOST="localhost"
export DB_PORT=25060
export DB_USER="chronokeep_accounts"
export DB_PASSWORD="<database password>"
export PORT=8113
export VERSION="production"
export AUTOTLS="disabled"
export DOMAIN="accounts.chronokeep.com"
# make with ./accounts -genkey
export SIGNING_KEY="<from -genkey>"
# shared with results and remote, at least 20 characters
export INTERNAL_KEY="<random string>"
export INTERNAL_HOST="127.0.0.1"
export INTERNAL_PORT=8114
# only for alerts when an account is locked again and again
export SMTP_HOST=""
export SMTP_PORT=587
export SMTP_USER=""
export SMTP_PASSWORD=""
export SMTP_FROM=""
export ALERT_EMAIL=""
export BAN_ALLOWLIST=""

DIR=/chronokeep/accounts
now=`date +"%Y-%m-%d"`
${DIR}/accounts &>> ${DIR}/logs/${now}-output.log
