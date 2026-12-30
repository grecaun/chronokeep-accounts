# Instructions for AI agents

These are the rules for changing this repository with an AI agent. If the person you're working for tells you something
different, do what they say.

This is the login API for the other Chronokeep APIs and apps. Accounts, passwords, logging in and locking all live here,
and the results and remote APIs ask it who a token belongs to. It's written in Go, and can use Postgres, MySQL or
SQLite. A mistake here can let in someone who shouldn't be, or lock everyone out of everything, so be extra careful.

## Before you change anything

- Only change what was asked for. If you find something else that's wrong, say so instead of fixing it.
- Treat a reported bug as one example. Fix the one you were asked about, then look for the same mistake elsewhere and
  say where it is.
- A question isn't a request for a change. Answer it, and leave the code alone.
- Ask before choosing how something should work for the user when the request doesn't say. Decide small details
  yourself, and mention them at the end.
- Look for an existing helper, page or test that does something close, and follow it.

## When you're asked to find bugs

However it's worded, being asked to look for bugs means: go through the codebase again looking for bugs, find them but go
over them with the person who asked and propose fixes, and write tests as necessary to verify bugs.

- Don't fix anything until they say which ones to fix.
- Write those tests in a copy of the project, so this one isn't changed.
- For each bug, say what happens, when, and how you'd fix it. Say which ones a test showed and which are only from reading
  the code.

## Needs a plan and permission first

Don't add, change or remove any of these without a plan and direct permission:

- **API endpoints:** public and internal routes, what they accept and send back, and who can use them.
- **The database:** tables, columns, indexes, and any query that reads or writes them, in any of the three databases.
- **Security:** how passwords, tokens, sessions, locking, rate limits and bans work, and what each type of account can
  do.

Write a plan that says what would change, why, and what it affects, including older versions and data people already
have. Then wait for a clear yes to that plan. Being asked for a feature or a fix that would need one of these isn't
permission. If you're partway through something and find it needs one, stop and ask.

## Never do these unless you're asked to

- Commit, push, tag, or make a branch or pull request. Being asked once covers that one time only. Leave finished work
  uncommitted, and don't offer to commit it.
- Release or deploy anything, or change the workflows that do.
- Add, remove or update a package.
- Change or delete real data, or use a live server or database for testing. Work on a copy.
- Stop programs you didn't start.
- Reformat code you aren't changing.

Never put passwords, keys, tokens, or real people's names and details in code, tests, commits or logs. Never weaken or
delete a test just to make it pass.

## Finding your way around

| Folder or file | What's in it |
|---|---|
| `handlers` | The public and internal routes. `bind.go` lists them. |
| `auth` | Hashing passwords, and making and checking tokens |
| `database` | What a database has to do (`database.go`), with a folder each for `sqlite`, `mysql` and `postgres` |
| `types` | Accounts, sessions, and what's sent and received |
| `importer` | Bringing accounts over from results and remote |
| `util` | Settings, and hiding secrets in logs |
| `deploy` | What the server needs besides the program |

## Organizing files

- Put a file with others like it, following the folders above and the names already used there. Don't start a new folder
  when an existing one fits.
- Keep files small enough to understand. When one is getting long, look for functions that belong together and move them
  to a helper file named for what they do. Don't split a file only because of its length, or make a new file for one
  small function that fits in an existing one.
- Moving code and changing what it does are separate jobs. Don't mix them, and only move existing code when it's part of
  what you were asked to do.
- If you think something would be better organized another way, or isn't consistent, suggest it instead of moving it.
- A route's handler goes in `handlers`, what it accepts and sends back in `types/handlers_*.go`, and its queries in the
  file for the same thing under each database.

## Building and testing

```sh
go build .
go vet ./...
go test ./auth ./handlers ./importer ./types ./util ./database/sqlite   # needs nothing else
go test ./database/mysql                                                # needs the MySQL test server
go test ./database/postgres                                             # needs the Postgres test server
```

- The MySQL and Postgres tests use the `accounts_test` database on the server named in `mysql_test.go` and
  `postgres_test.go`, and clear it as they run. Never point them at any other database, and don't run two copies against
  the same one at once.
- When you run only some tests, check that the number that ran makes sense. A mistyped name can run none.
- Every fix gets a test that fails without the fix, and new features get tests too. Run all the tests before saying
  you're finished. If you can't reach the MySQL or Postgres test server, say those weren't run.
- Test who isn't allowed to do something as well as who is.
- Never run `-import` against real databases. It puts back passwords that were changed here since.

## Rules for this project

- **All three databases:** a change to one of `sqlite`, `mysql` and `postgres` nearly always belongs in the other two,
  with tests in each.
- **Database changes**, once the plan is approved: raise `CurrentVersion` in `database/database.go`, and in each
  database change both the table that's created and the upgrade step. Never change an upgrade step that's been released.
- **Other programs:** results, remote, the website and the registration app are updated separately. Don't rename, remove
  or change the type of anything in a request or response, and make new fields optional.
- **The internal API** is only for the other APIs. Keep it on its own address with its key checked, and never move one
  of its routes to the public one.
- **Never locked out:** the first account can't be locked, deleted or demoted by anyone, and there's always an admin who
  can log in. Keep both true.
- **Ending sessions:** logging out, an admin's lock, a changed password or email, and deleting an account end sessions
  as the README describes. A lock from wrong passwords only stops new logins.
- **Secrets:** store only hashes of passwords and refresh tokens, and hide passwords, tokens and keys from logs. Hide
  any new ones too.
- **Log lines** for bans and login requests are read by the filters in `deploy/fail2ban`. If one changes, including the
  login route, change its filter too.
- **Server files:** only examples with placeholders go in `deploy`. The real `run.sh` has secrets in it and is never
  committed.
- Don't edit generated files by hand. Change what they're made from. Here that's `go.sum`.
- Update the README when routes or settings change.

## Code style

- Write code that's easy to read and easy to test. Shorter is better, but not when it takes a trick that's hard to
  follow.
- Give a piece of code that does one job its own function when it could be used again, tested by itself, or would be
  easier to update there. Look for an existing one first.
- Keep names short, but clear enough that someone checking the code doesn't have to guess what they are. `email` and
  `lockedUntil` are good. `e2` and `accountFoundByEmailInDatabase` aren't.
- Putting the constant first in comparisons is preferred, but not required: `if 0 == count`. Checks for `nil` go the
  usual way, `if err != nil`. Don't change existing comparisons just for this.
- When a function builds up an answer, set one `output` variable to a default, fill it in, and return it at the end.
  Returning early from a check at the top is fine.
- Keep nesting shallow. Check for problems first and return early, or move a deep block into its own function.
- Keep comments simple. Say what a function is for and explain hard parts, but don't describe every line.
- Comments describe the code as it is now, not what it used to do or why it was changed.
- Don't silently ignore errors. Return or log them. If ignoring one is on purpose, say why in a short comment.
- Files use Unix line endings (LF), which `.gitattributes` sets. If a file has the wrong ones, change the whole file.
- Format new code the way `gofmt` does, but don't run it over a whole file that you're only changing part of.
- Return errors as `fmt.Errorf("error getting account: %v", err)`. Don't hide them by returning nothing.
- Messages sent back by the API are in title case, like "Account Not Found".
- Write SQL out where it's used, with a five second timeout like the queries around it. Always pass values as
  parameters.
- New Go files start with the same license notice as the others.
- Tests can be written in whatever style is clearest.

## Committing

- When you're asked to commit, commit on `main`. Check that it's up to date with the server first, and only include the
  work you were asked to commit.
- Pushing a tag makes a release, so only make one when asked.

## When you're done

- If a change makes something in this file wrong, fix it here too. Don't add details that go stale, such as versions and
  counts.
- Say what changed, what you tested, and what you didn't or couldn't test. If a test fails, say so.
- Say when a change needs something else to happen before people have it, such as a deploy or a change to another
  Chronokeep project.
