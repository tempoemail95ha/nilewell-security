# SIGNIN-03: a sign-in that works after many failures

Owner: Omar Hegazy. Status: Planned (SEC-45).

SIGNIN-03 raises one alert when a staff sign-in works from an address that failed on five or more different accounts in the 30 minutes before. The alert names the address and the account that signed in. An address gets at most one alert an hour.

## Why

If one of many tries works, someone may be inside a staff account. That cannot wait for the morning review.

## Settings

| Setting | Value |
| --- | --- |
| Threshold | 5 different accounts |
| Window | 30 minutes |
| Limit | 1 alert per address per hour |

## When it fires

At night it pages the person on call. By day it goes to `# security`. See `docs/runbooks/on-call.md`.

Expected noise: at a shift change in a large branch, several staff can mistype on the branch's shared address before signing in. The morning review closes these.
