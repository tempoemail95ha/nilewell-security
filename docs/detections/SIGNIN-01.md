# SIGNIN-01: many failed sign-ins from one address

Owner: Omar Hegazy. Status: Active.

SIGNIN-01 counts failed staff sign-ins by the address they come from, across all accounts. Twenty or more within any 10 minutes raise one alert for that address. An address gets at most one alert an hour.

## Why

One address trying a few passwords on each of many accounts stays under SIGNIN-02's count on every account. Counted by address, it stands out.

## Settings

| Setting | Value |
| --- | --- |
| Threshold | 20 failed sign-ins |
| Window | 10 minutes |
| Limit | 1 alert per address per hour |

## When it fires

At night it pages the person on call. By day it goes to `# security`. See `docs/runbooks/on-call.md`.
