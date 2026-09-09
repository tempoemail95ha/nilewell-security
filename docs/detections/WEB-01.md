# WEB-01: many missing shop pages from one address

Owner: Omar Hegazy. Status: Active.

WEB-01 counts "page not found" answers from the shop to one address. Thirty or more within any 5 minutes raise one alert for that address. An address gets at most one alert an hour.

## Why

Usually a broken link or an old app version, sometimes someone mapping the shop's pages. Either way the shop team should know.

## Settings

| Setting | Value |
| --- | --- |
| Threshold | 30 answers with status 404 |
| Window | 5 minutes |
| Limit | 1 alert per address per hour |

## When it fires

Tell the shop team and follow `docs/runbooks/web-01.md`.
