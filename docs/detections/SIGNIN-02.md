# SIGNIN-02: many failed sign-ins on one staff account

Owner: Omar Hegazy. Status: Active.

SIGNIN-02 counts failed sign-ins on one staff account, from any addresses. Ten or more within any 10 minutes raise one alert for that account. An account gets at most one alert an hour.

## Why

Many tries on one account, from one place or many. Often a pharmacist back from leave; sometimes not.

## Settings

| Setting | Value |
| --- | --- |
| Threshold | 10 failed sign-ins |
| Window | 10 minutes |
| Limit | 1 alert per account per hour |

## When it fires

At night it pages the person on call. By day it goes to `# security`. See `docs/runbooks/on-call.md`.
