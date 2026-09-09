# Shared window helper

Owner: Omar Hegazy.

Date: 2026-09-09
Status: Accepted
Decided by: Omar Hegazy and Dina Khalil

SIGNIN-01 and SIGNIN-02 each had a counting loop. We fixed the same boundary bug twice.

Counting rules use `window.sliding_counts` and pass the key they count by. WEB-01 uses it first. The sign-in rules move later (SEC-41).

A rule's key decides what it can see.
