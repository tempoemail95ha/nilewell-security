# Rules read files only

Owner: Tarek Nassar.

Date: 2025-03-02
Status: Accepted
Decided by: Tarek Nassar

Rules and tools read log files and return results. They never connect to anything, never read the clock, and use only the standard library. Times come from the events.

Replays give the same alerts on every computer and tests need no network. A person makes any changes, such as a block or a lock, at the portal.
