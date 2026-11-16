# Nilewell Security

Owner: Dina Khalil.

`nwsec` reads local staff sign-in and shop logs so the Nilewell security team can replay detections and check alerts. Our tools read files. They never connect to the portal, the shop or any other system.

## Set up

Use Python 3.12 or newer. From the repository root, make a virtual environment for your system.

```powershell
# Windows (PowerShell)
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

```sh
# macOS or Linux
python3 -m venv .venv
source .venv/bin/activate
```

```sh
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
```

## Use the tools

```sh
python -m nwsec rules
python -m nwsec replay data/logs/staff-signin-2026-11-03.jsonl --rule SIGNIN-01
```

## Folders

| Folder | What it holds |
| --- | --- |
| `src/nwsec/` | The log tools and detection rules. |
| `tests/` | The team's tests. |
| `docs/` | Detection pages, policies and setup. |
| `data/` | Fictional logs and the branch roster. |
| `learner_tests/` | Personal tests. |

Detection pages belong to the detection engineer and policies to the privacy officer.
