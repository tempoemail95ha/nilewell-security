# Set up Nilewell Security

Owner: Dina Khalil.

Fork the repository on GitHub and clone your fork. Switch on Actions in the fork. Our tools read files. They never connect to the portal, the shop or any other system.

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

Run `python -m nwsec rules` to see the rules. Once the sample logs are present, replay the quiet night first.

```sh
python -m nwsec replay data/logs/staff-signin-2026-11-03.jsonl --rule SIGNIN-01
```

Ask in `# security` or ask Dina if you get stuck.
