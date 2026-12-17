# Contributing to portpeek

Thanks for your interest in contributing! Bug reports, ideas and pull requests are all welcome.

## Development setup

```bash
git clone https://github.com/Mahoro-Kano/portpeek.git
cd portpeek
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e .
```

portpeek has **zero runtime dependencies**; only the Python standard library (>= 3.9) is used.
Please keep it that way.

## Running tests

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
# or, after `pip install -e .`:
python -m unittest discover -s tests -v
```

## Guidelines

- Keep parsers pure: functions like `parse_ss`, `parse_lsof` and `parse_netstat_ano`
  take text and return `PortEntry` objects, with no subprocess calls. Put OS interaction in the
  collectors so every platform can be tested with fixtures in `tests/fixtures/`.
- Add a fixture and a test for every new output format you support.
- Keep the CLI safe: anything that terminates a process must keep confirmation, `--dry-run`
  and the protected-PID checks.
- Update `README.md`, `README_ZH.md` and `CHANGELOG.md` for user-visible changes.
- Code style: PEP 8, type hints where practical, lines up to ~100 characters.

## Reporting bugs

Please include your OS and version, Python version, the exact command, the output you got,
and the output of the native tool (`ss -tulpn`, `lsof -i -nP` or `netstat -ano`) if relevant.
