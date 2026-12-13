# Contributing

Thanks for your interest in contributing!  This project is intentionally small
and approachable: a new rule is roughly a 15-line class.

## Development setup

```bash
git clone https://github.com/MichaelZhuang521/asd-e8-cloud-compliance.git
cd asd-e8-cloud-compliance
python -m venv .venv
# Linux/macOS:  source .venv/bin/activate
# Windows:      .venv\Scripts\activate
pip install -e '.[dev]'
```

## Running tests

```bash
python -m unittest discover -s tests -v
# or, with pytest:
pytest
```

## Adding a rule

1. Add a class under `src/asde8/rules/aws/` or `src/asde8/rules/azure/`
   (see `docs/architecture.md#adding-a-rule`).
2. Register it in `src/asde8/rules/__init__.py` (`ALL_RULE_CLASSES`).
3. Add a fixture under `examples/` and a test under `tests/`.
4. Run the full test suite.

Every rule must carry at least one `FrameworkRef` (Essential Eight strategy or
ISM control) in its `metadata.frameworks`.

## Style

- Python 3.9+ compatible, standard library preferred for the core.
- Cloud SDK dependencies must stay in the `live` optional extra.
- Keep rule bodies engine-agnostic: read only `Resource.attributes`.

## Reporting issues

Open an issue with: the rule id, a minimal Terraform snippet (or cloud resource
description), and the scan output.  Please redact any sensitive account data.

