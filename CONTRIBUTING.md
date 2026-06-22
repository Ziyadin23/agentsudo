# Contributing

Thanks for helping make AI agent tooling safer.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Pull Requests

- Keep policy behavior explicit and covered by tests.
- Do not add network services or telemetry.
- Prefer small, reviewable changes.
- Update `docs/POLICY.md` when policy semantics change.

## Security Reports

Please do not open public issues for vulnerabilities. Email the maintainer
listed in the repository security policy once one exists.
