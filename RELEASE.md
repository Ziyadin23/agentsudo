# Release Checklist

1. Update `version` in `pyproject.toml` and `src/agentsudo/__init__.py`.
2. Run:

   ```bash
   python -m pip install -e ".[dev]"
   ruff check .
   pytest
   python tests/run.py
   python -m build
   ```

3. Create and push a signed tag:

   ```bash
   git tag v0.1.0
   git push origin main --tags
   ```

4. Upload to PyPI:

   ```bash
   python -m twine upload dist/*
   ```

5. Create a GitHub release with the demo from the README.
