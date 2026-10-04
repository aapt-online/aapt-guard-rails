# Releasing aapt-guard-rails to PyPI

We publish with **PyPI Trusted Publishing (OIDC)** — GitHub Actions authenticates to
PyPI directly, so there are **no API tokens** stored in the repo or anywhere else.
The workflow is `.github/workflows/publish.yml`.

## One-time setup (web; you do this once)

You need a PyPI and a TestPyPI account, then register this repo as a Trusted Publisher
on each, and create matching GitHub Environments.

### 1. TestPyPI trusted publisher (for the dry run)
- Log in at https://test.pypi.org → Account → **Publishing** → **Add a new pending publisher**.
- Fill exactly:
  - PyPI Project Name: `aapt-guard-rails`
  - Owner: `aapt-online`
  - Repository name: `aapt-guard-rails`
  - Workflow name: `publish.yml`
  - Environment name: `testpypi`

### 2. PyPI trusted publisher (for the real release)
- Same at https://pypi.org → Account → **Publishing** → **Add a new pending publisher**.
- Same values, but Environment name: `pypi`.

### 3. GitHub Environments
- Repo → Settings → **Environments** → create `testpypi` and `pypi`.
- Optional but recommended: on `pypi`, add yourself as a **required reviewer** so a real
  release needs one manual approval.

## Dry run (TestPyPI) — do this first
1. GitHub → **Actions** → **publish** → **Run workflow** → target `testpypi` → Run.
2. Confirm it succeeds, then verify the page: https://test.pypi.org/project/aapt-guard-rails/
3. Install from TestPyPI in a throwaway venv (core deps come from real PyPI):
   ```bash
   python -m venv /tmp/t && /tmp/t/bin/pip install \
     --index-url https://test.pypi.org/simple/ \
     --extra-index-url https://pypi.org/simple/ \
     aapt-guard-rails
   /tmp/t/bin/python -c "import aapt_guard_rails; print(aapt_guard_rails.__version__)"
   ```

## Real release (PyPI)
Only after the dry run looks right:
1. Tag and create a GitHub Release:
   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   gh release create v0.1.0 --title "v0.1.0" --notes-file CHANGELOG.md
   ```
   (Creating the Release triggers `publish-pypi`. If you set a required reviewer on the
   `pypi` environment, approve the run in the Actions tab.)
2. Verify: https://pypi.org/project/aapt-guard-rails/ and
   ```bash
   pip install aapt-guard-rails
   ```

## Cutting the next version
1. Bump `version` in `pyproject.toml` and `src/aapt_guard_rails/__init__.py`.
2. Move items from `## [Unreleased]` to a new dated section in `CHANGELOG.md`.
3. Tag `vX.Y.Z` and create the Release. **A version can only be uploaded to PyPI once** —
   never re-tag an already-published version.

## Token fallback (only if not using Trusted Publishing)
If you'd rather use an API token: create one at PyPI → Account → API tokens, then locally
`python -m build && twine upload dist/*` (it prompts for the token). Trusted Publishing is
preferred — no secret to leak or rotate.
