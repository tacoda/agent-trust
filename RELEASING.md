# Release process

Agent Trust has two version tracks that must not be confused:

- **Package version** (SEMVER, for example `0.1.0`): the Python distribution
  `agent-trust` and its CLI.
- **Profile version** (for example `agent-trust/v0.1`): the normative
  specification in `spec/`. Signed payload types carry their own version, for
  example `agent-trust.credential.v1`.

A package release does not change the profile version. A profile change needs a
specification change and usually a new package minor or major version.

## Cadence

During the v0.1 draft there is no fixed release schedule. Releases happen when a
reviewed change is ready. Security fixes are released as soon as they are
verified. After AAIF admission, the cadence and support window will be documented
in the roadmap and technical charter.

## Version rules

- `0.x.y` releases may break package APIs between minor versions while the
  profile is a draft.
- Patch releases fix defects without changing the profile contract.
- A breaking profile change gets a new profile version or payload type.
- Update all version locations in the same release commit:
  - `pyproject.toml`;
  - `src/agent_trust/core/version.py`;
  - module `__version__` constants in `src/agent_trust/*/__init__.py`;
  - CLI version strings in `src/agent_trust/cli/cli.py` and
    `src/agent_trust/conformance/cli.py`;
  - `CHANGELOG.md`.

## Release checklist

1. Confirm `main` is clean and CI is green.
2. Run the full gate locally:

   ```bash
   uv sync
   uv run ruff format --check .
   uv run ruff check .
   uv run pytest
   uv run agent-trust-conformance run
   uv run agent-trust demo
   uv run agent-trust demo --crypto-mode ml-dsa-87
   uv build
   ```

3. Update version locations and `CHANGELOG.md`. Update fixture counts in the
   README, proposal, audit, or thesis if they changed.
4. Commit the release changes with DCO sign-off.
5. Create and push a signed or annotated tag:

   ```bash
   git tag -a v0.1.0 -m "agent-trust 0.1.0"
   git push origin v0.1.0
   ```

6. The tag workflow `.github/workflows/release.yml` rebuilds, tests, publishes
   the wheel and source distribution to PyPI, and creates a GitHub release.
7. Verify in a clean environment:

   ```bash
   uv venv /tmp/agent-trust-release
   uv pip install --python /tmp/agent-trust-release/bin/python agent-trust==0.1.0
   /tmp/agent-trust-release/bin/agent-trust --version
   /tmp/agent-trust-release/bin/agent-trust-conformance run
   ```

8. Announce the release in the changelog and release notes. Do not imply AAIF
   admission.

## PyPI trusted publishing setup

The release workflow uses OIDC trusted publishing, so no long-lived PyPI token
is stored in the repository. Before the first tag release, configure the
trusted publisher on PyPI for the `agent-trust` project:

- Owner: `tacoda`
- Repository: `agent-trust`
- Workflow filename: `release.yml`
- Environment: `pypi`

Create the `pypi` environment in the GitHub repository settings. If the
repository transfers to AAIF or the Linux Foundation, update the PyPI trusted
publisher and this section before the next release.

## Artifacts

- Source distribution and wheel are built by `uv build` from `pyproject.toml`.
- The wheel includes `src/agent_trust/conformance/fixtures/*.json` and
  `README.md`.
- The GitHub release attaches the built artifacts and generated release notes.
- Release artifacts are attestable through GitHub build provenance in the
  workflow when enabled.
- Do not commit `dist/`.

## Hotfixes

For a security fix:

1. Follow [`SECURITY.md`](SECURITY.md) for private handling and disclosure.
2. Add the conformance case and regression test.
3. Release a patch version.
4. Update `docs/security-audit.md` and `SECURITY.md` if the control or residual
   risk changes.
