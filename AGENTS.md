# Splunk SOAR connector development

The [connector organization’s `.github` repository](https://github.com/splunk-soar-connectors/.github/blob/main/.github/AGENTS.md) maintains this guide. Start with this repo’s `README.md`, `CONTRIBUTING.md`, and any more specific `AGENTS.md` files. Match the connector’s existing structure, Python support, and test patterns.

## Clone and set up

Fork the connector on GitHub if you need a fork to contribute. Use an existing checkout when available and branch from the current upstream default branch, usually `main`. For a new fork-based checkout, replace `YOUR_GITHUB_USER` and `CONNECTOR_REPO` below.

```sh
git clone https://github.com/YOUR_GITHUB_USER/CONNECTOR_REPO.git
cd CONNECTOR_REPO
git remote add upstream https://github.com/splunk-soar-connectors/CONNECTOR_REPO.git
git fetch upstream
git switch -c my-change upstream/main
```

Use the Python versions declared by the app. Legacy apps declare runtime compatibility in their app JSON. SDK apps declare Python requirements in `pyproject.toml` and resolve dependencies in `uv.lock`. Follow the repo’s pre-commit configuration. Some legacy dependency-packaging hooks also require Docker.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install pre-commit
pre-commit install
pre-commit run --all-files
```

For SDK apps with pre-commit in the dev dependencies, use the project’s `uv run pre-commit` in place of a separate install. Check any hook-generated changes before including them in the PR.

## Legacy connectors using BaseConnector

- Start at the root app manifest, often `<app>.json`, and follow its `main_module` to the connector code. Most repos also have a constants module, a `requirements.txt`, and sometimes checked-in wheels or tests. Use the repo’s configured packaging hook when changing bundled dependencies.
- `phantom.base_connector.BaseConnector`, `phantom.action_result`, and the other `phantom.*` runtime modules come from the closed-source SOAR platform (Phantom). A public clone and `pip install -r requirements.txt` can supply third-party dependencies. The platform modules come from a SOAR installation. The public Splunk SOAR SDK and the Splunk Enterprise Python SDK are separate APIs.
- Run the repo’s local tests when available. Keep pure logic testable on a workstation and reuse existing test doubles at the SOAR boundary for focused tests. Stub-based tests cover the connector logic exercised by the test. Verify platform behavior on a compatible development instance.
- On a supported SOAR On-premises development instance, run `phenv compile_app -i` from a disposable checkout of the connector to compile and install it. Configure a test asset and run `test connectivity` and the affected actions. Follow the repo’s setup for custom views, polling, or webhooks.

## Connectors using the Splunk SOAR SDK

- Look for a `splunk-soar-sdk` dependency and `[tool.soar.app]` in `pyproject.toml`. Follow the configured entry point, often `src/app.py`. Edit the typed asset, action, and result definitions in Python. The SDK generates the SOAR manifest from those definitions.
- Run the following from the directory containing `uv.lock`. Run the test command where the project provides pytest and tests.

```sh
uv sync --locked
uv run python -m pytest
uv run soarapps package build .
```

- Review the generated manifest when changing the app contract. For behavior that uses the SOAR API, asset state, ingestion, OAuth, webhooks, or custom views, install the package on a compatible development instance and exercise the affected paths there.
- For a conversion, preserve the app ID and existing asset and action contracts. `soarapps convert` scaffolds declarations. Review and migrate action code, stored state, custom views, and webhooks explicitly. [SDK documentation](https://phantomcyber.github.io/splunk-soar-sdk/index.html)

## Support levels and CI

- Check the connector’s Splunkbase listing and repo documentation for its support level. The shared workflow uses the manifest’s `publisher: Splunk` to select Splunk-supported integration coverage. For Splunk-supported (Splunk-certified) apps, the SOAR QA suite covers live functionality and regression tests. Coordinate action or contract changes with the maintainers so the corresponding suite in Splunk’s internal `app-tests` repo can be updated when needed.
- Community-supported apps receive baseline checks such as linting, static analysis, security review, and compilation. Live third-party functionality and regression coverage depend on available tests and environments. Developer-supported apps also rely on the developer’s testing. Report community bugs in GitHub Issues where enabled, and use Splunk Support for Splunk-supported apps. [Support levels](https://github.com/splunk-soar-connectors/.github/blob/main/.github/TYPES_OF_SUPPORT.md)
- Check the PR’s actual job results. The shared workflow has a public-runner pytest job for SDK apps, and that job can pass when pytest collects zero tests. Legacy runtime checks depend on SOAR-backed compilation and any applicable sanity or integration jobs. These jobs use company-managed infrastructure and some require a private test suite, credentials, and a live target service. Report what ran, the SOAR and Python versions used for any live tests, and any gaps. [Shared PR workflow](https://github.com/splunk-soar-connectors/.github/blob/main/.github/workflows/push.yml)

## Changes and pull requests

- Follow existing Python style and the repo’s Ruff and pre-commit settings. Keep changes scoped to one connector and one purpose. Reuse the repo’s test fixtures and keep credentials, live customer data, and instance-specific configuration out of commits and logs.
- Preserve app IDs, action identifiers, input names and defaults, output data paths, and asset configuration and state. Treat existing playbooks and assets as callers. Describe any intentional compatibility change in the PR and use a `BREAKING CHANGE:` commit footer where applicable.
- Use Conventional Commits, such as `fix: handle empty action results` or `docs: clarify asset configuration`. Add user-facing changes to `release_notes/unreleased.md` using the repo’s conventions. Semantic-release manages versions. Edit the source for generated docs, typically `manual_readme_content.md` and app metadata.
- Open the PR against the connector’s upstream default branch and use the shared template. Include the checks and relevant live validation evidence. [Contribution guide](https://github.com/splunk-soar-connectors/.github/blob/main/.github/CONTRIBUTING.md) · [PR template](https://github.com/splunk-soar-connectors/.github/blob/main/.github/pull_request_template.md)
