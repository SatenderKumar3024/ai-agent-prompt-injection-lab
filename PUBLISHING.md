# Publishing checklist

Local validation (2026-12-13): Python 3.13.5, 15 tests passed, 96.30% statement coverage, built and installed wheel and ran benign CLI sample; YAML parsed. Python 3.11/3.12 matrix, Ruff/Black, pre-commit, Docker, CodeQL and hosted workflows have not run in this environment. Run formatting and checks before publication. The GitHub connector has no repository-create operation; no remote repository was created. GitHub lookup returned 404 (not visible), which does not reserve the name.

Install Git, GitHub CLI (`gh`), Python 3.11 or 3.12 and Make, then from the extracted project root:

```sh
gh auth login
gh api user --jq .login
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
make format
make check
python -m build
pre-commit run --all-files
# Review changes and ensure no private files are staged before publishing.
git init -b main
git add .
git diff --cached --stat
git commit -m 'feat: initialize defensive MCP prompt injection lab'
gh repo create SatenderKumar3024/ai-agent-prompt-injection-lab --public --source=. --remote=origin --push --description 'Defensive AI security lab for MCP prompt injection, tool trust, heuristic detection and hardening.'
gh repo edit SatenderKumar3024/ai-agent-prompt-injection-lab --add-topic ai-security,prompt-injection,mcp,llm-security,agentic-ai,devsecops,threat-modeling,python,security-tools
```

If the name is already occupied, do not overwrite it; inspect the existing repository. For Windows use the appropriate virtual environment activation and equivalent Python commands in Makefile. In GitHub settings, enable Actions, dependency graph, Dependabot alerts/security updates and private vulnerability reporting where available; configure Pages source as GitHub Actions and dispatch Pages workflow. Review CodeQL configuration, avoid overlapping default and advanced setups, and require passing CI on main. Add the homepage only after Pages succeeds. Verify all workflows and review their logs. Pin third-party Actions to reviewed commit SHAs before relying on them for release assurance. Create `v0.1.0` only after the CI and security checks pass:

```sh
git tag -a v0.1.0 -m 'Initial defensive scanner release'
git push origin v0.1.0
```

No funding handle is configured because no verified sponsor account was provided. Contributor Covenant is incorporated by reference rather than reproduced. Development tools and action versions are not a fully locked or audited supply chain.
