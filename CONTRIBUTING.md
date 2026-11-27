# How our team works on GitHub

## Branches
- `main`: always working code. Nobody pushes to it directly; changes come in through pull requests only.
- `feature/<name>`: one branch per feature, for example `feature/public-ip`, `feature/lookup`, `feature/subnet-analyzer`, `feature/export-json`.

```bash
git clone https://github.com/<team-account>/ip-address-app.git
cd ip-address-app
git checkout -b feature/<your-feature>
# ...code + test...
python3 -m unittest -v
git add .
git commit -m "Add <feature>: short description"
git push -u origin feature/<your-feature>
```

## Pull requests and code review
1. Open a pull request from your branch into `main` on GitHub.
2. Describe what changed and how you tested it.
3. At least **one other team member** reviews it. They leave comments or request changes, then approve.
4. The author fixes any comments and pushes again (the PR updates automatically).
5. After approval, merge with **Squash and merge** and delete the branch.

## Rules
- Pull `main` before starting new work: `git checkout main && git pull`.
- Every new function gets a docstring, and a unit test where possible.
- Run `python3 -m unittest` before opening a PR. All tests must pass.
- **Automated CI Gate (GitHub Actions):** Every push and pull request targeting `main` automatically triggers `.github/workflows/ci.yml`, which checks Python syntax and runs the full unit test suite across Python 3.10–3.12. Pull requests cannot be merged into `main` until all CI status checks pass.
- Track tasks in GitHub Issues / Projects (To do → In progress → Review → Done).
