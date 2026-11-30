# Contributing

1. Create a feature branch.
2. Keep changes focused and add regression tests.
3. Use synthetic fixtures or explicitly authorized local applications only.
4. Run pytest, the detection benchmark and the frontend build (see [usage](docs/USAGE.md)).
5. Open a pull request explaining the change and test results.

Never commit `.env`, credentials, databases, generated reports, virtual environments or `node_modules`. Do not weaken network scope controls to make tests pass.
