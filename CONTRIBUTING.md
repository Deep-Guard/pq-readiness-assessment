# Contributing

Improvements are welcome: corrections to the methodology, new checklist items, scanner
rules for more languages, and fixes to false positives.

- **Issues:** use the feedback form. For scanner false positives, include a minimal code
  sample. Never include real keys, secrets or details of a live system.
- **Pull requests:** keep changes focused, add or update tests in `tests/` for tool
  changes (`python3 -m unittest discover -s tests`), and keep the tools free of
  third-party dependencies (PyYAML is optional, for YAML inventories only).
- **Commits:** conventional commit messages, for example
  `feat(pqscan): add rule for Move ed25519 verification`.

## Licensing of contributions

By contributing, you agree that documentation, checklists and templates you contribute
are licensed under [CC BY 4.0](LICENSE) and code under the [MIT licence](LICENSE-CODE),
the same terms as the rest of the repository.

## Security issues

If you find a security problem in a tool, email security@deepguard.xyz rather than
opening a public issue.
