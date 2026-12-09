# Contributing

## Development setup

```bash
moon update
moon check -d
moon test
```

Before submitting a change:

```bash
moon fmt --check
moon check -d
moon test
sh scripts/smoke.sh
```

## Fixtures

All fixtures must be synthetic.

- Never add a real browser capture.
- Use domains from the reserved `example.com` namespace.
- Use documentation IP ranges such as `198.51.100.0/24`.
- Use visibly fake credentials such as `demo.jwt.token`.
- Check the sanitized output and report for leaks before committing.

## Adding a detection rule

1. Add a focused test with both a positive and a negative case.
2. Keep the rule specific enough to avoid redacting ordinary debug data.
3. Preserve the category and HAR path in findings.
4. Never place the original secret in a report.
5. Update the README detection table.

## Code style

- Keep core logic independent from filesystem access.
- Prefer deterministic behavior and stable output.
- Keep the CLI thin; transformations belong in the library package.
- Run `moon fmt` before committing.
