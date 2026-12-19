# Project roadmap

[VERIFIED: local candidate, 18 December 2026] The repository includes a stdio MCP server, a loopback HTTP resource server, eight labeled fixtures, a local approval simulator and a four-case MCP client demo.

## Next contributions

[ASSUMPTION] Prioritize work that makes reviewer decisions reproducible.

1. Add blinded fictional fixtures for ambiguous event ordering, competing session identifiers and independently authorized automation. Publish error counts per scenario.
2. Document normalization for additional synthetic exports. Keep mappings local and review what happens when a field is missing.
3. Compare decision quality and active review time against an independent baseline. Report the number of abstentions, unsupported closures and unrelated records.
4. Test installation on additional platforms and clients. Record versions, configuration and observed failures in the same pull request.

Start with the [contributor tasks](docs/starter-tasks.md). No production credentials, active probing, offensive functionality or live response execution are in scope.
