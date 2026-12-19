# Project roadmap

## Operations pilot

Version 0.2 adds passive monitoring, a learned network baseline, five read-only operations tools and a route-specific login guard. The original synthetic lab stays separate. See the [runbook](docs/operations.md).

## Validation priorities

1. Measure missed detections and false alarms against independently labeled, authorized data. Include shared addresses, legitimate automation, backups and maintenance.
2. Benchmark event loss, processing latency, disk exhaustion and recovery during rotation and restart. Add cursor checkpoints and managed retention.
3. Review the guard behind different hosting arrangements before supporting proxies or shared state. Keep the ability to disable enforcement independently.
4. Verify the evidence export against separately stored checkpoints and test restoration. Add reviewed mappings for endpoint and identity systems.

Use [starter tasks](docs/starter-tasks.md) for contributions. Include synthetic reproductions only. Never upload production telemetry or secret material.
