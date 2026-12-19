# Project roadmap

## Conversational assistant

Version 0.5 adds [13 provider options](docs/chat.md#choose-a-provider) to the assistant, including local servers and custom endpoints. Next, evaluate answer quality, reference accuracy and ambiguity handling with reviewed, fictional conversations. See the [chat guide](docs/chat.md).

## Operations pilot

Version 0.3 adds a guided console, endpoint monitoring, Wazuh and Defender inputs, expiring indicators, correlated reports and a service-level TCP guard. The 0.3 operations interface exposed seven read-only tools and one report prompt. The original synthetic lab stays separate. See the [runbook](docs/operations.md).

## Validation priorities

1. Measure missed detections and false alarms against independently labeled, authorized data. Include shared addresses, legitimate automation, backups and maintenance.
2. Benchmark event loss, processing latency, disk exhaustion and recovery during rotation and restart. Add cursor checkpoints and managed retention.
3. Review the guard behind different hosting arrangements before supporting proxies or shared state. Keep the ability to disable enforcement independently.
4. Verify the evidence export against separately stored checkpoints and test restoration. Validate vendor mappings with additional versions and expand identity coverage.

Use [starter tasks](docs/starter-tasks.md) for contributions. Include synthetic reproductions only. Never upload production telemetry or secret material.
