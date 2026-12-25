---
name: Feature request
about: Suggest an enhancement to architecture, security controls, or usability
title: "[Feature]: "
labels: ["enhancement"]
assignees: []
---

## Problem Statement

Describe the operational or security problem this proposal solves.

## Proposed Solution

Explain how the feature should work and which components are affected (`ai1`, `ai2`, `ai3`, `orchestrator`, `dashboard`, `mini-soc-watchdog`, Docker/Postgres infra, or docs).

## Security & Trust-Boundary Impact

- Does this change network segmentation, Postgres RBAC roles, egress allowlists, HITL approval flow, or authentication?
- Does it change Cloud vs. Local LLM routing boundaries?
- Are new environment variables, quotas, or dependencies introduced?

## Alternatives Considered

Describe any alternative approaches or tradeoffs considered.
