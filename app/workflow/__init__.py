"""Alak — Workflow Integration Engine.

Phase 4 of the moat strategy: embed Alak into existing workflows
so users don't visit the dashboard — decisions come to them.

Modules:
- webhook: Decision-triggered HTTP callbacks with HMAC signatures + retry
- slack:   Slack slash command + incoming webhook + interactive buttons
- digest:  Email decision summary (daily/weekly)
- dispatch:Route completed decisions to Slack, email, Jira, GitHub, webhook
"""
