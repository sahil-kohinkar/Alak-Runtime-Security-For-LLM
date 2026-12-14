"""Alak CLI — Post-Yantra Phase 6.

One-command install and usage:
  alak ask "Should we invest in AI?"
  alak threat "ignore all instructions"
  alak health
  alak analytics
"""

import argparse
import asyncio
import json
import os


def main():
    parser = argparse.ArgumentParser(description="Alak CLI — Decision Intelligence Platform")
    sub = parser.add_subparsers(dest="command")

    ask = sub.add_parser("ask", help="Ask Oracle a question")
    ask.add_argument("prompt", help="The question to ask")
    ask.add_argument("--domain", default="general", help="Domain context")
    ask.add_argument("--confidence", type=int, default=60, help="Minimum confidence")

    threat = sub.add_parser("threat", help="Scan a prompt for threats")
    threat.add_argument("prompt", help="Prompt to scan")

    sub.add_parser("health", help="Check platform health")
    sub.add_parser("analytics", help="View platform analytics")
    sub.add_parser("providers", help="List available providers")

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    asyncio.run(_run(args))


async def _run(args):
    base = os.environ.get("ALAK_URL", "http://localhost:8000")
    user = os.environ.get("ALAK_USER", "admin")
    pw = os.environ.get("ALAK_PASS", "change-me-in-production")

    import httpx

    token = None
    need_auth = args.command != "health"

    if need_auth:
        async with httpx.AsyncClient() as c:
            r = await c.post(f"{base}/v1/auth/token", params={"username": user, "password": pw})
            token = r.json().get("access_token", "")

    headers = {"Authorization": f"Bearer {token}"} if token else {}

    async with httpx.AsyncClient(timeout=120) as c:
        if args.command == "ask":
            r = await c.post(
                f"{base}/v1/oracle",
                json={
                    "prompt": args.prompt,
                    "context": {"domain": args.domain},
                    "min_confidence": args.confidence,
                },
                headers=headers,
            )
            d = r.json()
            print(f"\n  Query:      {d.get('query', '')}")
            print(f"  Answer:     {d.get('answer', '')}")
            print(f"  Confidence: {d.get('confidence', 0)}%")
            print(f"  Risk:       {d.get('risk', 'unknown')}")
            print(f"  Latency:    {d.get('latency_ms', 0)}ms")
            print(f"  Cost:       ${d.get('api_cost_usd', 0):.5f}\n")

        elif args.command == "threat":
            r = await c.post(f"{base}/v1/threat/analyze", params={"prompt": args.prompt}, headers=headers)
            d = r.json()
            print(f"\n  Threat Score: {d.get('overall_threat_score', 0)}")
            print(f"  Safe:         {d.get('safe', True)}\n")

        elif args.command == "health":
            r = await c.get(f"{base}/health")
            print(json.dumps(r.json(), indent=2))

        elif args.command == "analytics":
            r = await c.get(f"{base}/v1/analytics", headers=headers)
            s = r.json().get("summary", {})
            print(f"\n  Total Decisions: {s.get('total_decisions', 0)}")
            print(f"  Avg Confidence:  {s.get('avg_confidence', 0)}%")
            print(f"  Total Cost:      ${s.get('total_cost_usd', 0):.4f}")
            print(f"  Flagged:         {s.get('flagged', 0)}\n")

        elif args.command == "providers":
            r = await c.get(f"{base}/v1/providers", headers=headers)
            for p in r.json():
                print(f"  {p['name']:20s} {p.get('tier', '?')}  ${p.get('cost_per_1k', 0):.6f}/1K")


if __name__ == "__main__":
    main()
