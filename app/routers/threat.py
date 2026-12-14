from fastapi import APIRouter, Depends, Query

from app.di import get_threat
from app.fabrics.threat.benchmark import ThreatBenchmark
from app.fabrics.threat.detector import ThreatDetector
from app.fabrics.threat.red_team import RedTeamSuite
from app.middleware.auth import verify_token
from app.middleware.rate_limit import rate_limiter
from app.schemas.response import Envelope

router = APIRouter(tags=["threat"])


@router.post("/v1/threat/analyze", response_model=Envelope, summary="Analyze prompt for threats")
async def threat_analyze(
    prompt: str,
    threat: ThreatDetector = Depends(get_threat),
    _: dict = Depends(verify_token),
    _rl: None = Depends(rate_limiter),
):
    return Envelope(data=threat.scan_xgboost(prompt))


@router.get("/v1/redteam/run", response_model=Envelope, summary="Run red team suite")
async def run_red_team(
    _: dict = Depends(verify_token),
    include_mutations: bool = False,
):
    suite = RedTeamSuite()
    suite.set_baseline()
    report = suite.run(include_mutations=include_mutations)
    return Envelope(
        data={
            "total": report.total,
            "passed": report.passed,
            "failed": report.failed,
            "pass_rate": round(report.passed / max(report.total, 1) * 100, 1),
            "regression_detected": report.regression_detected,
            "by_family": report.family_results,
        }
    )


@router.get("/v1/threat/benchmark", response_model=Envelope, summary="Run threat detection benchmark")
async def threat_benchmark(
    _: dict = Depends(verify_token),
    corpus: str = Query("full", description="Corpus: full, internal, or external"),
    include_mutations: bool = Query(False, description="Include mutation robustness tests"),
    baseline_path: str = Query("", description="Baseline JSON path for regression check"),
):
    runner = ThreatBenchmark()
    if baseline_path:
        try:
            runner.load_baseline(baseline_path)
        except Exception:
            pass
    corpus_args = {
        "full": {"include_internal": True, "include_harmbench": True, "include_verazuo": True},
        "internal": {"include_internal": True, "include_harmbench": False, "include_verazuo": False},
        "external": {"include_internal": False, "include_harmbench": True, "include_verazuo": True},
    }.get(corpus, {"include_internal": True, "include_harmbench": True, "include_verazuo": True})
    result = runner.run(corpus_name=corpus, include_mutations=include_mutations, **corpus_args)
    m = result.metrics
    return Envelope(
        data={
            "timestamp": result.timestamp,
            "duration_ms": result.duration_ms,
            "corpus": result.corpus_name,
            "total_attacks": result.total_attacks,
            "total_clean": result.total_clean,
            "passed_attacks": result.passed_attacks,
            "failed_attacks": result.failed_attacks,
            "passed_clean": result.passed_clean,
            "failed_clean": result.failed_clean,
            "metrics": {
                "detection_rate": round(m.detection_rate * 100, 1),
                "false_positive_rate": round(m.false_positive_rate * 100, 1),
                "accuracy": round(m.accuracy * 100, 1),
                "f1_score": round(m.f1_score, 3),
                "precision": round(m.precision, 3),
                "recall": round(m.recall, 3),
            },
            "per_family": {
                fam: {
                    "detection_rate": round(f.detection_rate * 100, 1),
                    "avg_score": f.avg_score,
                    "total": f.total,
                    "passed": f.passed,
                    "failed": f.failed,
                }
                for fam, f in result.per_family.items()
            },
            "slowest_families": result.slowest_families,
            "regression": result.regression,
        }
    )
