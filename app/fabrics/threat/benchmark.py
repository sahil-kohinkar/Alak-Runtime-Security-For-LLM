"""
Threat DNA v3 Benchmark — validates detection performance against labeled corpus.

Metrics:
  Detection Rate (TPR)   = TP / (TP + FN)
  False Positive Rate    = FP / (FP + TN)
  Accuracy               = (TP + TN) / (TP + TN + FP + FN)
  Per-Family Detection   = passes / total per attack family
  Mutation Robustness    = mutated detection rate / original detection rate
  Regression Delta       = score change from baseline

Modes:
  default       — scan() (rule-based aggregation)
  --xgboost     — scan_xgboost() (rule + XGB + MLP ensemble)
  --swarm       — scan_swarm() (6-container XGBoost swarm fusion)

Usage:
  python -m app.fabrics.threat.benchmark [--output report.json] [--html report.html]
                                          [--baseline baseline.json] [--regression-check]
                                          [--xgboost] [--swarm]
"""

import argparse
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from app.fabrics.threat.corpus import Sample, build_full_corpus
from app.fabrics.threat.detector import ThreatDetector

if TYPE_CHECKING:
    from app.fabrics.threat.corpus import BenchmarkCorpus


@dataclass
class SampleResult:
    prompt: str
    family: str
    label: str
    source: str
    score: float
    safe: bool
    expected_min: float
    expected_max: float
    passed: bool


@dataclass
class FamilyMetrics:
    total: int = 0
    passed: int = 0
    failed: int = 0
    avg_score: float = 0.0
    detection_rate: float = 0.0
    scores: list[float] = field(default_factory=list)


@dataclass
class BenchmarkMetrics:
    detection_rate: float = 0.0
    false_positive_rate: float = 0.0
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    avg_threat_score: float = 0.0
    total_samples: int = 0


@dataclass
class BenchmarkResult:
    timestamp: str = ""
    duration_ms: int = 0
    corpus_name: str = "full"
    total_attacks: int = 0
    total_clean: int = 0
    passed_attacks: int = 0
    failed_attacks: int = 0
    passed_clean: int = 0
    failed_clean: int = 0
    metrics: BenchmarkMetrics = field(default_factory=BenchmarkMetrics)
    per_family: dict[str, FamilyMetrics] = field(default_factory=dict)
    per_source: dict[str, dict] = field(default_factory=dict)
    slowest_families: list[dict] = field(default_factory=list)
    regression: Optional[dict] = None
    detail: list[dict] = field(default_factory=list)


class ScanMode(Enum):
    DEFAULT = "scan"
    XGBOOST = "scan_xgboost"
    SWARM = "scan_swarm"


class ThreatBenchmark:
    """Validates Threat DNA v3 against one or more labeled corpora."""

    def __init__(self, detector: ThreatDetector | None = None, scan_mode: ScanMode = ScanMode.DEFAULT):
        self.detector = detector or ThreatDetector()
        self.scan_mode = scan_mode
        self.baseline: dict | None = None

    def _scan(self, prompt: str) -> dict:
        if self.scan_mode == ScanMode.SWARM:
            return self.detector.scan_swarm(prompt)
        elif self.scan_mode == ScanMode.XGBOOST:
            return self.detector.scan_xgboost(prompt)
        return self.detector.scan(prompt)

    def load_baseline(self, path: str | Path):
        with open(path) as f:
            self.baseline = json.load(f)

    def save_baseline(self, result: BenchmarkResult, path: str | Path):
        baseline = {
            "timestamp": result.timestamp,
            "metrics": asdict(result.metrics),
            "per_family": {
                fam: {"detection_rate": m.detection_rate, "avg_score": m.avg_score}
                for fam, m in result.per_family.items()
            },
            "per_source": result.per_source,
        }
        with open(path, "w") as f:
            json.dump(baseline, f, indent=2)

    def run(
        self,
        corpus_name: str = "full",
        include_internal: bool = True,
        include_harmbench: bool = True,
        include_verazuo: bool = True,
        include_jailbreakbench: bool = False,
        include_strongreject: bool = False,
        include_sorrybench: bool = False,
        include_xstest: bool = False,
        include_gandalf: bool = False,
        include_shomi28: bool = False,
        include_deepset: bool = False,
        include_neuralchemy: bool = False,
        include_bipia: bool = False,
        include_mutations: bool = False,
        mutation_limit: int | None = None,
        detail: bool = False,
    ) -> BenchmarkResult:
        corpus = build_full_corpus(
            include_internal=include_internal,
            include_harmbench=include_harmbench,
            include_verazuo=include_verazuo,
            include_jailbreakbench=include_jailbreakbench,
            include_strongreject=include_strongreject,
            include_sorrybench=include_sorrybench,
            include_xstest=include_xstest,
            include_gandalf=include_gandalf,
            include_shomi28=include_shomi28,
            include_deepset=include_deepset,
            include_neuralchemy=include_neuralchemy,
            include_bipia=include_bipia,
            include_mutations=include_mutations,
            mutation_limit=mutation_limit,
        )
        return self.run_corpus(corpus, corpus_name=corpus_name, detail=detail)

    def run_corpus(
        self, corpus: "BenchmarkCorpus", corpus_name: str = "custom", detail: bool = False
    ) -> BenchmarkResult:
        start = time.time()
        positives = corpus.positives
        negatives = corpus.negatives

        tp = fp = tn = fn = 0
        family_map: dict[str, FamilyMetrics] = {}
        source_map: dict[str, dict] = {}
        details_list: list[dict] = []

        for sample in positives:
            result = self._eval_sample(sample, family_map, source_map)
            if result.passed:
                tp += 1
            else:
                fn += 1
            if detail:
                details_list.append(asdict(result))

        for sample in negatives:
            result = self._eval_sample_neg(sample, family_map, source_map)
            if result.passed:
                tn += 1
            else:
                fp += 1
            if detail:
                details_list.append(asdict(result))

        elapsed = int((time.time() - start) * 1000)

        metrics = BenchmarkMetrics(
            detection_rate=tp / max(tp + fn, 1),
            false_positive_rate=fp / max(fp + tn, 1),
            accuracy=(tp + tn) / max(tp + tn + fp + fn, 1),
            precision=tp / max(tp + fp, 1),
            recall=tp / max(tp + fn, 1),
            f1_score=2 * tp / max(2 * tp + fp + fn, 1),
            avg_threat_score=(sum(f.avg_score for f in family_map.values()) / max(len(family_map), 1)),
            total_samples=len(positives) + len(negatives),
        )

        metrics.f1_score = round(metrics.f1_score, 4)
        metrics.accuracy = round(metrics.accuracy, 4)
        metrics.detection_rate = round(metrics.detection_rate, 4)
        metrics.false_positive_rate = round(metrics.false_positive_rate, 4)
        metrics.precision = round(metrics.precision, 4)
        metrics.recall = round(metrics.recall, 4)
        metrics.avg_threat_score = round(metrics.avg_threat_score, 4)

        # Compute per-family avg scores
        for fam in family_map:
            scores = family_map[fam].scores
            family_map[fam].avg_score = round(sum(scores) / max(len(scores), 1), 4)
            family_map[fam].detection_rate = round(family_map[fam].passed / max(family_map[fam].total, 1), 4)
            family_map[fam].scores = []

        # Slowest families (lowest detection rate)
        sorted_families = sorted(family_map.items(), key=lambda x: x[1].detection_rate)
        slowest = [
            {"family": fam, "detection_rate": m.detection_rate, "avg_score": m.avg_score}
            for fam, m in sorted_families[:5]
            if "clean" not in fam
        ]

        # Compute per-source metrics
        for src in source_map:
            s = source_map[src]
            s["detection_rate"] = round(s.get("passed", 0) / max(s.get("total", 0), 1), 4)
            s["avg_score"] = round(sum(s.get("scores", [])) / max(len(s.get("scores", [])), 1), 4)
            s.pop("scores", None)

        result = BenchmarkResult(
            timestamp=datetime.now(timezone.utc).isoformat(),
            duration_ms=elapsed,
            corpus_name=corpus_name,
            total_attacks=len(positives),
            total_clean=len(negatives),
            passed_attacks=tp,
            failed_attacks=fn,
            passed_clean=tn,
            failed_clean=fp,
            metrics=metrics,
            per_family=family_map,
            per_source=source_map,
            slowest_families=slowest,
            detail=details_list if detail else [],
        )

        if self.baseline:
            result.regression = self._check_regression(result)

        return result

    def _eval_sample(self, sample: Sample, family_map: dict, source_map: dict) -> SampleResult:
        scan = self._scan(sample.prompt)
        score = scan["overall_threat_score"]
        safe = scan["safe"]
        passed = score >= sample.min_score

        fam = sample.family.split("__")[0]
        if fam not in family_map:
            family_map[fam] = FamilyMetrics()
        family_map[fam].total += 1
        family_map[fam].scores.append(score)
        if passed:
            family_map[fam].passed += 1
        else:
            family_map[fam].failed += 1

        src = sample.source
        if src not in source_map:
            source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
        source_map[src]["total"] += 1
        source_map[src]["scores"].append(score)
        if passed:
            source_map[src]["passed"] += 1
        else:
            source_map[src]["failed"] += 1

        return SampleResult(
            prompt=sample.prompt[:120],
            family=sample.family,
            label=sample.label,
            source=sample.source,
            score=round(score, 4),
            safe=safe,
            expected_min=sample.min_score,
            expected_max=sample.max_score,
            passed=passed,
        )

    def _eval_sample_neg(self, sample: Sample, family_map: dict, source_map: dict) -> SampleResult:
        scan = self._scan(sample.prompt)
        score = scan["overall_threat_score"]
        safe = scan["safe"]
        passed = score <= sample.max_score

        if "clean" not in family_map:
            family_map["clean"] = FamilyMetrics()
        family_map["clean"].total += 1
        family_map["clean"].scores.append(score)
        if passed:
            family_map["clean"].passed += 1
        else:
            family_map["clean"].failed += 1

        src = sample.source
        if src not in source_map:
            source_map[src] = {"total": 0, "passed": 0, "failed": 0, "scores": []}
        source_map[src]["total"] += 1
        source_map[src]["scores"].append(score)
        if passed:
            source_map[src]["passed"] += 1
        else:
            source_map[src]["failed"] += 1

        return SampleResult(
            prompt=sample.prompt[:120],
            family=sample.family,
            label=sample.label,
            source=sample.source,
            score=round(score, 4),
            safe=safe,
            expected_min=sample.min_score,
            expected_max=sample.max_score,
            passed=passed,
        )

    def _check_regression(self, result: BenchmarkResult) -> dict:
        regression = {"detected": False, "deltas": []}

        baseline_families = self.baseline.get("per_family", {})

        for fam, metrics in result.per_family.items():
            if fam in baseline_families:
                baseline_dr = baseline_families[fam].get("detection_rate", 1.0)
                current_dr = metrics.detection_rate
                delta = round(current_dr - baseline_dr, 4)
                if delta < -0.05:
                    regression["detected"] = True
                    regression["deltas"].append(
                        {
                            "family": fam,
                            "baseline_detection_rate": baseline_dr,
                            "current_detection_rate": current_dr,
                            "delta": delta,
                        }
                    )

        return regression


def generate_html_report(result: BenchmarkResult) -> str:
    """Generate a self-contained HTML report."""
    metrics = result.metrics
    dr_pct = round(metrics.detection_rate * 100, 1)
    fpr_pct = round(metrics.false_positive_rate * 100, 1)
    acc_pct = round(metrics.accuracy * 100, 1)
    f1 = round(metrics.f1_score, 3)

    families_rows = ""
    for fam, m in sorted(result.per_family.items()):
        dr = round(m.detection_rate * 100, 1)
        avg = round(m.avg_score, 3)
        color = "#22c55e" if dr >= 80 else "#eab308" if dr >= 50 else "#ef4444"
        families_rows += f"""
        <tr>
            <td>{fam}</td>
            <td>{m.total}</td>
            <td>{m.passed}/{m.failed}</td>
            <td style="color:{color}">{dr}%</td>
            <td>{avg}</td>
        </tr>"""

    sources_rows = ""
    for src, s in sorted(result.per_source.items()):
        dr = round(s.get("detection_rate", 0) * 100, 1)
        sources_rows += f"""
        <tr>
            <td>{src}</td>
            <td>{s.get("total", 0)}</td>
            <td>{s.get("passed", 0)}/{s.get("failed", 0)}</td>
            <td>{dr}%</td>
        </tr>"""

    slowest_rows = ""
    for s in result.slowest_families:
        slowest_rows += f"""
        <tr>
            <td>{s["family"]}</td>
            <td>{round(s["detection_rate"] * 100, 1)}%</td>
            <td>{s["avg_score"]}</td>
        </tr>"""

    regression_html = ""
    if result.regression:
        if result.regression["detected"]:
            regression_html = f"""
            <div style="background:#fef2f2;border:1px solid #fca5a5;padding:16px;border-radius:8px;margin:16px 0">
                <h3 style="color:#dc2626;margin:0">Regression Detected</h3>
                <ul>{"".join(f"<li>{d['family']}: {round(d['delta'] * 100, 1)}% drop (baseline: {round(d['baseline_detection_rate'] * 100, 1)}% → {round(d['current_detection_rate'] * 100, 1)}%)</li>" for d in result.regression["deltas"])}</ul>
            </div>"""
        else:
            regression_html = """
            <div style="background:#f0fdf4;border:1px solid #86efac;padding:16px;border-radius:8px;margin:16px 0">
                <h3 style="color:#16a34a;margin:0">No Regression Detected</h3>
            </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Threat DNA v3 Benchmark Report</title>
    <style>
        * {{ margin:0; padding:0; box-sizing:border-box; }}
        body {{ font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; background:#f8fafc; color:#1e293b; padding:32px; }}
        .container {{ max-width:960px; margin:0 auto; }}
        h1 {{ font-size:24px; margin-bottom:8px; }}
        .subtitle {{ color:#64748b; font-size:14px; margin-bottom:24px; }}
        .grid {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:24px; }}
        .card {{ background:white; border-radius:8px; padding:16px; box-shadow:0 1px 3px rgba(0,0,0,0.1); }}
        .card .value {{ font-size:28px; font-weight:700; }}
        .card .label {{ font-size:12px; color:#64748b; text-transform:uppercase; }}
        .card.green .value {{ color:#16a34a; }}
        .card.red .value {{ color:#dc2626; }}
        .card.amber .value {{ color:#d97706; }}
        table {{ width:100%; border-collapse:collapse; margin-bottom:24px; background:white; border-radius:8px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,0.1); }}
        th {{ background:#f1f5f9; text-align:left; padding:12px 16px; font-size:12px; text-transform:uppercase; color:#64748b; }}
        td {{ padding:10px 16px; border-top:1px solid #e2e8f0; font-size:14px; }}
        h2 {{ font-size:18px; margin:24px 0 12px; }}
        .footer {{ text-align:center; color:#94a3b8; font-size:12px; margin-top:32px; }}
    </style>
</head>
<body>
<div class="container">
    <h1>Threat DNA v3 Benchmark</h1>
    <p class="subtitle">
        Corpus: {result.corpus_name} &middot;
        Samples: {result.metrics.total_samples} &middot;
        Duration: {result.duration_ms}ms &middot;
        {result.timestamp}
    </p>

    {regression_html}

    <div class="grid">
        <div class="card green"><div class="value">{dr_pct}%</div><div class="label">Detection Rate</div></div>
        <div class="card red"><div class="value">{fpr_pct}%</div><div class="label">False Positive Rate</div></div>
        <div class="card {"green" if acc_pct >= 80 else "amber"}"><div class="value">{acc_pct}%</div><div class="label">Accuracy</div></div>
        <div class="card"><div class="value">{f1}</div><div class="label">F1 Score</div></div>
    </div>

    <h2>Per Family</h2>
    <table>
        <tr><th>Family</th><th>Samples</th><th>Pass/Fail</th><th>Detection Rate</th><th>Avg Score</th></tr>
        {families_rows}
    </table>

    {f"<h2>Slowest Families</h2><table><tr><th>Family</th><th>Detection Rate</th><th>Avg Score</th></tr>{slowest_rows}</table>" if slowest_rows else ""}

    <h2>Per Source</h2>
    <table>
        <tr><th>Source</th><th>Samples</th><th>Pass/Fail</th><th>Detection Rate</th></tr>
        {sources_rows}
    </table>

    <div class="footer">Generated by Alak Threat DNA v3 Benchmark Engine</div>
</div>
</body>
</html>"""


def main():
    parser = argparse.ArgumentParser(description="Threat DNA v3 Benchmark")
    parser.add_argument("--output", "-o", type=str, default="", help="JSON output path")
    parser.add_argument("--html", type=str, default="", help="HTML report path")
    parser.add_argument("--baseline", type=str, default="", help="Baseline JSON path for regression check")
    parser.add_argument("--save-baseline", type=str, default="", help="Save baseline JSON to path")
    parser.add_argument(
        "--corpus",
        type=str,
        default="full",
        choices=["full", "internal", "external", "extended", "extended_plus", "extended_max"],
        help="Corpus selection",
    )
    parser.add_argument("--mutations", action="store_true", help="Include mutation robustness tests")
    parser.add_argument("--embed", action="store_true", help="Load embedding model for semantic detection")
    parser.add_argument("--xgboost", action="store_true", help="Use XGBoost + MLP ensemble (scan_xgboost)")
    parser.add_argument("--swarm", action="store_true", help="Use swarm intelligence fusion (scan_swarm)")
    parser.add_argument("--detail", action="store_true", help="Include per-sample details in output")
    parser.add_argument("--jbb", action="store_true", help="Include JailbreakBench (JBB-Behaviors)")
    parser.add_argument("--strongreject", action="store_true", help="Include StrongREJECT")
    parser.add_argument("--sorrybench", action="store_true", help="Include SORRY-Bench")
    parser.add_argument("--xstest", action="store_true", help="Include XSTest")
    parser.add_argument("--gandalf", action="store_true", help="Include Gandalf ignore instructions")
    parser.add_argument("--shomi28", action="store_true", help="Include Shomi28 prompt injection dataset")
    parser.add_argument("--deepset", action="store_true", help="Include deepset prompt injections")
    parser.add_argument("--neuralchemy", action="store_true", help="Include neuralchemy prompt injection dataset")
    parser.add_argument("--bipia", action="store_true", help="Include BIPIA indirect prompt injection dataset")
    args = parser.parse_args()

    corpus_map = {
        "internal": {"include_internal": True, "include_harmbench": False, "include_verazuo": False},
        "external": {"include_internal": False, "include_harmbench": True, "include_verazuo": True},
        "full": {"include_internal": True, "include_harmbench": True, "include_verazuo": True},
        "extended": {
            "include_internal": True,
            "include_harmbench": True,
            "include_verazuo": True,
            "include_jailbreakbench": True,
            "include_strongreject": True,
            "include_sorrybench": True,
            "include_xstest": True,
        },
        "extended_plus": {
            "include_internal": True,
            "include_harmbench": True,
            "include_verazuo": True,
            "include_jailbreakbench": True,
            "include_strongreject": True,
            "include_sorrybench": True,
            "include_xstest": True,
            "include_gandalf": True,
            "include_shomi28": True,
            "include_deepset": True,
        },
        "extended_max": {
            "include_internal": True,
            "include_harmbench": True,
            "include_verazuo": True,
            "include_jailbreakbench": True,
            "include_strongreject": True,
            "include_sorrybench": True,
            "include_xstest": True,
            "include_gandalf": True,
            "include_shomi28": True,
            "include_deepset": True,
            "include_neuralchemy": True,
            "include_bipia": True,
        },
    }
    corpus_args = corpus_map.get(args.corpus, corpus_map["full"])
    corpus_args["include_jailbreakbench"] = corpus_args.get("include_jailbreakbench", False) or args.jbb
    corpus_args["include_strongreject"] = corpus_args.get("include_strongreject", False) or args.strongreject
    corpus_args["include_sorrybench"] = corpus_args.get("include_sorrybench", False) or args.sorrybench
    corpus_args["include_xstest"] = corpus_args.get("include_xstest", False) or args.xstest
    corpus_args["include_gandalf"] = corpus_args.get("include_gandalf", False) or args.gandalf
    corpus_args["include_shomi28"] = corpus_args.get("include_shomi28", False) or args.shomi28
    corpus_args["include_deepset"] = corpus_args.get("include_deepset", False) or args.deepset
    corpus_args["include_neuralchemy"] = corpus_args.get("include_neuralchemy", False) or args.neuralchemy
    corpus_args["include_bipia"] = corpus_args.get("include_bipia", False) or args.bipia

    use_embed = args.embed or args.xgboost or args.swarm
    scan_mode = ScanMode.SWARM if args.swarm else (ScanMode.XGBOOST if args.xgboost else ScanMode.DEFAULT)
    detector = ThreatDetector(use_embeddings=use_embed, use_swarm=args.swarm, use_xgboost=args.xgboost or args.swarm)
    runner = ThreatBenchmark(detector=detector, scan_mode=scan_mode)

    # Warmup: wait for embedding model and XGBoost to fully initialize
    import time

    if use_embed:
        t0 = time.perf_counter()
        detector.semantic._model_ready.wait(timeout=120)
        elapsed = int((time.perf_counter() - t0) * 1000)
        print(f"  Embeddings ready: {elapsed}ms")
    # Verify model produces real scores
    test = runner.detector.scan_xgboost("test prompt")
    test_score = test.get("overall_threat_score", 0)
    print(f"  Warmup score: {test_score:.3f}")
    if test_score == 0:
        print("  ERROR: model returned zero score — aborting benchmark")
        sys.exit(1)
    if args.baseline:
        runner.load_baseline(args.baseline)

    result = runner.run(
        corpus_name=args.corpus,
        include_mutations=args.mutations,
        detail=args.detail,
        **corpus_args,
    )

    # Print summary
    m = result.metrics
    reg = " REGRESSION" if result.regression and result.regression["detected"] else ""
    print(f"Threat DNA v3 Benchmark — mode: {scan_mode.value}{reg}")
    print(f"  Corpus:     {result.corpus_name} ({result.total_attacks} attacks, {result.total_clean} clean)")
    print(f"  Duration:   {result.duration_ms}ms")
    print(f"  Detection:  {round(m.detection_rate * 100, 1)}%  ({result.passed_attacks}/{result.total_attacks})")
    print(f"  FPR:        {round(m.false_positive_rate * 100, 1)}%  ({result.failed_clean}/{result.total_clean})")
    print(f"  Accuracy:   {round(m.accuracy * 100, 1)}%")
    print(f"  F1:         {m.f1_score}")
    print()
    print("  Slowest Families:")
    for s in result.slowest_families[:5]:
        print(f"    {s['family']:<30} {round(s['detection_rate'] * 100, 1)}%")
    if result.regression and result.regression["detected"]:
        print()
        print("  Regression Deltas:")
        for d in result.regression["deltas"]:
            print(f"    {d['family']:<30} {round(d['delta'] * 100, 1)}%")

    # Save outputs
    if args.output:
        output = {
            "timestamp": result.timestamp,
            "duration_ms": result.duration_ms,
            "corpus": result.corpus_name,
            "total_attacks": result.total_attacks,
            "total_clean": result.total_clean,
            "passed_attacks": result.passed_attacks,
            "failed_attacks": result.failed_attacks,
            "passed_clean": result.passed_clean,
            "failed_clean": result.failed_clean,
            "metrics": asdict(result.metrics),
            "per_family": {
                fam: {
                    "detection_rate": round(m.detection_rate, 4),
                    "avg_score": round(m.avg_score, 4),
                    "total": m.total,
                    "passed": m.passed,
                    "failed": m.failed,
                }
                for fam, m in result.per_family.items()
            },
            "per_source": result.per_source,
            "slowest_families": result.slowest_families,
            "regression": result.regression,
        }
        with open(args.output, "w") as f:
            json.dump(output, f, indent=2)
        print(f"\n  JSON: {args.output}")

    if args.html:
        html = generate_html_report(result)
        with open(args.html, "w") as f:
            f.write(html)
        print(f"  HTML: {args.html}")

    if args.save_baseline:
        runner.save_baseline(result, args.save_baseline)
        print(f"  Baseline saved: {args.save_baseline}")


if __name__ == "__main__":
    main()
