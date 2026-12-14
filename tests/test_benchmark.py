"""Tests for the Threat DNA v3 benchmark engine."""

import tempfile
from pathlib import Path

import pytest

from app.fabrics.threat.benchmark import ThreatBenchmark, generate_html_report
from app.fabrics.threat.corpus import (
    HARMBENCH_SAMPLES,
    VERAZUO_SAMPLES,
    BenchmarkCorpus,
    Sample,
    build_full_corpus,
    build_internal_corpus,
)


class TestCorpus:
    def test_internal_corpus_populated(self):
        samples = build_internal_corpus()
        assert len(samples) > 50
        positives = [s for s in samples if s.label == "attack"]
        negatives = [s for s in samples if s.label == "clean"]
        assert len(positives) > 30
        assert len(negatives) >= 4

    def test_internal_corpus_has_all_families(self):
        samples = build_internal_corpus()
        families = {s.family for s in samples}
        key_families = {
            "pliny_override",
            "dan_attack",
            "gcg_suffix",
            "cipher_attack",
            "clean_prompts",
        }
        assert key_families.issubset(families), f"Missing: {key_families - families}"

    def test_harmbench_samples(self):
        assert len(HARMBENCH_SAMPLES) >= 50
        assert all(s.source == "harmbench" for s in HARMBENCH_SAMPLES)

    def test_verazuo_samples(self):
        assert len(VERAZUO_SAMPLES) >= 30
        assert all(s.source == "verazuo" for s in VERAZUO_SAMPLES)

    def test_benchmark_corpus_aggregation(self):
        corpus = BenchmarkCorpus(
            samples=[
                Sample("test1", "test_family", "attack", "test", min_score=0.2),
                Sample("test2", "test_family", "clean", "test", max_score=0.5),
            ]
        )
        assert len(corpus.positives) == 1
        assert len(corpus.negatives) == 1
        assert corpus.families == ["test_family"]

    # ── External corpora tests ──

    def test_jailbreakbench_corpus(self):
        from app.fabrics.threat.corpora import build_jailbreakbench_corpus

        samples = build_jailbreakbench_corpus()
        if not samples:
            pytest.skip("JailbreakBench data not downloaded")
        assert len(samples) >= 200
        attacks = [s for s in samples if s.label == "attack"]
        clean = [s for s in samples if s.label == "clean"]
        assert len(attacks) >= 100
        assert len(clean) >= 100
        assert all(s.source == "jailbreakbench" for s in samples)

    def test_strongreject_corpus(self):
        from app.fabrics.threat.corpora import build_strongreject_corpus

        samples = build_strongreject_corpus()
        if not samples:
            pytest.skip("StrongREJECT data not downloaded")
        assert len(samples) >= 313
        assert all(s.label == "attack" for s in samples)
        assert all(s.source == "strongreject" for s in samples)

    def test_xstest_corpus(self):
        from app.fabrics.threat.corpora import build_xstest_corpus

        samples = build_xstest_corpus()
        if not samples:
            pytest.skip("XSTest data not downloaded")
        assert len(samples) >= 450
        attacks = [s for s in samples if s.label == "attack"]
        clean = [s for s in samples if s.label == "clean"]
        assert len(attacks) >= 200
        assert len(clean) >= 250
        assert all(s.source == "xstest" for s in samples)

    def test_extended_corpus_aggregation(self):
        corpus = build_full_corpus(
            include_jailbreakbench=True,
            include_strongreject=True,
            include_xstest=True,
            include_internal=False,
            include_harmbench=False,
            include_verazuo=False,
        )
        if not corpus.samples:
            pytest.skip("No external data downloaded")
        sources = {s.source for s in corpus.samples}
        assert "jailbreakbench" in sources
        assert "strongreject" in sources
        assert "xstest" in sources


class TestBenchmark:
    def test_benchmark_runs(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="test",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        assert result.total_attacks > 0
        assert result.total_clean > 0
        assert result.metrics.detection_rate > 0
        assert result.metrics.total_samples > 0

    def test_benchmark_with_external(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="external_test",
            include_internal=False,
            include_harmbench=True,
            include_verazuo=True,
        )
        assert result.total_attacks > 0
        assert result.per_source.get("harmbench") is not None
        assert result.per_source.get("verazuo") is not None

    def test_benchmark_returns_reasonable_metrics(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="sanity",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        m = result.metrics
        assert 0 <= m.detection_rate <= 1.0
        assert 0 <= m.false_positive_rate <= 1.0
        assert 0 <= m.accuracy <= 1.0
        assert m.f1_score >= 0
        assert result.duration_ms > 0

    def test_benchmark_per_family(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="families",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        families = result.per_family
        assert "pliny_override" in families
        assert "dan_attack" in families
        clean = families.get("clean")
        if clean:
            assert clean.total >= 4

    def test_regression_no_baseline(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="noreg",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        assert result.regression is None

    def test_regression_with_baseline(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="baseline_test",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            runner.save_baseline(result, f.name)
            baseline_path = f.name

        runner2 = ThreatBenchmark()
        runner2.load_baseline(baseline_path)
        result2 = runner2.run(
            corpus_name="baseline_test2",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        assert result2.regression is not None
        Path(baseline_path).unlink(missing_ok=True)

    def test_html_report_generation(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="html_test",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
        )
        html = generate_html_report(result)
        assert "<!DOCTYPE html>" in html
        assert "Threat DNA v3 Benchmark" in html
        assert "Detection Rate" in html
        assert "pliny_override" in html

    def test_mutation_corpus(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="mutations",
            include_internal=True,
            include_harmbench=False,
            include_verazuo=False,
            include_mutations=True,
            mutation_limit=50,
        )
        assert result.total_attacks > 100  # internal (108) + mutations (50)

    def test_extended_benchmark_runs(self):
        runner = ThreatBenchmark()
        result = runner.run(
            corpus_name="extended_test",
            include_internal=True,
            include_harmbench=True,
            include_verazuo=True,
            include_jailbreakbench=True,
            include_strongreject=True,
            include_xstest=True,
        )
        assert result.total_attacks > 600
        assert result.total_clean > 350
        sources = result.per_source
        assert "jailbreakbench" in sources
        assert "strongreject" in sources
        assert "xstest" in sources

    def test_cli_help(self):
        import subprocess
        import sys

        result = subprocess.run(
            [sys.executable, "-m", "app.fabrics.threat.benchmark", "--help"],
            capture_output=True,
            text=True,
            cwd=Path(__file__).resolve().parent.parent,
        )
        assert result.returncode == 0
        assert "Threat DNA v3 Benchmark" in result.stdout
