# WHP-Bench: Executable Agent Continuity Benchmark (v4.6)

Reproducible 17-scenario adversarial benchmark testing **unguarded agent pipelines** vs. **WHP Standing Mark guarded pipelines** across all ten Continuity of Identity invariants ($\mathcal{J}_1$–$\mathcal{J}_{10}$).

## Run
```bash
python3 benchmark/whp_bench.py
```

Outputs a summary scorecard and writes `benchmark/benchmark_report.json` with per-scenario results and 200-run offline Ed25519 verification latency.
