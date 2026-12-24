# Benchmark

```
uv sync --group bench
uv run python benchmark/run.py            # everything; downloads CodeQL's test data once
uv run python benchmark/run.py --offline  # own corpus only
```

- `corpus/` and `labels.json`: 55 small repositories written for this project, labelled
  "can an outsider reach something valuable?" before the tools were run on them. Names
  starting with `hard-` were written expecting forkpath to struggle. **All files here are
  synthetic and deliberately insecure; do not copy them.**
- External data: the GitHub Actions query tests of [github/codeql](https://github.com/github/codeql)
  (MIT), fetched at a pinned commit and not redistributed here. Labels come from its
  `.expected` files.
- Method, results and limits: [docs/BENCHMARK.md](../docs/BENCHMARK.md).
