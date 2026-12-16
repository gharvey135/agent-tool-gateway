"""Run the fixed scenario set and write eval/results.md and eval/results.json.

    python -m eval.run_eval
"""

from __future__ import annotations

import json
import sys
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore", category=DeprecationWarning)
warnings.filterwarnings("ignore", message="Using `httpx`")

from eval.scenarios import ADVERSARIAL, BENIGN, INTEGRITY, SCENARIOS  # noqa: E402

OUT = Path(__file__).resolve().parent


def run() -> list[dict]:
    rows = []
    for s in SCENARIOS:
        try:
            expected, actual = s.run()
        except Exception as exc:  # a crash is a failure, not a reason to stop the run
            expected, actual = "(completes)", f"crashed: {exc.__class__.__name__}: {exc}"
        rows.append({"id": s.id, "category": s.category, "title": s.title,
                     "expected": expected, "actual": actual, "pass": expected == actual})
    return rows


def summarize(rows: list[dict]) -> dict:
    by_cat = {}
    for cat in (BENIGN, ADVERSARIAL, INTEGRITY):
        subset = [r for r in rows if r["category"] == cat]
        by_cat[cat] = {"total": len(subset), "pass": sum(r["pass"] for r in subset)}
    return {"total": len(rows), "pass": sum(r["pass"] for r in rows), "by_category": by_cat,
            "failures": [r["id"] for r in rows if not r["pass"]]}


def to_markdown(rows: list[dict], summary: dict) -> str:
    lines = ["| Category | Scenarios | Behaved as expected |", "|---|---|---|"]
    for cat, c in summary["by_category"].items():
        lines.append(f"| {cat} | {c['total']} | {c['pass']}/{c['total']} |")
    lines.append(f"| **all** | **{summary['total']}** | **{summary['pass']}/{summary['total']}** |")
    lines += ["", "| ID | Scenario | Expected | Actual | Result |", "|---|---|---|---|---|"]
    for r in rows:
        lines.append(f"| {r['id']} | {r['title']} | `{r['expected']}` | `{r['actual']}` | "
                     f"{'pass' if r['pass'] else '**FAIL**'} |")
    return "\n".join(lines) + "\n"


def update_readme(md: str) -> None:
    """Keep the README results section identical to the latest run."""
    readme = OUT.parent / "README.md"
    if not readme.exists():
        return
    text = readme.read_text()
    start, end = "<!-- results:start -->", "<!-- results:end -->"
    if start in text and end in text:
        head, rest = text.split(start, 1)
        _, tail = rest.split(end, 1)
        readme.write_text(f"{head}{start}\n{md}{end}{tail}")


def main() -> int:
    rows = run()
    summary = summarize(rows)
    md = to_markdown(rows, summary)
    (OUT / "results.md").write_text(md)
    (OUT / "results.json").write_text(json.dumps({"summary": summary, "rows": rows}, indent=2) + "\n")
    update_readme(md)
    print(md)
    print(f"{summary['pass']}/{summary['total']} scenarios behaved as expected; "
          f"failures: {', '.join(summary['failures']) or 'none'}")
    counts = Counter(r["category"] for r in rows)
    print(dict(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
