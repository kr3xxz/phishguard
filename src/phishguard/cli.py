"""Command-line interface: ``phishguard check | batch | web | data | train | evaluate``.

Exit codes: 0 = done, 1 = the input could not be analysed, 2 = the model is missing or corrupt.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

from phishguard import __version__, config

EXIT_OK = 0
EXIT_INVALID_INPUT = 1
EXIT_MODEL_ERROR = 2

BATCH_COLUMNS = ["url", "label", "probability", "risk_level", "reasons", "error"]
DISCLAIMER = "Analysis of the URL text only; the link was not visited."
# Largest CSV field accepted by `batch`; anything longer than MAX_URL_LENGTH is reported as an error row anyway.
_CSV_FIELD_LIMIT = 10_000_000


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser with one sub-command per task."""
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="Phishing URL detector. Analyses the URL text only; the link is never visited.",
        epilog="Exit codes: 0 done, 1 input could not be analysed, 2 model missing or corrupt.",
    )
    parser.add_argument("--version", action="version", version=f"phishguard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="command")

    check = sub.add_parser("check", help="classify one URL")
    check.add_argument("url", help="the URL to analyse (it is never opened)")
    check.add_argument("--json", action="store_true", help="print the result as JSON")

    batch = sub.add_parser("batch", help="classify every URL in a CSV file")
    batch.add_argument("input_csv", help="input CSV with a 'url' column")
    batch.add_argument("output_csv", help="output CSV to write")
    batch.add_argument("--chunk-size", type=int, default=2000, help="rows analysed at a time (default 2000)")

    web = sub.add_parser("web", help=f"start the local web page on http://{config.WEB_HOST}:{config.WEB_PORT}")
    web.add_argument("--port", type=int, default=config.WEB_PORT, help=f"port on {config.WEB_HOST} (default {config.WEB_PORT})")

    sub.add_parser("data", help="download, verify, clean, audit and split the datasets")
    sub.add_parser("train", help="rebuild the model from the downloaded data")
    evaluate = sub.add_parser("evaluate", help="evaluate the saved model and write the reports")
    evaluate.add_argument(
        "--what",
        choices=("all", "baselines", "model", "validation", "limit", "release"),
        default="all",
        help=(
            "baselines = compare B0-B4 on validation; model = evaluation of the saved model on the test split; "
            "validation = analysis of the saved model on the validation split; limit = the table behind the "
            "long-tail limit (validation data only); release = the v1.7 scorecard (set G of v1.7 against release 1.6, "
            "the test split, older phishing, validation, the fixed sets, target table); "
            "all = baselines + model + limit + release (default)"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point. Returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    # Never crash on a console that cannot display a character (URLs may contain any Unicode).
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    if args.command is None:
        parser.print_help()
        return EXIT_OK

    from phishguard.model import ModelIntegrityError, ModelNotFoundError

    commands = {
        "check": _run_check,
        "batch": _run_batch,
        "web": _run_web,
        "data": _run_data,
        "train": _run_train,
        "evaluate": _run_evaluate,
    }
    try:
        return commands[args.command](args)
    except (ModelNotFoundError, ModelIntegrityError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return EXIT_MODEL_ERROR


# --------------------------------------------------------------------------------------------------
# check
# --------------------------------------------------------------------------------------------------


def format_result(result) -> str:
    """Human-readable report for one analysed URL (``result.error`` must be empty)."""
    verdict = "PHISHING" if result.label == "phishing" else "LEGITIMATE"
    lines = [
        f"URL:          {result.url}",
        f"Verdict:      {verdict} ({result.risk_level} risk)",
        f"Probability:  {100 * result.probability:.1f}% phishing",
        *([f"Note:         {result.note}"] if result.note else []),
        "Reasons:",
    ]
    lines += [f"  [{'+' if reason['direction'] == 'increases' else '-'}] {reason['text']}" for reason in result.reasons]
    lines += [
        "  ([+] raises the risk, [-] lowers it)",
        f"Model {result.model_version}. {DISCLAIMER}",
    ]
    return "\n".join(lines)


def _run_check(args: argparse.Namespace) -> int:
    from phishguard.predict import predict

    result = predict(args.url)
    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=True))
        return EXIT_INVALID_INPUT if result.error else EXIT_OK
    if result.error:
        print(f"Error: {result.error}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    print(format_result(result))
    return EXIT_OK


# --------------------------------------------------------------------------------------------------
# batch
# --------------------------------------------------------------------------------------------------


def _chunks(rows: Iterable[dict], size: int) -> Iterator[list[dict]]:
    chunk: list[dict] = []
    for row in rows:
        chunk.append(row)
        if len(chunk) >= size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def _batch_row(result) -> dict:
    reasons = " | ".join(
        f"{'+' if reason['direction'] == 'increases' else '-'} {reason['text']}" for reason in result.reasons
    )
    return {
        "url": result.url,
        "label": result.label or "",
        "probability": "" if result.probability is None else f"{result.probability:.6f}",
        "risk_level": result.risk_level or "",
        "reasons": reasons,
        "error": result.error or "",
    }


def _run_batch(args: argparse.Namespace) -> int:
    """Classify the ``url`` column of a CSV file, a chunk at a time; bad rows get an ``error`` value."""
    from phishguard.predict import get_model, predict_many

    source, target = Path(args.input_csv), Path(args.output_csv)
    if not source.is_file():
        print(f"Error: input file not found: {source}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    csv.field_size_limit(_CSV_FIELD_LIMIT)
    with open(source, encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "url" not in reader.fieldnames:
            print(f"Error: {source.name} needs a header row with a column named 'url'", file=sys.stderr)
            return EXIT_INVALID_INPUT
        get_model()  # fail with exit code 2 before any output is written
        counts: Counter[str] = Counter()
        done, started = 0, time.perf_counter()
        try:
            with open(target, "w", encoding="utf-8", newline="") as out:
                writer = csv.DictWriter(out, fieldnames=BATCH_COLUMNS)
                writer.writeheader()
                for chunk in _chunks(reader, max(args.chunk_size, 1)):
                    for result in predict_many([row.get("url") or "" for row in chunk]):
                        writer.writerow(_batch_row(result))
                        counts["error" if result.error else result.label] += 1
                    done += len(chunk)
                    rate = done / max(time.perf_counter() - started, 1e-9)
                    print(f"processed {done:,} URLs ({rate:,.0f} per second)", file=sys.stderr)
        except csv.Error as error:
            print(f"Error: {source.name} is not a readable CSV file after row {done + 1}: {error}", file=sys.stderr)
            return EXIT_INVALID_INPUT
    print(
        f"done: {counts['phishing']:,} phishing, {counts['legitimate']:,} legitimate, {counts['error']:,} could not be "
        f"analysed; results in {target}",
        file=sys.stderr,
    )
    return EXIT_OK


# --------------------------------------------------------------------------------------------------
# web, data, train, evaluate
# --------------------------------------------------------------------------------------------------


def _run_web(args: argparse.Namespace) -> int:
    """Start the local web page (127.0.0.1 only)."""
    from phishguard.predict import get_model
    from phishguard.web.app import run_server

    get_model()  # a missing or corrupt model stops here with exit code 2
    print(f"PhishGuard is running on http://{config.WEB_HOST}:{args.port} (press Ctrl+C to stop)")
    run_server(port=args.port)
    return EXIT_OK


def _run_data(args: argparse.Namespace) -> int:
    """Download, verify, clean, audit and split the datasets; build the hold-outs and the additions."""
    from phishguard import additions, additions_v15, data, holdout, holdout_december, holdout_v14, holdout_v15, holdout_v16, holdout_v17, known_names, longtail, months

    summary = data.prepare()
    for name, part in summary["splits"].items():
        print(f"[data] {name}: {part['rows']:,} rows, {100 * part['phishing_share']:.2f}% phishing, {part['distinct_domains']:,} domains")
    # The order is part of the rules: the additions of v1.1 avoid the domains of the v1.1 hold-out,
    # the hold-out of v1.2 avoids the domains of those additions (they are training data), and the
    # long-tail additions of v1.2 avoid both hold-outs. The hold-out of v1.3 avoids every table that
    # existed before it.
    derived = {"holdout": holdout.prepare_holdout()}
    derived["train_additions"] = additions.prepare_additions()
    derived["holdout_v12"] = holdout.prepare_holdout_v12()
    derived["train_additions_v12"] = longtail.prepare_additions_v12()
    derived["holdout_v13"] = holdout.prepare_holdout_v13()
    # v1.4: each of its three tables avoids every table before it
    derived["holdout_v14"] = holdout_v14.prepare_holdout_v14(expected_sha256=config.HOLDOUT_V14_SHA256)
    derived["holdout_v14_december"] = holdout_december.prepare_holdout_december()
    derived["longtail_august"] = months.prepare_longtail_august()
    # v1.5: three evaluation sets that avoid every table before them, then training additions that avoid the sets
    derived["holdout_v15"] = holdout_v15.prepare_holdout_v15()
    derived["train_additions_v15"] = additions_v15.prepare_additions_v15()
    # v1.6: three more evaluation sets; the training additions that were built after them were dropped (D-139)
    derived["holdout_v16"] = holdout_v16.prepare_holdout_v16()
    # v1.7: set G avoids every table and set before it
    derived["holdout_v17"] = holdout_v17.prepare_holdout_v17()
    # v1.8: the names under the distrusted endings that the phishing lists of the build name (candidate 1 of the brief)
    derived["listed_names_v18"] = known_names.prepare_listed_names()
    data.write_sources_md([data.DownloadRecord(**record) for record in summary["sources"]], derived=derived)
    return EXIT_OK


def _run_train(args: argparse.Namespace) -> int:
    """Tune, fit, calibrate and save the final model (builds the data first when a table is missing)."""
    from phishguard import model, predict

    missing = model.missing_training_tables()
    if missing:
        print(f"[train] {', '.join(missing)} not found, running `phishguard data` first")
        _run_data(args)
    model.train_and_save()
    predict.clear_model_cache()
    return EXIT_OK


def _run_evaluate(args: argparse.Namespace) -> int:
    """Baseline comparison on validation, evaluation of the saved model, the table of the long-tail
    limit and the release scorecard."""
    from phishguard import evaluate, scorecard_v17

    if args.what in ("all", "baselines"):
        evaluate.run_baselines()
    if args.what == "validation":
        evaluate.evaluate_model("validation")
    if args.what in ("all", "model"):
        evaluate.evaluate_model("test")
    if args.what in ("all", "limit"):
        scorecard_v17.write_limit_options()  # validation data only
    if args.what in ("all", "release"):
        scorecard_v17.run_release()  # scores set G of v1.7: run it for the final model only
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
