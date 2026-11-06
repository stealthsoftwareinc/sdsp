#!/usr/bin/env python3
"""Replace a pair of join-key columns with a single 64-bit hash column.

The two key columns (default: ``county`` and ``state``) are collapsed into one
column whose value is the low 64 bits of ``SHA-256(col1 \\x1f col2)``, written as
an unsigned 64-bit integer. SHA-256 is deterministic across runs and across
files (unlike Python's salted built-in ``hash``), so the same (county, state)
pair yields the same integer everywhere and the datasets stay joinable on it.

The hash column is always written as the first column; both key columns are
removed from their original positions. Any columns named with ``--drop`` are
also removed.

Examples:
    python hash_key.py data/model_data_debt.csv    -o data/debt_hashed.csv
    python hash_key.py data/model_data_mdclone.csv -o data/mdclone_hashed.csv \\
        --drop Internalpatientid IndexMonth_t0
"""

import argparse
import csv
import hashlib

SEP = "\x1f"  # ASCII unit separator: avoids ("ab","c") vs ("a","bc") collisions


def hash64(*parts):
    """Low 64 bits of SHA-256 over the separator-joined parts, as an unsigned int."""
    digest = hashlib.sha256(SEP.join(parts).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="input CSV path")
    ap.add_argument("-o", "--output", required=True, help="output CSV path")
    ap.add_argument("--key-cols", nargs=2, metavar=("COL1", "COL2"),
                    default=["county", "state"],
                    help="the two columns to hash together (default: county state)")
    ap.add_argument("--key-name", default="key64",
                    help="name of the resulting hash column (default: key64)")
    ap.add_argument("--drop", nargs="*", default=[], metavar="COL",
                    help="additional columns to drop from the output")
    ap.add_argument("--drop-empty", action="store_true",
                    help="drop rows with an empty value in any kept column "
                         "(key columns or surviving payload columns)")
    args = ap.parse_args()

    with open(args.input, newline="") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames
        if fields is None:
            raise SystemExit(f"{args.input}: empty or headerless CSV")
        missing = [c for c in args.key_cols + args.drop if c not in fields]
        if missing:
            raise SystemExit(f"{args.input}: no such column(s): {', '.join(missing)}\n"
                             f"available: {', '.join(fields)}")
        rows = list(reader)

    k1, k2 = args.key_cols
    removed = {k1, k2, *args.drop}
    # hash column is always first; everything else keeps its original order
    out_fields = [args.key_name] + [c for c in fields if c not in removed]
    kept_src = [k1, k2] + out_fields[1:]  # source columns whose value survives

    written = dropped = 0
    with open(args.output, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=out_fields)
        writer.writeheader()
        for row in rows:
            if args.drop_empty and any(row[c] == "" for c in kept_src):
                dropped += 1
                continue
            row[args.key_name] = hash64(row[k1], row[k2])
            writer.writerow({c: row[c] for c in out_fields})
            written += 1

    note = f" ({dropped} dropped for empty cells)" if dropped else ""
    print(f"{args.input} -> {args.output}: {written} rows{note}, "
          f"columns: {', '.join(out_fields)}")


if __name__ == "__main__":
    main()
