"""Add up the budget column: python total.py gifts.csv"""
import csv
import sys

with open(sys.argv[1], newline="", encoding="utf-8") as fh:
    rows = list(csv.DictReader(fh))
left = [r for r in rows if r["bought"].strip().lower() != "yes"]
print(f"Total budget: {sum(float(r['budget']) for r in rows):.2f}")
print(f"Still to buy: {len(left)} ({sum(float(r['budget']) for r in left):.2f})")
