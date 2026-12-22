"""
Grade computation for the live Create/Edit form (per the project's grade form rules),
mirroring scripts/adapt_dataset.py: CA is rounded half-up before the 50% check, FA is used
as entered, and the total is rounded half-up. Seeded rows are never recomputed.
Uses Decimal so e.g. 0.6 * 67.5 isn't subject to binary floating-point error.
"""
from decimal import ROUND_HALF_UP, Decimal

CA_WEIGHT = Decimal("0.6")
FA_WEIGHT = Decimal("0.4")
CA_BAR = 50

# Spec §6: (minimum mark, grade, grade point)
GRADE_TABLE = [
    (90, "A+", "4.00"), (80, "A", "3.84"), (75, "A-", "3.67"), (70, "B+", "3.33"),
    (65, "B", "3.00"), (60, "B-", "2.67"), (55, "C+", "2.33"), (50, "C", "2.00"),
    (45, "C-", "1.50"), (40, "D", "1.00"), (0, "F", "0.00"),
]
GRADE_POINTS = {grade: point for _, grade, point in GRADE_TABLE}


def round_half_up(value):
    return int(Decimal(value).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def grade_from_mark(mark):
    for minimum, grade, _ in GRADE_TABLE:
        if mark >= minimum:
            return grade
    return "F"


def compute_grade(ca, fa, withdrawn):
    """ca/fa: Decimal in 0-100 (fa may be None). Returns {"mark": int|None, "grade": str}."""
    if withdrawn:
        return {"mark": None, "grade": "W"}
    ca = round_half_up(ca)
    if ca < CA_BAR or fa is None:
        return {"mark": round_half_up(CA_WEIGHT * ca), "grade": "F"}
    mark = round_half_up(CA_WEIGHT * ca + FA_WEIGHT * fa)
    return {"mark": mark, "grade": grade_from_mark(mark)}


def describe(grade):
    """Derived after decryption, never stored: grade point and result label."""
    if grade == "W":
        return {"grade_point": None, "result": "Withdrawn"}
    return {"grade_point": GRADE_POINTS.get(grade),
            "result": "Fail" if grade == "F" else "Pass"}
