"""
Dataset Adaptation Script — OULAD to Malaysia-Style Dataset
Per Dataset_Adaptation_Spec.md. Raw OULAD CSVs are read-only inputs; never modified.
Re-runnable: run this script any time to regenerate the cleaned output CSV.
"""
import pandas as pd
import numpy as np
import math

def round_half_up(x):
    """Section 4: 'All marks are rounded (half-up to an integer)' — Python's round() uses
    banker's rounding, so we implement true half-up explicitly."""
    return math.floor(x + 0.5)

RAW_DIR = "../data/raw"  # change to your local raw CSV folder path when running elsewhere

# ---------- 1. Load raw OULAD files ----------
student_info = pd.read_csv(f"{RAW_DIR}/studentInfo.csv")
assessments = pd.read_csv(f"{RAW_DIR}/assessments.csv")
student_assess = pd.read_csv(f"{RAW_DIR}/studentAssessment.csv")

# ---------- 2. Course code mapping (Section 9) ----------
COURSE_MAP = {
    ("AAA","2013J"): ("BCS1513","Programming Fundamentals",1,3,"201310"),
    ("AAA","2014J"): ("BCS1523","Discrete Mathematics",1,3,"201410"),
    ("BBB","2013B"): ("BCS1534","Computer Organisation",1,4,"201302"),
    ("BBB","2013J"): ("BCS1543","Introduction to Databases",1,3,"201310"),
    ("BBB","2014B"): ("BCS1553","Digital Logic Design",1,3,"201402"),
    ("BBB","2014J"): ("BCS1563","Mathematics for Computing",1,3,"201410"),
    ("CCC","2014B"): ("BCS2513","Data Structures and Algorithms",2,3,"201402"),
    ("CCC","2014J"): ("BCS2524","Operating Systems",2,4,"201410"),
    ("DDD","2013B"): ("BCS2533","Database Systems",2,3,"201302"),
    ("DDD","2013J"): ("BCS2543","Human-Computer Interaction",2,3,"201310"),
    ("DDD","2014B"): ("BCS2553","Software Requirements Engineering",2,3,"201402"),
    ("DDD","2014J"): ("BCS2564","Web Application Development",2,4,"201410"),
    ("EEE","2013J"): ("BCS2573","Probability and Statistics",2,3,"201310"),
    ("EEE","2014B"): ("BCS2583","Mobile Application Development",2,3,"201402"),
    ("EEE","2014J"): ("BCS2593","Information Security Fundamentals",2,3,"201410"),
    ("FFF","2013B"): ("BCS3513","Artificial Intelligence",3,3,"201302"),
    ("FFF","2013J"): ("BCS3524","Cloud Computing",3,4,"201310"),
    ("FFF","2014B"): ("BCS3533","Distributed Systems",3,3,"201402"),
    ("FFF","2014J"): ("BCS3543","Applied Cryptography",3,3,"201410"),
    ("GGG","2013J"): ("BCS3553","Data Mining",3,3,"201310"),
    ("GGG","2014B"): ("BCS3563","Parallel Computing",3,3,"201402"),
    ("GGG","2014J"): ("BCS3573","Compiler Design",3,3,"201410"),
}
INTAKE_MAP = {"2013B":"201302","2013J":"201310","2014B":"201402","2014J":"201410"}

courses_df = pd.DataFrame(
    [{"course_code":v[0],"course_name":v[1],"level":v[2],"credits":v[3],"intake":v[4],
      "code_module":k[0],"code_presentation":k[1]} for k,v in COURSE_MAP.items()]
)

# ---------- 3. Matric ID mapping (Section 7) ----------
# yyyymm-nnnnnn: yyyymm = earliest registration intake, nnnnnn = sequential number in id_student order
earliest = (student_info.assign(intake=student_info["code_presentation"].map(INTAKE_MAP))
            .groupby("id_student")["intake"].min().reset_index())
earliest = earliest.sort_values("id_student").reset_index(drop=True)
earliest["seq"] = earliest.index + 1
earliest["matric_id"] = earliest["intake"] + "-" + earliest["seq"].astype(str).str.zfill(6)
id_to_matric = dict(zip(earliest["id_student"], earliest["matric_id"]))

# ---------- 4. Merge assessment scores with assessment metadata ----------
merged = student_assess.merge(assessments, on="id_assessment", how="left")

def compute_grade_for_group(module, presentation, group_scores):
    """group_scores: one student's submitted scores for this module_presentation.
    CA is weighted over ALL CA items of the module_presentation; unsubmitted items count as 0."""
    meta = assessments[(assessments.code_module == module) &
                       (assessments.code_presentation == presentation)]
    scores = group_scores.drop_duplicates("id_assessment").set_index("id_assessment")["score"]

    if module in ("CCC", "DDD"):
        fa_id = None
        ex = scores.reindex(meta[meta.assessment_type == "Exam"]["id_assessment"]).dropna()
        fa = ex.mean() if len(ex) else None
    else:
        tma = meta[meta.assessment_type == "TMA"]
        if len(tma) == 0:
            fa_id, fa = None, None
        else:
            fa_id = tma.loc[tma["date"].idxmax(), "id_assessment"]
            fa = scores.get(fa_id)

    # CA = every TMA/CMA except the FA item; unsubmitted items count as 0
    ca_meta = meta[meta.assessment_type.isin(["TMA", "CMA"]) & (meta.id_assessment != fa_id)].copy()
    if len(ca_meta) == 0:
        ca = 0.0
    else:
        ca_meta["score"] = ca_meta["id_assessment"].map(scores).fillna(0)
        if ca_meta["weight"].sum() == 0:          # GGG: plain average
            ca = ca_meta["score"].mean()
        else:
            ca = (ca_meta["score"] * ca_meta["weight"]).sum() / ca_meta["weight"].sum()
    fa = None if fa is None or pd.isna(fa) else fa
    return round_half_up(ca), fa

def grade_from_mark(mark):
    table = [(90,"A+"),(80,"A"),(75,"A-"),(70,"B+"),(65,"B"),(60,"B-"),
             (55,"C+"),(50,"C"),(45,"C-"),(40,"D"),(0,"F")]
    for threshold, letter in table:
        if mark >= threshold:
            return letter
    return "F"

# ---------- 5. Compute grade per student-module (Section 3-6) ----------
results = []
grouped = merged.groupby(["id_student","code_module","code_presentation"])
for (sid, module, pres), grp in grouped:
    fr_row = student_info[(student_info.id_student==sid)&(student_info.code_module==module)&(student_info.code_presentation==pres)]
    if len(fr_row) == 0:
        continue
    final_result = fr_row.iloc[0]["final_result"]
    course_code = COURSE_MAP[(module,pres)][0]
    matric = id_to_matric[sid]

    if final_result == "Withdrawn":
        results.append({"student_id":matric,"course_id":course_code,"mark":None,"grade":"W"})
        continue

    ca, fa = compute_grade_for_group(module, pres, grp)
    if ca < 50:
        mark = round_half_up(0.6*ca)
        grade = "F"
    elif fa is None:
        mark = round_half_up(0.6*ca)
        grade = "F"
    else:
        mark = round_half_up(0.6*ca + 0.4*fa)
        grade = grade_from_mark(mark)
    results.append({"student_id":matric,"course_id":course_code,"mark":mark,"grade":grade})

# ---------- 6. Also add students with NO assessment rows at all but present in studentInfo (e.g. all-Withdrawn or all-missing) ----------
all_pairs = student_info[["id_student","code_module","code_presentation","final_result"]].drop_duplicates()
existing_keys = set((id_to_matric[row.id_student], COURSE_MAP[(row.code_module,row.code_presentation)][0]) for row in all_pairs.itertuples())
produced_keys = set((r["student_id"], r["course_id"]) for r in results)
missing_keys = existing_keys - produced_keys
for row in all_pairs.itertuples():
    matric = id_to_matric[row.id_student]
    course_code = COURSE_MAP[(row.code_module, row.code_presentation)][0]
    if (matric, course_code) in missing_keys:
        if row.final_result == "Withdrawn":
            results.append({"student_id":matric,"course_id":course_code,"mark":None,"grade":"W"})
        else:
            # no assessment data at all -> FA missing, CA=0
            results.append({"student_id":matric,"course_id":course_code,"mark":0,"grade":"F"})
        missing_keys.discard((matric, course_code))

out = pd.DataFrame(results).drop_duplicates(subset=["student_id","course_id"])
print("Total records:", len(out))
print(out["grade"].value_counts())
out.to_csv("../data/securegrade_grades_seed.csv", index=False)
