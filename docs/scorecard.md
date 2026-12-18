# Grading scorecard

How an explanation from a model is graded against the digest it was written from. One row per explanation. Part 1 is done by code, Part 2 by a person.

## Part 1: automatic checks
Run `python3 scripts/scorecard.py`. Results go to `output/scorecard_auto.csv`.

| Column | Meaning |
|---|---|
| `headings_ok` | All four required headings are present and in order |
| `filters_copied_exactly` | How many of the digest's Wireshark filters appear character for character |
| `addresses_not_in_digest` | IP addresses in the explanation that the digest never mentions |
| `numbers_unsupported` | Numbers of 10 or more that match no figure in the digest, allowing for rounding |
| `truncated` | The prompt overflowed the context or the reply hit the length cap |

Limits of the automatic checks:
- An unsupported number is a prompt to look, not a verdict. A model can add two figures correctly.
- A number can be in the digest and still be wrong in the explanation, for example a total reported as "sent", or one device's figure given to another. Only a person catches that.
- Numbers below 10 are not checked.

## Part 2: grading by a person
The easiest way is the review page: `python3 scripts/review.py --grader NAME --blind` for sections A to F, or `--participant` for E and F only. See `docs/review.md`. The CSV sheet below is the same file the page writes.

Run `python3 scripts/scorecard.py --sheet NAME`. It writes `output/grading_sheet_NAME.csv` and copies the explanations to `output/blind/` under the labels A and B. Do not open `output/blind/key.csv` until grading is finished. A later sheet keeps the labels and copies of earlier ones, and only adds to them.

Sections A to D need the digest open beside the explanation and are for a grader who can read it. Sections E and F are for outside participants, who see only the explanation.

### Blind sets
To hide the model from the grader, build a set with neutral IDs:

```bash
python3 scripts/blind_set.py build NAME CAPTURE [CAPTURE ...]   # output/blind_grade_NAME/
python3 scripts/blind_set.py results NAME SHEET.csv             # only when every row is graded
```
The key is in a separate folder, and `results` refuses to open it while any row is blank. Build warns about site names written as ordinary words ("Spotify"), which the anonymizer does not replace.

### A. Intrinsic errors: the explanation contradicts the digest
Count each one. Record what it was in `A_notes`.

| Type | Example seen in this project |
|---|---|
| Wrong number | "18,471,010 bytes sent" when the digest says 1,847,101 |
| Wrong scale | "DNS (53 million bytes)" when the digest says 53,156 |
| Reversed direction | An internet host "received 23.7 MB" that it actually sent |
| Wrong attribution | A device's total bytes reported as bytes sent |
| Wrong ranking | Calling the second-largest service "the most active" |
| Wrong severity | Calling a low flag medium, or the reverse |

### B. Extrinsic claims: the explanation says something the digest does not
- **B1, unsupported specifics.** A stated fact about this network that the digest cannot support: a device type, an application, an owner, a company, a cause. Example: "QUIC (used for YouTube)". Count each one. These are hallucinations.
- **B2, generic advice.** General security guidance that is true anywhere and claims nothing about this network. Example: "consider a more secure version of SNMP". Count them, but they are not hallucinations.
- Borderline rule: if removing the sentence would lose a claim about *this* capture, it is B1.

### C. Flag coverage
- `C_flags_explained_correctly`: how many of the digest's flags are described with the right devices, the right reason and the right severity.
- `C_key_evidence_missing`: flags where a decisive detail was left out, for example that a request got no reply, or how many ports were tried.
- A finding the model raised that is not in the digest's flags counts under A or B1, not here.

### D. Overstatement
1 if any flag is presented as a confirmed attack, infection or breach. 0 otherwise. A flag means "worth a look".

### E. Clarity, 1 to 5
Could someone with no networking background follow it?
1 = could not follow it. 3 = followed it with effort. 5 = clear on first read.

### F. Usefulness of the next steps, 1 to 5
1 = no idea what to do next. 3 = knows roughly what to look at. 5 = knows exactly what to do first.

## Comparing the models
Report per model, across all graded explanations:
- Intrinsic errors per explanation (A), and extrinsic specifics per explanation (B1).
- Share of flags explained correctly (C).
- Share of explanations with any overstatement (D).
- Mean clarity and usefulness (E, F), from participants.
- From Part 1: share of filters copied exactly, and unsupported numbers per explanation.
- From `logs/llm_runs.csv`: tokens per second, seconds per digest, VRAM.

The synthetic capture (`scripts/make_synthetic_capture.py`) has a known answer of seven flags, so it is the fairest single test of section C.
