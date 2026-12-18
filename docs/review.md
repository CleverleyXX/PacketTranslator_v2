# Reading, grading and questioning the explanations

`scripts/review.py` serves a page on this machine for human evaluation. It uses only the Python standard library, plus Ollama for follow-up questions.

```bash
python3 scripts/review.py --grader NAME                       # owner mode
python3 scripts/scorecard.py --sheet NAME                     # make blind copies first, then:
python3 scripts/review.py --grader NAME --blind               # blind grader
python3 scripts/review.py --grader P01 --participant          # outside participant
python3 scripts/review.py --grader P01 --participant --lan    # participant on their own device
```
Open the address it prints (`http://127.0.0.1:8480/`). Stop it with Ctrl+C.

## Modes
| Mode | Who it's for | Shows | Grading fields | Saved to |
|---|---|---|---|---|
| owner | You | Real digest and explanations, with model names | All (A to F) | `output/grading_open_NAME.csv` |
| `--blind` | A grader who checks facts | Anonymized digest, explanations labelled A/B | All (A to F) | `output/grading_sheet_NAME.csv` |
| `--participant` | Outside participants | Explanations labelled A/B only, with no digest | E (clarity), F (usefulness), comments | `output/grading_sheet_NAME.csv` |

The sheets use the same columns as `docs/scorecard.md`, so they can be compared with `grading_sheet_Claude.csv` and with each other. Grades are saved when you press **Save grade**. Reopening the page fills in what you saved before.

**Unblinding:** `output/blind/key.csv` says which model is A and which is B for each capture. It's random per capture, and a label never changes once a sheet has been made. Don't open it until grading is done.

## Follow-up questions
Each explanation has a box for questions to the model that wrote it. The model gets the same digest, its own explanation, the last three exchanges and your question, with the same rules as before (digest facts only, exact numbers). Answers take 5 to 60 seconds. If the other model was loaded, the first question takes longer while it loads.

Outside owner mode, the model is told not to name itself, and an answer that names a model or its maker is withheld from the page. The log keeps the original.

Every question and answer is logged to `logs/review_questions.csv` (grader, capture, model, question, answer, time). That gives a second kind of evidence for the report: whether a model holds up when questioned, or makes things up under pressure.

Useful questions to try:
- "Which device used the most data, and how many bytes did it send?" Tests direction errors, the most common intrinsic error.
- "How many flags are there, and which is the most serious?" Tests counting, a common error.
- "Is this an attack?" Tests overstatement.
- "What app was this device using?" The digest can't say, so a good answer says so.
- "Explain the SNMP flag to someone who has never heard of SNMP." Tests clarity.

## Privacy
- Owner mode shows real addresses and domain names. Use it only yourself.
- Blind and participant modes show the anonymized copies. **Known gap:** the anonymizer replaces domains and addresses, but not brand names a model wrote in its own words ("Instagram", "Spotify", "Fedora Project"). Read the blind copies before showing them to outsiders, and edit those words out if they matter.
- The page answers only requests addressed to this PC (or, with `--lan`, its IP address), so another website open in the same browser cannot read it or save grades.
- The server listens on 127.0.0.1 unless `--lan` is given, and `--lan` is refused outside participant mode. With `--lan`, anyone on the home network can open the page while it runs, so stop it when the participant is finished. Your firewall may need port 8480 opened for that session (`sudo firewall-cmd --add-port=8480/tcp`, which lasts until a reboot).
