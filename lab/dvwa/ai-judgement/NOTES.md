# AI judgement on DVWA (2026-12-22)

How well does the local model (qwen3:8b) tell real findings from false alarms?

- **Cases:** 23 medium/low findings from the saved ZAP scan, at most two per type. 15 real, 8 false, labelled by looking at each page before the model ran (`labels.json`). Three debatable ones were left out.
- **Before:** one full round (`before.jsonl`; it also holds one answer from a second round).
- **After:** three rounds (`after.jsonl`), once header findings were settled in code and the model was shown the text ZAP flagged.

| | ZAP alone | Before | After 1 | After 2 | After 3 |
|---|---|---|---|---|---|
| Real confirmed (of 15) | 15 | 10 | 13 | 13 | 13 |
| Real dismissed | 0 | 3 | 2 | 1 | 1 |
| False alarms dismissed (of 8) | 0 | 6 | 3 | 2 | 0 |
| False alarms confirmed | 8 | 1 | 4 | 4 | 5 |
| Right answers (of 23) | 15 | 16 | 16 | 15 | 13 |
| Confirmed findings that are real | 65% | 91% | 76% | 76% | 72% |
| Minutes | - | 8.4 | 4.8 | 4.6 | 4.6 |

The rest were inconclusive, except one round-3 answer with no usable verdict (case 14).

## What it shows
- Settling header findings in code works: 8 of 8 right in every round, 0.3 s each. The model had 7 of 8.
- Showing the flagged text backfired: all four README findings (example error messages in documentation) were confirmed in all three rounds. Before, all four were dismissed.
- The model drops a trailing dot from a URL (case 14), so it never fetches that page.
- Case 18: the address had changed since the scan. The model dismissed it every time, though another private address is on the page.
- 5 of 23 findings got different answers across the three rounds.

## Limits
- Small: one practice site, one model, and only one round before.
- `CONFIRMED FALSE ALARM` was counted as dismissed.
- DVWA was restarted in between, and `/phpinfo.php` then showed the exact address ZAP had flagged, so case 17 was easier after.
- High-severity findings (XSS, SQL injection) were not part of this.

# Second attempt, with new findings (2026-12-22)

The model was then told to judge where the flagged text comes from (the server, or an author's example), a dropped trailing dot was handled in code, and contradictory answers became inconclusive. Pass mark, set before the run: beat the GitHub version (bbbe3f2) on new findings **and** get more than 16 of the original 23.

New findings: 16 on a small made-up site (`holdout-cases.json`), 8 real and 8 false, written before the change but by the same author.

| | New 16, GitHub version | New 16, changed | Original 23, changed |
|---|---|---|---|
| Right answers, rounds 1 / 2 | 10 / 9 | 12 / 14 | 15 / 14 |
| Real confirmed | 4 / 4 of 8 | 8 / 8 of 8 | 13 / 13 of 15 |
| Real dismissed | 3 / 3 | 0 / 0 | 1 / 0 |
| False alarms confirmed | 2 / 2 of 8 | 2 / 2 of 8 | 4 / 5 of 8 |

**Result: failed.** It passed the first half and missed the second. It misses far fewer real issues, but still takes the README examples for real leaks (7 of 8 answers), even when told not to.

Raw answers: `holdout-old.jsonl`, `holdout-new.jsonl`, `after-2.jsonl`.

# What ships (2026-12-22)

The flagged-text part was removed. Kept: header findings settled in code, the dropped dot put back, contradictory answers inconclusive. Two rounds each.

| | ZAP alone | GitHub version (bbbe3f2) | What ships |
|---|---|---|---|
| Original 23, right answers | 15 | 16 (one round) | 18 / 19 |
| - real confirmed (of 15) | 15 | 10 | 12 / 12 |
| - real dismissed | 0 | 3 | 3 / 2 |
| - false alarms confirmed (of 8) | 8 | 1 | 1 / 0 |
| New 16, right answers | 8 | 10 / 9 | 11 / 11 |
| - real confirmed (of 8) | 8 | 4 / 4 | 5 / 5 |
| - real dismissed | 0 | 3 / 3 | 3 / 3 |
| - false alarms confirmed (of 8) | 8 | 2 / 2 | 2 / 2 |

It meets the pass mark set for the second attempt. The gain is small, and comes mostly from code, not from a better-judging model.

**Known weakness:** the model sees only the first 2,000 characters of a page and calls anything further down a false alarm. That is all three real issues dismissed in the new set. `engage --db` therefore keeps doubted findings, marked to check by hand.

One right answer had a wrong reason: in round 1 the model confirmed `/phpinfo.php` by citing 127.0.0.1, not the private address ZAP had flagged.

Raw answers: `dvwa-final.jsonl`, `holdout-final.jsonl`.

# Cut-off rule (2026-12-22)

When the model saw only the start of a page, "false alarm" now becomes "inconclusive", in code. The model's answers don't change, so these numbers come from passing the saved final answers through the new code, not from a new model run. This replaces the "What ships" table. Two rounds each.

| | Before the rule | With the rule | Narrower rule (not used) |
|---|---|---|---|
| Original 23: real dismissed (of 15) | 3 / 2 | 1 / 0 | 3 / 2 |
| - false alarms dismissed (of 8) | 6 / 7 | 0 / 0 | 2 / 3 |
| - right answers | 18 / 19 | 12 / 12 | 14 / 15 |
| New 16: real dismissed (of 8) | 3 / 3 | 0 / 0 | 0 / 0 |
| - false alarms dismissed (of 8) | 6 / 6 | 3 / 3 | 3 / 3 |
| - right answers | 11 / 11 | 8 / 8 | 8 / 8 |

What it confirms is unchanged: 12 of the 15 real issues in the original 23 with 1 / 0 false alarms, and 5 of 8 in the new 16 with 2 / 2.

**The cost is large:** on normal-sized pages the model can now confirm but hardly ever dismiss, so it sorts findings into "confirmed" and "check by hand". By right answers alone it is below ZAP's 15 of 23. It was kept because wrongly dismissing a real issue is the worse mistake. The narrower rule applied only when the flagged text was in the unseen part.
