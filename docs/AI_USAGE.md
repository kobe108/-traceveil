# AI Usage and Responsibility Statement

## Scope of AI assistance

AI tools were used as development assistants for:

- proposing implementation structure and reviewing edge cases;
- drafting MoonBit code, tests, CI workflows, and documentation;
- suggesting command ergonomics, report formats, and acceptance checks;
- helping diagnose local and CI failures.

## Participant-owned decisions

The participant selected the project problem, defined the product scope and
security boundaries, chose the MoonBit implementation direction, reviewed the
generated changes, ran acceptance checks, and decided what to publish.

AI output is treated as reviewable engineering assistance rather than
authoritative proof. Test results, CI logs, release artifacts, and checked-in
files are the evidence used to accept behavior.

## Data handling

No real production HAR, credential, customer record, or private organizational
data is intentionally supplied to an AI service or committed to this
repository. Examples and tests use synthetic values.

## Runtime independence

TraceVeil does not call an AI model at build time or runtime. Its behavior is
deterministic and fully local; network services are not required to audit,
redact, verify, compare, bundle, or generate reports.

## Final responsibility

The participant remains responsible for:

- project goals and prioritization;
- reviewing code and documentation changes;
- validating security claims and limitations;
- checking test and CI evidence before submission;
- ensuring real traces are reviewed and protected before publication.
