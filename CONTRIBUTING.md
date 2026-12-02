# Contributing

Keep changes focused on the reader and include a test that would fail before the change. Use synthetic schemas for test cases; do not add real tool arguments, protocol transcripts, or inputs that identify a target. Run both `python -B -m a1_reader.reproduce --profile smoke` and the packaging tests described in the README. Changes to the release selection or expected outcomes require review distinct from a formatting or documentation change.

Contributions are not being accepted through a public repository during candidate review.
