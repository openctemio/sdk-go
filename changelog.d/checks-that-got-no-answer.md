### Added: a job's run log can say which checks got no answer

- `runlog.Recorder.AddChecksNotRun` records the checks a tool sent but got no answer to, by host. The run log carries them as `checks_not_run` (at most 2,000 pairs) and `checks_not_run_total`. An empty list means every check got an answer; no list means the tool does not say, as before. A receiver that does not know the members ignores them.
