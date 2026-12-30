### Added: a job's run log can say which checks got no answer or could not be sent

- `runlog.Recorder.AddChecksNotRun` records the checks a tool sent but got no answer to, by host, and the checks it could not send at all (no hosts). The run log carries them as `checks_not_run` (at most 2,000 entries) and `checks_not_run_total`. An empty list means every check got an answer; no list means the tool does not say, as before. A receiver that does not know the members ignores them.
- `tool.CodeNotSent` (`not_sent`) says that a finding could not be re-checked because the sensor cannot send the check.
- A page with which the task's forwarder itself answers an `http://` request (403, 502, 503) carries `X-Openctem-Egress: refused` or `failed` (`egress.AnswerHeader`), so a tool can tell it from the target's answer.
- The forwarder remembers which requests of the task it refused or could not deliver, by host, port and a keyed hash of the path and of the query (never these themselves, a header or a body; the key is random for each task), and which redirects led there. A tool's wrapper asks it at the end of a run with `egress.AskNoAnswer`. The list is bounded; a host with more is named with a count.
- New coverage-gap reason `checks_unanswered` (`adapt.GapChecksUnanswered`): more checks got no answer from a host than the run log lists.
