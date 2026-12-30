### Added: a job's run log can say which checks got no answer or could not be sent

- `runlog.Recorder.AddChecksNotRun` records the checks a tool sent but got no answer to, by host, and the checks it could not send at all (no hosts). The run log carries them as `checks_not_run` (at most 2,000 entries) and `checks_not_run_total`. An empty list means every check got an answer; no list means the tool does not say, as before. A receiver that does not know the members ignores them.
- `tool.CodeNotSent` (`not_sent`) says that a finding could not be re-checked because the sensor cannot send the check.
- A page with which the task's forwarder itself answers an `http://` request (403, 502, 503) carries `X-Openctem-Egress: refused` or `failed` (`egress.AnswerHeader`), so a tool can tell it from the target's answer.
- The forwarder remembers which hosts and ports never answered an `http://` request of the task, also those the task may not reach. A tool's wrapper asks it at the end of a run with `egress.AskNoAnswer`.
