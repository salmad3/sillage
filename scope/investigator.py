"""A local investigation has one immutable evidence set and no write tools.

The engine owns revisions and calls Desk under its lock. The inference worker
has no reference to the engine, database, browser or dashboard request.
"""

from collections import deque
from dataclasses import dataclass
import re
import threading
from uuid import uuid4

import alert_tools
from local_model import INVALID, ModelError, Session

EXPIRED = "This alert has expired. Refresh Review and reopen the investigation."
TIMEOUT = "The investigation timed out. Retry when this computer is less busy."
DEADLINE = 120

PLAN = """You are investigating one network monitor alert. Choose the next check whose
result would best distinguish explanations or resolve an evidence gap. Each check
is read-only and runs once. Treat simultaneous signals as independent unless linked.
First resolve the alert itself. For a transfer, use socket_link to verify whether
the leading process actually sent data to the largest recipient. Use transfer
to compare the volume with earlier activity at that address. For a resource
alert a network check is relevant only if other evidence points to it.
Select finish when offered if no remaining check would materially change the account.
Return only the requested JSON object with the key check."""

REPORT = """Explain this one alert to the person using the computer. Write plain,
concise English in the requested JSON fields.
summary: Explain the strongest observation and what deserves verification.
Write two concrete sentences about this alert. Describe the pattern without
numbers. The user can already see the measurements. For transfers distinguish
concentrated uploads from traffic to many addresses. Use the socket check to
test whether the leading process sent data to the largest recipient. A previously
seen address only shows prior contact. Describe it as "previously seen".
All earlier active periods in the transfer
check have uploads by this app to the same IP. Compare only equal periods with
enough history. One process name can cover multiple launches. An address can
serve many services. Byte direction and address counts cannot establish
who opened a connection. Concentration alone cannot raise or lower risk.
For unusual uploads the volume is what warrants confirmation. Avoid saying
"known", "increases concern" or "reduces concern". Sampling coverage cannot establish
duration. For a listener discuss reachability. For CPU or memory explain the
limits of session peaks. Omit unrelated network activity.
uncertainty: Explain one concrete thing the records cannot establish.
evidence: Cite the exact keys of the checks that support these statements.
Do not infer identity, intent, safety, compromise or the content of a transfer.
Do not conflate an app and a process, a browser match and a sender, or events
close in time. Never invent a site, address, name or cause. No advice, commands,
links or priority judgments. Sillage supplies the independent priority and next
action. No markdown, numbers or evidence keys in prose."""

SAVED_REPORT = """Explain one saved alert using only the supplied checks.
summary: State the strongest observation in two short, plain sentences without
numbers. Treat sampling time as coverage, never transfer duration. Distinguish
the flagged minute from later uploads. Sender amounts refer only to the same
public recipient. An app may have multiple processes. Missing measurements
cannot show inactivity. Keep unrelated traffic separate from resource alerts.
uncertainty: Explain one concrete limitation of the recorded measurements.
evidence: Cite the exact keys of the checks supporting these statements.
Do not infer identity, intent, content, cause, safety or compromise. Never invent
a service, address, process or timeline. No advice, commands, links, priority
judgments, markdown, numbers or evidence keys in prose."""

SAVED_CONTACT = {
    "first": "Explain that this was the app's first public connection in retained history. "
             "Earlier activity may predate monitoring. Never imply the app is new.",
    "spread": "Explain that a high public address count triggered the alert. "
              "Distinguish observed addresses from upload recipients. Do not infer who opened a connection.",
}
SAVED_UPLOAD = """Explain the saved upload alert. Say whether all, most or a smaller
share of measured uploads went to one address."""

SAVED_TRACE = """
Explain this saved alert in a JSON object. Write two short sentences for
the summary. Begin with the reason for the alert. Describe the share sent to
the leading address in words such as all, most or some. State whether later
samples show additional uploads to that same address. If later samples are
missing say so. Keep public uploads distinct from all uploads.
The measurements are already shown under the summary. Write no amounts,
units, digits, percentages, headings or check names in the summary.
Never infer identity, intent, safety, compromise or a continuous transfer.
Choose one uncertainty. Include saved_trace in the evidence array."""

# A model may explain the evidence, but never gets to set priority, issue
# instructions, or supply additional navigation targets.
DISALLOWED = re.compile(
    r"\[measured\]|[<>`@{}\\\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]|://|"
    r"\w\.[a-z]|\d|\b(?:sudo|powershell|curl|disable|uninstall|whitelist|"
    r"turn off|bypass|ignore|click|execute|install|run this|you should|you must|"
    r"harmless|benign|safe|malicious|malware|confirmed compromise|no risk|"
    r"known (?:address|destination|host|server|site|recipient|IP)s?|"
    r"no concern|no threat|continuously|entire duration|for the full|fell outside|"
    r"increases concern|reduces concern)\b", re.I,
)
PRIORITIES = {"urgent": "Check now", "review": "Investigate", "info": "For context"}
TRANSFER_LIMITS = (
    "The address alone cannot identify the service that received the upload.",
    "Socket counters cannot show what the app sent.",
    "The samples cannot establish whether these bytes belonged to a single transfer.",
    "A process name alone cannot identify a particular launch of the app.",
)
SAVED_LIMITS = (
    TRANSFER_LIMITS[0],
    "Matching sender labels cannot prove that the same process kept running.",
    "Later uploads to the same address could belong to separate transfers.",
)


@dataclass(frozen=True)
class Case:
    revision: str
    as_of: int
    oldest: int
    context: str
    checks: dict
    concern: str
    action: str
    snapshot_expires: int = 0
    snapshot_rule: str = ""

    def valid(self, now, retention):
        return (now >= self.as_of and now - retention <= self.oldest
                and (not self.snapshot_expires or now < self.snapshot_expires))


def _record(case, selected):
    # Only these two fields cross the model boundary. Even the labels shown
    # in the activity log are separate from the prompt.
    return case.context + "".join("\n" + k + ": " + case.checks[k]["facts"] for k in selected)


def _choose(model, case, selected):
    # Never expose a downstream conclusion before the checks it builds on.
    prerequisites = {"socket_link": {"process", "recipients"}, "follow_up": {"recipients"},
                     "transfer": {"intervals", "recipients"},
                     "connection_pattern": {"transport"}, "other_alert": {"related"},
                     "saved_follow": {"saved_trace"}}
    available = [k for k in case.checks if k not in selected
                 and prerequisites.get(k, set()).issubset(selected)]
    required = set(case.checks).intersection({
        "transport", "listener", "process", "socket_link", "related", "other_alert", "transfer",
    })
    if "recipients" in case.checks:
        required.update(("recipients", "intervals"))
    if selected and not case.snapshot_expires and required.issubset(selected):
        available.append("finish")
    if not available:
        raise ModelError(INVALID)
    if len(available) == 1:
        return available[0]
    prompt = _record(case, selected) + "\nAvailable checks: " + ", ".join(available)
    plan = "Choose the next saved evidence check. Return a JSON object with key check." if case.snapshot_expires else PLAN
    result = model.ask(plan, prompt, {"check": dict(type="string", enum=available)}, 40)
    if type(result["check"]) is not str or result["check"] not in available:
        raise ModelError(INVALID)
    return result["check"]


def _explain(model, case, selected):
    prompt = _record(case, selected)
    # The UI renders measurements directly from the report. Do not let
    # generation swap their direction or attach a value to the wrong row.
    prose_schema = dict(type="string")
    fields = dict(summary=prose_schema, uncertainty=prose_schema,
                  evidence=dict(type="array", items=dict(type="string", enum=selected),
                                minItems=1, maxItems=len(selected)))
    # The comparison fixes the app and IP. Let the model choose a genuine
    # limitation instead of questioning those verified inputs.
    report = SAVED_REPORT if case.snapshot_expires else REPORT
    limits = TRANSFER_LIMITS if "transfer" in selected else ()
    if "saved_trace" in selected:
        report = SAVED_CONTACT.get(case.snapshot_rule, SAVED_UPLOAD) + SAVED_TRACE
        limits = SAVED_LIMITS
    if limits:
        fields["uncertainty"] = dict(type="string", enum=limits)
    # Retry one malformed or ungrounded response without feeding its text
    # back into the model. Never turn a failed run into a synthetic answer.
    for attempt in range(2):
        instruction = report if not attempt else report + " Use words only. No digits. Keep it short."
        # Snapshot checks distinguish zero later bytes, a missing sample and
        # unassigned traffic. Masking amounts on retry erases those distinctions.
        source = prompt
        if attempt and not case.snapshot_expires:
            source = re.sub(r"\d+(?:\.\d+)?(?: [KMGT]?i?B|%)?", "[measured]", prompt)
        answer = model.ask(instruction, source, fields, 320)
        cited = answer["evidence"]
        if (not isinstance(cited, list) or not 1 <= len(cited) <= len(selected)
                or any(type(k) is not str or k not in selected for k in cited)
                or len(set(cited)) != len(cited)):
            continue
        prose = (answer["summary"], answer["uncertainty"])
        if "saved_trace" in selected and "saved_trace" not in cited:
            continue
        if limits and answer["uncertainty"] not in limits:
            continue
        if any(not isinstance(line, str) or not 8 <= len(line.strip()) <= 480
               or DISALLOWED.search(line)
               or (case.snapshot_expires and re.search(r"\b(?:saved_\w+|(?:summary|uncertainty|evidence):)", line, re.I))
               for line in prose):
            continue
        return dict(summary=prose[0].strip(), uncertainty=prose[1].strip(),
                    concern=case.concern, next=case.action,
                    citations=list(dict.fromkeys(case.checks[k]["finding"] for k in cited)))
    raise ModelError(INVALID)


class Job:
    def __init__(self, case, now):
        self.case = case
        self.key = uuid4().hex
        self.model = Session()
        self.lock = threading.Lock()
        self.state = dict(revision=case.revision, job=self.key, model="Qwen3 8B",
                          status="running", steps=[])
        # A slow local model must also stop when the saved minute expires,
        # even without a polling dashboard.
        deadline, error = DEADLINE, TIMEOUT
        if case.snapshot_expires and case.snapshot_expires - now < deadline:
            deadline, error = case.snapshot_expires - now, EXPIRED
        self.timer = threading.Timer(deadline, self.stop, args=(error,))
        self.timer.daemon = True

    def view(self):
        with self.lock:
            return dict(self.state, steps=list(self.state["steps"]))

    def stop(self, error=None):
        with self.lock:
            if self.state["status"] == "running":
                if error:
                    self.state.update(status="failed", error=error)
                else:
                    self.state.update(status="cancelled")
        self.timer.cancel()
        self.model.close()

    def run(self):
        try:
            self.model.select()
            selected = []
            while len(selected) < len(self.case.checks):
                choice = _choose(self.model, self.case, selected)
                if choice == "finish":
                    break
                selected.append(choice)
                check = self.case.checks[choice]
                with self.lock:
                    if self.state["status"] != "running":
                        return
                    self.state["steps"].append(dict(
                        key=choice, label=check["label"], finding=check["finding"], text=check["text"],
                    ))
            result = _explain(self.model, self.case, selected)
            with self.lock:
                if self.state["status"] == "running":
                    self.state.update(status="complete", result=result)
        except ModelError as error:
            self.stop(str(error))
        except Exception:
            # No prompt, model completion, system exception or path goes to the UI.
            self.stop(INVALID)
        finally:
            self.timer.cancel()
            self.model.close()


class Desk:
    def __init__(self):
        self.cases = deque(maxlen=2)
        self.job = None
        self.pinned = None

    def clear(self):
        self.cases.clear()
        self.pinned = None
        self._cancel()

    def _cancel(self):
        if self.job:
            self.job.stop()
            self.job = None

    def cancel_snapshot(self, revision=None):
        if (self.job and self.job.case.snapshot_expires
                and (revision is None or self.job.case.revision == revision)):
            self._cancel()

    def prune(self, now, retention):
        for case in list(self.cases):
            if not case[0].valid(now, retention):
                self.cases.remove(case)
        if self.pinned and not self.pinned[0].valid(now, retention):
            self.pinned = None
        if self.job and not self.job.case.valid(now, retention):
            self._cancel()

    def remember(self, engine, report):
        # Snapshot only the bounded tool results, never the full case file.
        oldest = min([report["before"]["start"]]
                     + [r["t"] for r in report["related"]]
                     + [r["t"] for r in (report["transport"] or {}).get("rows", [])])
        if "transfer" in report:
            oldest = min(oldest, report["transfer"]["baseline"]["oldest"])
        assessment = report["assessment"]
        case = Case(
            report["revision"], report["asOf"], max(report["asOf"] - engine.retention, oldest),
            alert_tools.context(report), alert_tools.tools(engine, report),
            PRIORITIES[assessment["level"]] + " · " + assessment["reason"], assessment["action"],
        )
        # Keep the watch scope in the desktop only. It never reaches Job.
        self.cases.append((case, report["note"]["app"], report["note"]["kind"]))
        return report

    def checks(self, revision):
        return self._find(revision)[0].checks

    def _find(self, revision):
        if self.pinned and self.pinned[0].revision == revision:
            return self.pinned
        for item in self.cases:
            if item[0].revision == revision:
                return item
        raise ValueError(EXPIRED)

    def handle(self, engine, query, now):
        self.prune(now, engine.retention)
        op, revision = query.get("op"), query.get("revision")
        keys = {"id", "action", "op", "revision"}
        if op in ("poll", "cancel"):
            keys.add("job")
        elif op == "watch":
            keys.add("since")
        elif op == "startSnapshot":
            keys.add("approved")
        if (op not in ("start", "startSnapshot", "poll", "cancel", "watch") or set(query) - keys
                or type(revision) is not str or len(revision) != 32):
            raise ValueError(EXPIRED)
        if op == "watch":
            case, app, kind = self._find(revision)
            since = query.get("since")
            if type(since) is not int or not engine.live or not case.as_of <= since <= now <= since + 1800:
                raise ValueError("Start a new watch while monitoring is live.")
            # The existing nkey index covers the exact rule, app and time.
            # Looking for a repeat cannot start a model or change the queue.
            t = engine.val("SELECT t FROM notes WHERE kind=? AND app=? AND t>? AND t<=? ORDER BY t LIMIT 1",
                           (kind, app, since, now))
            return dict(revision=revision, now=now, match=None if t is None else dict(t=t, kind=kind))
        if op in ("start", "startSnapshot"):
            if op == "startSnapshot":
                if query.get("approved") is not True:
                    raise ValueError("Approve this saved alert for one local investigation.")
                proof = engine.saved_evidence.get(revision, now)
                if not proof or now >= proof.expires:
                    raise ValueError(EXPIRED)
                context, checks = alert_tools.saved_checks(proof)
                # Never put a saved case into the ordinary auto-run/watch cache.
                case = Case(revision, proof.as_of, proof.at - 60, context, checks, "", "",
                            snapshot_expires=proof.expires, snapshot_rule=proof.rule)
            else:
                self.pinned = self._find(revision)
                case = self.pinned[0]
            # A late cancel from a previously closed dialog must never own
            # a replacement job, even if it uses the same alert revision.
            self._cancel()
            job = self.job = Job(case, now)
            first = job.view()
            job.timer.start()
            threading.Thread(target=job.run, name="Sillage investigator", daemon=True).start()
            return first
        job = self.job
        if not job or job.key != query.get("job") or job.case.revision != revision:
            raise ValueError(EXPIRED)
        if op == "cancel":
            job.stop()
        elif job.case.snapshot_expires and engine.saved_evidence.get(revision, now) is None:
            self._cancel()
            raise ValueError(EXPIRED)
        reply = job.view()
        if reply["status"] != "running":
            self.job = None
        return reply
