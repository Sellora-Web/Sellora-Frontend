"""Review GitHub-provided diff data using only trusted base-branch code."""
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from email.utils import parsedate_to_datetime
from functools import wraps
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

def valid(value, schema):
    kind = schema["type"]
    if kind == "object":
        return (isinstance(value, dict) and value.keys() == schema["properties"].keys()
                and all(valid(value[k], v) for k, v in schema["properties"].items()))
    if kind == "array":
        return isinstance(value, list) and all(valid(item, schema["items"]) for item in value)
    if kind == "integer":
        return type(value) is int and value >= schema["minimum"]
    if kind == "boolean":
        return type(value) is bool
    return isinstance(value, str) and bool(value.strip()) and ("enum" not in schema or value in schema["enum"])


def limit(name, default):
    value = int(os.getenv("REVIEW_" + name) or default)
    if value <= 0:
        raise ReviewError("Invalid review budget configuration.")
    return value


LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
TEXT = {"type": "string"}
NUMBER = {"type": "integer", "minimum": 0}
STRINGS = {"type": "array", "items": TEXT}


def record(fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


FINDING = record({
    "file": TEXT, "lineStart": NUMBER, "lineEnd": NUMBER, "category": TEXT,
    "severity": {"type": "string", "enum": list(LEVELS)}, "description": TEXT,
    "side": {"type": "string", "enum": ["old", "new"]}, "evidence": TEXT, "impact": TEXT, "solution": TEXT,
    "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    "confirmed": {"type": "boolean"},
})
SCHEMA = record({
    "status": {"type": "string", "enum": ["PASS", "FAIL", "INCOMPLETE"]}, "summary": TEXT,
    "counts": record(dict.fromkeys(LEVELS, NUMBER)),
    "findings": {"type": "array", "items": FINDING},
    "reviewed": STRINGS, "documentation": TEXT, "assessment": TEXT, "limitations": STRINGS, "unreviewed": STRINGS,
})
SENSITIVE = re.compile(
    r"(?P<private_key>-----BEGIN [\w ]*PRIVATE KEY)"
    r"|(?P<provider_key>(?:gh[pousr]_|github_pat_|AIza|sk_(?:live|test)_|AKIA)[A-Za-z0-9_/-]{12,})"
    r"|(?P<google_token>(?:ya29\.|1//)[\w.-]{12,})|(?P<basic>Basic[ \t]+[A-Za-z0-9+/=]{12,})"
    r"|(?P<bearer>Bearer[ \t]+[A-Za-z0-9._~-]{16,})", re.I)
ASSIGNMENT = re.compile(
    r"""(?:password|passwd|api[_-]?key|secret|token|credential|card[_-]?number|cvv|cvc)['"]?[ \t]*[:=][ \t]*"""
    r"""(?:"([^"\n]*)"|'([^'\n]*)'|(\$\{\{[^}\n]*\}\}|[^ \t\r\n,;]+))""", re.I)
SAFE_REFERENCE = re.compile(
    r"(?:<[\w-]+>|(?:process\.env|import\.meta\.env)\.[A-Z_0-9]+|"
    r"\$\{\{\s*secrets\.[A-Z_0-9]+\s*\}\}|\$\{[A-Z_0-9]+\}|\$[A-Z_0-9]+|"
    r"(?:example|dummy|placeholder)(?:[-_]value)?)", re.I)
RESTRICTED = re.compile(r"(?:^|/)(?:\.env(?:\.(?!(?:example|sample|template)$).*)?|credentials(?:\..*)?|id_rsa|id_ed25519)$"
                        r"|\.(?:pem|key|p12|pfx|keystore)$", re.I)


class ReviewError(Exception):
    """Only use safe, fixed messages in public reports."""


class ProviderUnavailable(ReviewError):
    """Later batches must not contact the provider during this run."""


class StaleSnapshot(ReviewError):
    pass


def stage(label):
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            try:
                return function(*args, **kwargs)
            except Exception as error:
                if not getattr(error, "_review_logged", False):
                    detail = str(error) if isinstance(error, ReviewError) else "Operation failed."
                    cause = error.__cause__ or error
                    print(f"Stage={label} exception={type(cause).__name__}: {detail}", file=sys.stderr)
                    error._review_logged = True
                raise
        return run
    return decorate


SOURCE_FILE = re.compile(r"\.[cm]?[jt]sx?$", re.I)
SOURCE_TYPE = re.compile(r"(?:string|number|boolean|unknown|never|null|undefined)(?:\[\])?")
SOURCE_MEMBER = re.compile(
    r"(?:form|formData|formState|session|sessionState|state|values|data|request|response|payload|dto|input|body|credentials|auth)"
    r"(?:(?:\.|\?\.)[A-Za-z_$][\w$]*)+"
)


@stage("sensitive-material screening")
def screen(value, *, source="review input", source_code=False):
    for match in ASSIGNMENT.finditer(value):
        literal = next(v for v in match.groups() if v is not None)
        if not literal or SAFE_REFERENCE.fullmatch(literal):
            continue
        if source_code and match.group(3):
            expression = literal.rstrip("})")
            before = value[value.rfind("\n", 0, match.start()) + 1:match.start()]
            after = value[match.end():].partition("\n")[0]
            if SOURCE_MEMBER.fullmatch(expression) and re.match(r"\s*(?:[;,})]|$)", after):
                continue
            if (SOURCE_TYPE.fullmatch(expression) and ":" in match.group() and
                    (re.search(r"\b(?:type|interface)\s+\w+", before)
                     or re.match(r"\s*;", after)
                     or (re.fullmatch(r"[+ -]?\s*", before) and not after.strip()))):
                continue
        raise ReviewError(f"Sensitive material detected ({source}, rule=credential_assignment).")
    for domain in re.findall(r"[\w.+-]+@([\w.-]+\.[a-z]{2,})", value, re.I):
        if domain.lower() not in {"example.com", "example.org", "example.net"}:
            raise ReviewError(f"Sensitive material detected ({source}, rule=email).")
    # HTTP userinfo and JWTs can occur outside assignments.
    if re.search(r"https?://[^/\s:@]+:[^/\s@]+@|\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]+", value):
        raise ReviewError(f"Sensitive material detected ({source}, rule=authorization).")
    if re.search(r"(?im)^[+ -]?(?:Delivered-To|Message-ID):[ \t]+\S", value):
        raise ReviewError(f"Sensitive material detected ({source}, rule=mail_headers).")
    match = SENSITIVE.search(value)
    if any(secret and secret in value for secret in
           (os.getenv("GEMINI_API_KEY"), os.getenv("GH_TOKEN"))):
        rule = "configured_secret"
    elif match:
        rule = match.lastgroup
    else:
        return
    raise ReviewError(f"Sensitive material detected ({source}, rule={rule}). Review coverage is incomplete.")


def gate(findings, incomplete):
    if incomplete:
        return "INCOMPLETE"
    return "FAIL" if any(
        f["confirmed"] and f["severity"] in ("CRITICAL", "HIGH") for f in findings
    ) else "PASS"


@stage("Gemini response validation")
def parse(envelope, locations, expected_ids):
    candidate, = envelope["candidates"]
    if candidate["finishReason"] != "STOP":
        raise ReviewError("Gemini did not finish the review.")
    raw = "".join(p["text"] for p in candidate["content"]["parts"] if not p.get("thought"))
    result = json.loads(raw)
    if not valid(result, SCHEMA):
        raise ReviewError("Gemini returned a response outside the review schema.")
    accounted = result["reviewed"] + result["unreviewed"]
    if len(accounted) != len(expected_ids) or set(accounted) != expected_ids:
        raise ReviewError("Gemini did not account for every chunk exactly once.")

    def screen_strings(value):
        if isinstance(value, str):
            screen(value, source="model output")
        elif isinstance(value, (dict, list)):
            for child in (value.values() if isinstance(value, dict) else value):
                screen_strings(child)
    screen_strings(result)
    counts = Counter(f["severity"] for f in result["findings"])
    for f in result["findings"]:
        start, end = f["lineStart"], f["lineEnd"]
        lines = locations.get((f["file"], f["side"]), set())
        if (not 0 < start <= end or end - start >= len(lines)
                or not all(n in lines for n in range(start, end + 1))):
            raise ReviewError("A finding referenced a location outside its review chunk.")
    if any(result["counts"][s] != counts[s] for s in LEVELS) or (
            result["status"] != gate(result["findings"], result["unreviewed"])):
        raise ReviewError("Gemini returned inconsistent counts or status.")
    return result


def chunks(file, file_number=1):
    name = file["filename"]
    if RESTRICTED.search(name) or RESTRICTED.search(file.get("previous_filename", "")):
        raise ReviewError("A sensitive file requires manual review.")
    patch = file.get("patch", "")
    screen(name, source=f"PR file {file_number} name")
    screen(patch, source=f"PR file {file_number} patch",
           source_code=bool(SOURCE_FILE.search(name) and SOURCE_FILE.search(file.get("previous_filename", name))))
    if any(Path(n).name.lower() in {".env.example", ".env.sample", ".env.template"}
           for n in (name, file.get("previous_filename", ""))):
        # A template may use project-specific credential names. Only explicit
        # placeholders, references and empty assignments are safe to transmit.
        for line in patch.splitlines():
            assignment = re.match(r"^[+ -]\s*(?:export\s+)?[\w.-]+\s*=\s*(.*?)\s*$", line)
            if assignment:
                literal = assignment[1].strip("'\"")
                if literal and not SAFE_REFERENCE.fullmatch(literal):
                    raise ReviewError("Environment template contains a literal value; manual review required.")
    rows, size, old, new = [], 0, None, None
    end = None
    added = removed = 0
    for line in patch.split("\n"):
        header = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*", line)
        if header:
            if end and (old, new) != end:
                raise ReviewError("Truncated diff hunk.")
            old, new = int(header[1]), int(header[3])
            end = old + int(header[2] or 1), new + int(header[4] or 1)
            continue
        if line in ("", "\\ No newline at end of file"):
            continue
        if old is None or line[0] not in "+- ":
            raise ReviewError("Unsupported diff format.")
        add, delete = line.startswith("+"), line.startswith("-")
        row = [None if add else old, None if delete else new, line]
        if Path(name).name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") and re.fullmatch(
                r'\s*"?integrity"?[: ]+\s*"?sha(?:256|384|512)-[A-Za-z0-9+/=]+"?,?\s*', line[1:]):
            row[2] = line[0] + " integrity (digest omitted)"
        length = len(json.dumps(row)) + 2
        if length > limit("INPUT_CHARS", 16000) - 512:
            raise ReviewError("A diff line exceeds the review budget.")
        if size + length > limit("INPUT_CHARS", 16000) - 512:
            yield rows
            rows, size = [], 0
        rows.append(row)
        size += length
        old += not add
        new += not delete
        added += add
        removed += delete
    if end != (old, new) or not rows or (added, removed) != (file["additions"], file["deletions"]):
        raise ReviewError("A file has a missing, binary or truncated diff.")
    yield rows


def provider_reason(error):
    # Provider prose may echo request data. Translate only known status codes.
    reasons = {"INVALID_ARGUMENT": "Invalid request.", "UNAUTHENTICATED": "Authentication failed.",
               "PERMISSION_DENIED": "Permission denied.", "NOT_FOUND": "Resource unavailable.",
               "RESOURCE_EXHAUSTED": "Quota or rate limit reached.", "UNAVAILABLE": "Service unavailable.",
               "INTERNAL": "Internal provider error.", "DEADLINE_EXCEEDED": "Provider timeout."}
    try:
        status = json.loads(error.read(8192))["error"]["status"]
        return reasons.get(status, "Unclassified provider error.")
    except (ValueError, TypeError, KeyError, OSError):
        return "Provider details unavailable."


@stage("Gemini request")
def generate(prompt, data, budget):
    model = os.environ["GEMINI_MODEL"]
    if not re.fullmatch(r"gemini-[a-z0-9.-]+", model) or not os.environ.get("GEMINI_API_KEY"):
        raise ProviderUnavailable("Check the Gemini model and secret configuration.")
    body = {"systemInstruction": {"parts": [{"text": prompt}]},
            "contents": [{"role": "user", "parts": [{"text": json.dumps(data)}]}],
            "generationConfig": {"responseMimeType": "application/json",
                                 "responseJsonSchema": SCHEMA, "maxOutputTokens": limit("OUTPUT_TOKENS", 4096)}}
    request = Request(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                      data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                      "x-goog-api-key": os.environ["GEMINI_API_KEY"]})
    for attempt in range(3):
        if budget[0] <= 0:
            raise ProviderUnavailable("Gemini request budget exhausted.")
        delay = 2 ** (attempt + 1)
        budget[0] -= 1
        try:
            with urlopen(request, timeout=limit("TIMEOUT", 45)) as response:
                return json.load(response)
        except HTTPError as error:
            if error.code not in (429, 500, 502, 503, 504) or attempt == 2:
                raise ProviderUnavailable(f"HTTP {error.code}. {provider_reason(error)}") from error
            retry = (error.headers or {}).get("Retry-After", "")
            if retry:
                try:
                    seconds = int(retry) if retry.isascii() and retry.isdigit() else (
                        parsedate_to_datetime(retry).timestamp() - time.time())
                    delay = max(delay, seconds)
                except (TypeError, ValueError, OverflowError):
                    pass
                if delay > 60:
                    raise ProviderUnavailable("Provider retry interval exceeds the review wait limit.") from error
        except (TimeoutError, URLError) as error:
            if attempt == 2:
                raise ProviderUnavailable("Gemini request timed out or could not connect.") from error
        if budget[0] <= 0:
            raise ProviderUnavailable("Gemini request budget exhausted.")
        time.sleep(delay)


@stage("GitHub API")
def gh(endpoint, payload=None, method=None):
    args = ["gh", "api", f"repos/{os.environ['GITHUB_REPOSITORY']}/{endpoint}"]
    if method:
        args += ["--method", method]
    if payload is not None:
        args += ["--input", "-", "--silent"]
    output = subprocess.run(args, input=json.dumps(payload) if payload else None,
                            capture_output=True, text=True, encoding="utf-8", timeout=45)
    if output.returncode:
        match = re.search(r"\bHTTP ([1-5][0-9]{2})\b", output.stderr)
        detail = f"HTTP {match[1]}" if match else "HTTP status unavailable"
        raise ReviewError(f"GitHub API request failed ({detail}).")
    return json.loads(output.stdout) if output.stdout else None



MARKER = "<!-- sellora-frontend:gemini-review -->"
STATUS_CONTEXT = "Gemini Code Review"


def pages(endpoint):
    separator = "&" if "?" in endpoint else "?"
    for page in range(1, 1001):
        items = gh(f"{endpoint}{separator}per_page=100&page={page}")
        yield from items
        if len(items) < 100:
            return
    raise ReviewError("GitHub pagination limit reached.")


def snapshot(pr):
    return (pr["number"], pr["base"]["ref"], pr["base"]["sha"], pr["head"]["sha"],
            pr.get("merge_commit_sha"), pr.get("title"), pr.get("body"))


def fresh(pr):
    latest = gh(f"pulls/{pr['number']}")
    if snapshot(pr) != snapshot(latest) or latest.get("state") != "open" or latest.get("mergeable") is not True:
        raise StaleSnapshot("PR snapshot changed or closed. Obsolete publication stopped.")
    branch = pr["base"]["ref"]
    tip = gh("git/ref/heads/" + quote(branch, safe="/"))
    if (tip["ref"] != f"refs/heads/{branch}" or tip["object"]["type"] != "commit"
            or tip["object"]["sha"] != pr["base"]["sha"]):
        raise StaleSnapshot("PR target branch advanced. Obsolete publication stopped.")
    return latest


def resolve_preview(event_pr):
    for attempt in range(10):
        pr = gh(f"pulls/{event_pr['number']}")
        if pr["state"] != "open" or snapshot(pr)[:4] != snapshot(event_pr)[:4]:
            raise StaleSnapshot("PR snapshot changed or closed. Obsolete publication stopped.")
        merge = pr.get("merge_commit_sha")
        if pr.get("mergeable") is True and isinstance(merge, str) and re.fullmatch(r"[0-9a-f]{40}", merge):
            commit = gh(f"git/commits/{merge}")
            if commit["sha"] == merge and [p["sha"] for p in commit["parents"]] == [
                pr["base"]["sha"], pr["head"]["sha"],
            ]:
                return fresh(pr)
        if pr.get("mergeable") is False:
            break
        if attempt < 9:
            time.sleep(2)
    raise ReviewError("GitHub did not provide a merge preview matching the PR base and head.")


def merge_files(pr):
    base, merge = pr["base"]["sha"], pr["merge_commit_sha"]
    comparison = gh(f"compare/{base}...{merge}?per_page=1&page=1")
    files = comparison.get("files")
    # GitHub returns at most 300 files for a comparison and no truncation flag.
    if (comparison.get("merge_base_commit", {}).get("sha") != base or not isinstance(files, list)
            or len(files) >= 300 or len({f["filename"] for f in files}) != len(files)):
        raise ReviewError("Incomplete GitHub merge preview inventory.")
    return files


def require_current_head(pr):
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    comparison = gh(f"compare/{base}...{head}?per_page=1&page=1")
    if comparison.get("merge_base_commit", {}).get("sha") != base:
        raise ReviewError("Update the PR branch with the current target before reviewing.")


def require_unique_preview(pr):
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    for other in pages("pulls?state=open"):
        if other["number"] != pr["number"] and (
            other.get("merge_commit_sha") == pr["merge_commit_sha"]
            or (other["base"]["sha"], other["head"]["sha"]) == (base, head)
        ):
            raise ReviewError("Another open PR shares this merge preview or its parents.")


def safe_name(name):
    try:
        screen(name)
        return name
    except ReviewError:
        return "(sensitive filename)"


def render_block(values):
    # Indented code blocks neutralize links, HTML, Markdown and mentions.
    return "\n".join("    " + line for value in values for line in str(value).splitlines())


def review(pr):
    files = merge_files(pr)
    total = len(files)
    if total > limit("MAX_FILES", 100):
        raise ReviewError("Changed file count exceeds configured limit.")
    prompt = (Path(__file__).resolve().parents[1] / "prompts/code-review.md").read_text(encoding="utf-8")
    batches, batch, missing, docs = [], [], [], []
    reviewed, findings, summaries, notes, assessments, doc_notes = set(), {}, [], [], [], []
    required = set()
    failed = set()
    purpose = {key: pr.get(key) or "" for key in ("title", "body")}
    try:
        for value in purpose.values():
            screen(value)
        if len(json.dumps(purpose)) > 3000:
            raise ReviewError("PR description exceeds context budget.")
    except ReviewError:
        missing.append("PR description withheld. Purpose requires manual verification.")
        purpose = {}
    for file_number, file in enumerate(files, 1):
        name = file["filename"]
        names = [name, file.get("previous_filename", name)]
        label = safe_name(name)
        if any(n.lower().endswith((".md", ".mdx", ".rst")) for n in names):
            docs.append(f"{file['status']} {label}")
        required.add(name)
        try:
            if file["status"] not in {"added", "modified", "removed", "renamed", "copied", "changed"}:
                raise ReviewError("Unsupported file change type.")
            for n in names:
                screen(n)
                if RESTRICTED.search(n):
                    raise ReviewError("Sensitive file type.")
            parts = list(chunks(file, file_number)) if file.get("patch") or file["additions"] or file["deletions"] else [[]]
            if parts == [[]] and file["status"] != "renamed":
                raise ReviewError("Missing patch or binary content.")
            for part_number, rows in enumerate(parts, 1):
                item = {"id": f"{file_number}.{part_number}", "file": name, "previous": names[1], "status": file["status"], "rows": rows}
                if len(json.dumps([item])) > limit("INPUT_CHARS", 16000):
                    raise ReviewError("Input budget exceeded.")
                if batch and len(json.dumps(batch + [item])) > limit("INPUT_CHARS", 16000):
                    batches.append(batch)
                    batch = []
                batch.append(item)
        except ReviewError as error:
            failed.add(name)
            missing.append(f"{label}: {error}")
    if batch:
        batches.append(batch)
    budget = [limit("MAX_REQUESTS", 12)]
    for batch_index, batch in enumerate(batches):
        if batch_index:
            fresh(pr)
        names = {item["file"] for item in batch}
        locations = {}
        for item in batch:
            for idx, side in enumerate(("old", "new")):
                locations.setdefault((item["file"], side), set()).update(
                    row[idx] for row in item["rows"] if row[idx] is not None)
        try:
            result = parse(generate(prompt, {"purpose": purpose, "files": batch}, budget), locations,
                           {item["id"] for item in batch})
        except ProviderUnavailable as error:
            missing.append(str(error))
            failed.update(item["file"] for remaining in batches[batch_index:] for item in remaining)
            break
        except (ReviewError, ValueError, KeyError, TypeError) as error:
            missing.append(str(error) if isinstance(error, ReviewError) else "Malformed Gemini response.")
            failed.update(names)
            continue
        reviewed.update(names)
        summaries.append(result["summary"])
        assessments.append(result["assessment"])
        if docs:
            doc_notes.append(result["documentation"])
        notes.extend(result["limitations"])
        if result["unreviewed"]:
            for item in batch:
                if item["id"] in result["unreviewed"]:
                    failed.add(item["file"])
                    missing.append(f"Unreviewed chunk {item['id']} in {safe_name(item['file'])}")
        for f in result["findings"]:
            key = (f["file"], f["side"], f["lineStart"], f["description"].casefold().strip())
            previous = findings.get(key)
            if not previous or (f["confirmed"], -LEVELS.index(f["severity"])) > (
                    previous["confirmed"], -LEVELS.index(previous["severity"])):
                findings[key] = f
    reviewed -= failed
    status = gate(findings.values(), missing or required - reviewed)
    details = []
    identities = []
    for f in findings.values():
        identity = json.dumps([f["file"], f["category"], f["evidence"].strip().casefold()])
        identities.append(hashlib.sha256(identity.encode()).hexdigest())
        details.append(("{severity} / {category} | {file} ({side} {lineStart}-{lineEnd})\n"
                        "{description}\nEvidence: {evidence}\nImpact: {impact}\nFix: {solution}\n"
                        "Confidence: {confidence}; confirmed: {confirmed}").format(**f))
    counts = Counter(f["severity"] for f in findings.values())
    return status, {
        "_identities": identities, "Coverage": [f"{len(reviewed)}/{len(required)} required files reviewed; {total} changed",
                     "Skipped: " + (", ".join(sorted(map(safe_name, required - reviewed))) or "none")],
        "Change Summary": summaries, "Findings Overview": [f"{s}: {counts[s]}" for s in LEVELS],
        "Detailed Findings": details or ["No validated findings."],
        "Documentation Changes Summary": docs + doc_notes or ["No documentation files changed."],
        "Code Quality Assessment": assessments, "Review Limitations": missing + notes}


def run(event_pr):
    pr = resolve_preview(event_pr)
    status_endpoint = f"statuses/{pr['merge_commit_sha']}"
    status_data = {"context": STATUS_CONTEXT, "target_url":
                   f"https://github.com/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"}
    try:
        finish_status(pr, status_endpoint, status_data, "pending", "Review in progress")
        return publish_review(pr, status_endpoint, status_data)
    except StaleSnapshot:
        raise
    except Exception:
        finish_status(pr, status_endpoint, status_data, "error", "INCOMPLETE - review publication failed")
        raise


def finish_status(pr, endpoint, data, state, description):
    fresh(pr)
    gh(endpoint, data | {"state": state, "description": description})
    try:
        fresh(pr)
    except StaleSnapshot:
        # Revoke a success that raced a change on this PR.
        gh(endpoint, data | {"state": "error", "description": "INCOMPLETE - obsolete snapshot"})
        raise
    if state == "success":
        try:
            require_unique_preview(pr)
        except Exception as error:
            gh(endpoint, data | {"state": "error", "description": "INCOMPLETE - preview uniqueness unverified"})
            raise StaleSnapshot("The published merge preview is no longer verified as unique.") from error


def publish_review(pr, status_endpoint, status_data):
    pr = fresh(pr)
    number = int(pr["number"])
    base, head = pr["base"]["sha"], pr["head"]["sha"]
    comments = pages(f"issues/{number}/comments")
    own = next((c for c in comments if c["user"]["id"] == 41898282 and
                c["user"]["login"] == "github-actions[bot]" and c["body"].startswith(MARKER)), None)
    try:
        if not os.getenv("GEMINI_API_KEY"):
            raise ReviewError("GitHub Actions secret GEMINI_API is unavailable.")
        require_current_head(pr)
        status, sections = review(pr)
        if status == "PASS":
            require_unique_preview(pr)
    except StaleSnapshot:
        raise
    except Exception as error:
        status = "INCOMPLETE"
        sections = {"Review Limitations": [str(error) if isinstance(error, ReviewError)
                                            else "Invalid API response or reviewer configuration."]}
    info = [f"{status} | PR #{number}", f"Head {head}", f"Base {pr['base']['ref']} at {base}",
            f"Merge preview {pr['merge_commit_sha']}"]
    body = MARKER + "\n# Gemini AI Code Review\n\n## Review Information\n\n"
    body += render_block(info + sections.pop("Coverage", ["Coverage incomplete"]))
    sections["Final Recommendation"] = [{"PASS": "Ready for human review.", "FAIL": "Address confirmed blocking findings.",
                                         "INCOMPLETE": "Resolve coverage limitations and rerun."}[status]]
    identities = sections.pop("_identities", [])
    for title in ("Change Summary", "Findings Overview", "Detailed Findings", "Documentation Changes Summary",
                  "Code Quality Assessment", "Review Limitations", "Final Recommendation"):
        values = sections.get(title, ["Not assessed."])
        body += f"\n\n## {title}\n\n" + render_block(values or ["None reported."])
    if len(body.encode()) > 60000:
        status = "INCOMPLETE"
        body = f"{MARKER}\n# Gemini AI Code Review\n\nINCOMPLETE for {head}. Report exceeds comment size limit."
    prior = set(re.findall(r"<!-- finding:([a-f0-9]{64}) -->", own["body"])) if own else set()
    if identities:
        history = ["Previously reported" if key in prior else "Newly reported" for key in identities]
        body += "\n\n## Finding history\n\n" + "\n".join(
            f"- Finding {n}: {label} <!-- finding:{key} -->"
            for n, (label, key) in enumerate(zip(history, identities), 1))
    if prior - set(identities):
        body += "\n\nSome earlier findings were not reproduced. Resolution requires human verification."
    if len(body.encode()) > 64000:
        status = "INCOMPLETE"
        body = f"{MARKER}\n# Gemini AI Code Review\n\nINCOMPLETE for {head}. Report exceeds comment size limit."
    fresh(pr)
    if own:
        gh(f"issues/comments/{int(own['id'])}", {"body": body}, method="PATCH")
    else:
        gh(f"issues/{number}/comments", {"body": body})
    try:
        state = {"PASS": "success", "FAIL": "failure", "INCOMPLETE": "error"}[status]
        finish_status(pr, status_endpoint, status_data, state, status)
    except StaleSnapshot:
        # The workflow serializes PR writers, including this reconciliation.
        # Match the exact body so an unrelated edit is never reverted.
        current = next((c for c in pages(f"issues/{number}/comments")
                        if c["user"]["id"] == 41898282 and c["body"] == body), None)
        if current:
            gh(f"issues/comments/{int(current['id'])}", {"body":
               f"{MARKER}\n# Gemini AI Code Review\n\nObsolete review for {head}. Awaiting the current revision."},
               method="PATCH")
        raise
    print(f"Gemini review {status}. See PR #{number} for details.")
    return int(status != "PASS")


if __name__ == "__main__":
    try:
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        sys.exit(run(event["pull_request"]))
    except Exception as error:
        print(str(error) if isinstance(error, ReviewError) else "Reviewer initialization or publication failed.", file=sys.stderr)
        sys.exit(1)
