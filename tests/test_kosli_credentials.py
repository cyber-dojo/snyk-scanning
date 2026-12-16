#!/usr/bin/env python3
"""Where this repository's workflows get their Kosli credentials.

Every job that calls the Kosli server gets a short-lived token for a Kosli
service account from cyber-dojo/kosli-credentials, an OIDC exchange that needs
`id-token: write`. The token lasts five minutes, so the exchange is the step
straight before each run of steps that call the Kosli server. No workflow
takes, passes or exports a long-lived Kosli API token.

A reusable workflow names the service account through its required
kosli_service_account input. A workflow that is not reusable names it through
the KOSLI_SERVICE_ACCOUNT organization variable.

These tests read the YAML only. Whether Kosli accepts the exchange is shown by
a real run of the workflows.
"""

import os
import re
import sys

import pytest
import yaml

MY_DIR = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS_DIR = os.path.join(MY_DIR, "..", ".github", "workflows")

SETUP_KOSLI_CLI = "cyber-dojo/setup-kosli-cli@main"
KOSLI_CREDENTIALS = "cyber-dojo/kosli-credentials@main"
LOCAL_WORKFLOW_PREFIX = "./.github/workflows/"

# A Kosli CLI command and its subcommand, eg `kosli attest artifact`.
KOSLI_COMMAND = re.compile(r"\bkosli\s+[a-z-]+(?:\s+[a-z-]+)?")

# Kosli CLI commands that run locally, and need no token.
LOCAL_KOSLI_COMMANDS = ("kosli version", "kosli fingerprint", "kosli evaluate input")

# This repository's commands whose scripts call the Kosli server.
KOSLI_CALLING_COMMANDS = ("make artifacts",)


def workflow_filenames():
    """Return the name of every workflow file, sorted."""
    return sorted(name for name in os.listdir(WORKFLOWS_DIR)
                  if name.endswith(".yml"))


def workflow(filename):
    """Return the named workflow file, parsed."""
    with open(os.path.join(WORKFLOWS_DIR, filename)) as f:
        return yaml.safe_load(f)


def workflow_text(filename):
    """Return the named workflow file's text, unparsed."""
    with open(os.path.join(WORKFLOWS_DIR, filename)) as f:
        return f.read()


def triggers(filename):
    """Return the named workflow's `on` block, which PyYAML reads as the key True."""
    return workflow(filename)[True]


def is_reusable(filename):
    """Return whether the named workflow can be called by another workflow."""
    return isinstance(triggers(filename), dict) and "workflow_call" in triggers(filename)


def workflow_call(filename):
    """Return the workflow_call block, or {} for a workflow that is not reusable."""
    if is_reusable(filename):
        return triggers(filename)["workflow_call"] or {}
    return {}


def service_account(filename):
    """Return the expression that names the Kosli service account in this workflow."""
    if is_reusable(filename):
        return "${{inputs.kosli_service_account}}"
    return "${{vars.KOSLI_SERVICE_ACCOUNT}}"


def all_jobs():
    """Return (filename, job id, job) for every job of every workflow."""
    return [(filename, job_id, job)
            for filename in workflow_filenames()
            for job_id, job in workflow(filename)["jobs"].items()]


def needs_kosli_token(step):
    """Return whether the step calls the Kosli server or reads KOSLI_API_TOKEN itself."""
    run = step.get("run", "")
    commands = KOSLI_COMMAND.findall(run)
    return (any(not command.startswith(LOCAL_KOSLI_COMMANDS) for command in commands)
            or any(command in run for command in KOSLI_CALLING_COMMANDS)
            or "KOSLI_API_TOKEN" in run)


def kosli_jobs():
    """Return (filename, job id, job) for every job with a step that calls the Kosli server."""
    return [(filename, job_id, job) for filename, job_id, job in all_jobs()
            if any(needs_kosli_token(step) for step in job.get("steps", []))]


def kosli_workflow_callers():
    """Return (filename, job id, job) for every job that calls a local workflow taking a service account."""
    callers = []
    for filename, job_id, job in all_jobs():
        uses = job.get("uses", "")
        if uses.startswith(LOCAL_WORKFLOW_PREFIX):
            called = uses[len(LOCAL_WORKFLOW_PREFIX):]
            if "kosli_service_account" in workflow_call(called).get("inputs", {}):
                callers.append((filename, job_id, job))
    return callers


def ids(jobs):
    """Return a pytest id, filename:job id, for each job."""
    return [f"{filename}:{job_id}" for filename, job_id, _ in jobs]


@pytest.mark.parametrize("filename", ["artifact_snyk_test.yml", "env_snyk_test.yml"])
def test_3c9d4101(filename):
    """The reusable Kosli workflows take a required, non-secret kosli_service_account input."""
    account = workflow_call(filename)["inputs"]["kosli_service_account"]
    assert {key: account.get(key) for key in ("required", "type", "default")} == {
        "required": True, "type": "string", "default": None}


def test_3c9d4102():
    """No workflow reads a Kosli API token secret."""
    assert [filename for filename in workflow_filenames()
            if re.search(r"secrets\.kosli_api_token", workflow_text(filename),
                         re.IGNORECASE)] == []


def test_3c9d4103():
    """No env block sets KOSLI_API_TOKEN, which could hide the token in GITHUB_ENV."""
    found = []
    for filename in workflow_filenames():
        blocks = [workflow(filename).get("env") or {}]
        for job in workflow(filename)["jobs"].values():
            blocks.append(job.get("env") or {})
            blocks += [step.get("env") or {} for step in job.get("steps", [])]
        found += [filename for block in blocks if "KOSLI_API_TOKEN" in block]
    assert found == []


def test_3c9d4104():
    """These jobs are the ones that call the Kosli server."""
    assert ids(kosli_jobs()) == [
        "artifact_snyk_test.yml:find-snyk-vulns",
        "artifact_snyk_test.yml:attest-individual-snyk-vulns",
        "artifact_snyk_test.yml:attest-snyk-vulns",
        "aws-beta.yml:setup-flow",
        "aws-prod.yml:setup-flow",
        "env_snyk_test.yml:find-artifacts",
    ]


@pytest.mark.parametrize("filename,job_id,job", kosli_jobs(), ids=ids(kosli_jobs()))
def test_3c9d4105(filename, job_id, job):
    """Each job that calls the Kosli server may ask GitHub for an identity token."""
    assert (job.get("permissions") or {}).get("id-token") == "write"


def test_3c9d4106():
    """No setup-kosli-cli step is given a service account, so setup-kosli-cli does no exchange."""
    assert [f"{filename}:{job_id}" for filename, job_id, job in all_jobs()
            for step in job.get("steps", [])
            if step.get("uses") == SETUP_KOSLI_CLI
            and "kosli_service_account" in (step.get("with") or {})] == []


@pytest.mark.parametrize("filename,job_id,job", kosli_jobs(), ids=ids(kosli_jobs()))
def test_3c9d4107(filename, job_id, job):
    """Each step that needs a Kosli token comes straight after the credentials step or another such step."""
    steps = job["steps"]
    stale = [step.get("name") for before, step in zip(steps, steps[1:])
             if needs_kosli_token(step)
             and not needs_kosli_token(before)
             and before.get("uses") != KOSLI_CREDENTIALS]
    assert (stale, needs_kosli_token(steps[0])) == ([], False)


def test_3c9d4108():
    """No reusable workflow declares a Kosli API token secret."""
    assert [filename for filename in workflow_filenames()
            if "kosli_api_token" in (workflow_call(filename).get("secrets") or {})] == []


@pytest.mark.parametrize("filename,job_id,job", kosli_jobs(), ids=ids(kosli_jobs()))
def test_3c9d4109(filename, job_id, job):
    """Each credentials step names the workflow's service account, and runs exactly when the step after it does."""
    steps = job["steps"]
    found = []
    expected = []
    for step, after in zip(steps, steps[1:]):
        if step.get("uses") == KOSLI_CREDENTIALS:
            found.append(step)
            expected.append({
                "name": "Get Kosli credentials",
                **({"if": after["if"]} if "if" in after else {}),
                "uses": KOSLI_CREDENTIALS,
                "with": {"kosli_service_account": service_account(filename)},
            })
    assert found == expected


@pytest.mark.parametrize("filename,job_id,job", kosli_jobs(), ids=ids(kosli_jobs()))
def test_3c9d4112(filename, job_id, job):
    """Each step that needs a Kosli token runs only when the credentials step before it runs."""
    credentials_if = None
    uncovered = []
    for step in job["steps"]:
        if step.get("uses") == KOSLI_CREDENTIALS:
            credentials_if = step.get("if")
        elif needs_kosli_token(step) and credentials_if not in (None, step.get("if")):
            uncovered.append(step.get("name"))
    assert uncovered == []


def test_3c9d4110():
    """These jobs are the ones that call a local workflow taking a service account."""
    assert ids(kosli_workflow_callers()) == [
        "aws-beta.yml:scan-aws-beta",
        "aws-prod.yml:scan-aws-prod",
        "env_snyk_test.yml:artifact-snyk-test",
    ]


@pytest.mark.parametrize("filename,job_id,job", kosli_workflow_callers(),
                         ids=ids(kosli_workflow_callers()))
def test_3c9d4111(filename, job_id, job):
    """Each job calling a local Kosli workflow passes the service account, and lets it ask for an identity token."""
    assert ((job.get("with") or {}).get("kosli_service_account"),
            (job.get("permissions") or {}).get("id-token")) == (
        service_account(filename), "write")


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
