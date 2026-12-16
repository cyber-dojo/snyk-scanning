#!/usr/bin/env python3
"""Where artifact_snyk_test.yml's jobs get their Kosli credentials.

Each job that sets up the Kosli CLI passes kosli_service_account to
cyber-dojo/setup-kosli-cli, which exchanges the job's GitHub identity token for
a short-lived Kosli token. When no service account is named, the step after it
exports the kosli_api_token secret instead. That export step is the same in
every job, and goes when the secret does.

These tests read the YAML only. Whether Kosli accepts the exchange is shown by
a real run of a calling repository's workflow.
"""

import os
import sys

import pytest
import yaml

MY_DIR = os.path.dirname(os.path.abspath(__file__))
WORKFLOW_FILE = os.path.join(
    MY_DIR, "..", ".github", "workflows", "artifact_snyk_test.yml")

SETUP_KOSLI_CLI = "cyber-dojo/setup-kosli-cli@main"

EXPORT_API_KEY_STEP = {
    "name": "Export Kosli API key",
    "if": "${{inputs.kosli_service_account == ''}}",
    "env": {"API_KEY": "${{secrets.kosli_api_token}}"},
    "run": 'echo "KOSLI_API_TOKEN=${API_KEY}" >> "${GITHUB_ENV}"\n',
}


def workflow():
    """Return artifact_snyk_test.yml, parsed."""
    with open(WORKFLOW_FILE) as f:
        return yaml.safe_load(f)


def workflow_call():
    """Return the workflow_call block (PyYAML reads the key `on` as True)."""
    return workflow()[True]["workflow_call"]


def kosli_jobs():
    """Return (job id, job) for every job that sets up the Kosli CLI."""
    return [(job_id, job) for job_id, job in workflow()["jobs"].items()
            if any(step.get("uses") == SETUP_KOSLI_CLI
                   for step in job.get("steps", []))]


def setup_kosli_cli_index(job):
    """Return the position of the job's setup-kosli-cli step."""
    (index,) = [i for i, step in enumerate(job["steps"])
                if step.get("uses") == SETUP_KOSLI_CLI]
    return index


def test_3c9d4101():
    """The workflow takes an optional, non-secret kosli_service_account input."""
    service_account = workflow_call()["inputs"]["kosli_service_account"]
    assert {key: service_account.get(key)
            for key in ("required", "type", "default")} == {
        "required": False, "type": "string", "default": ""}


def test_3c9d4102():
    """The kosli_api_token secret is optional."""
    assert workflow_call()["secrets"]["kosli_api_token"]["required"] is False


def test_3c9d4103():
    """No env block sets KOSLI_API_TOKEN, which could hide the token in GITHUB_ENV."""
    blocks = [workflow().get("env", {})]
    for job in workflow()["jobs"].values():
        blocks.append(job.get("env", {}))
        blocks += [step.get("env", {}) for step in job.get("steps", [])]
    assert [block for block in blocks if "KOSLI_API_TOKEN" in block] == []


def test_3c9d4104():
    """These three jobs are the ones that set up the Kosli CLI."""
    assert [job_id for job_id, _ in kosli_jobs()] == [
        "find-snyk-vulns", "attest-individual-snyk-vulns", "attest-snyk-vulns"]


@pytest.mark.parametrize("job_id,job", kosli_jobs())
def test_3c9d4105(job_id, job):
    """Each Kosli job may ask GitHub for an identity token."""
    assert job.get("permissions", {}).get("id-token") == "write"


@pytest.mark.parametrize("job_id,job", kosli_jobs())
def test_3c9d4106(job_id, job):
    """Each Kosli job passes kosli_service_account to setup-kosli-cli."""
    step = job["steps"][setup_kosli_cli_index(job)]
    assert step.get("with") == {
        "kosli_service_account": "${{inputs.kosli_service_account}}"}


@pytest.mark.parametrize("job_id,job", kosli_jobs())
def test_3c9d4107(job_id, job):
    """Each Kosli job exports the API key, when no service account is named, straight after setup-kosli-cli."""
    assert job["steps"][setup_kosli_cli_index(job) + 1] == EXPORT_API_KEY_STEP


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
