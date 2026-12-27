# Schedule a push to Vigil

[Scheduled Vigil push](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/actions/workflows/scheduled-push.yml) runs on GitHub. Your PC can be off after you upload the prepared commits and save the schedule. **The staging branch is public immediately.** The schedule controls when the commits reach `main`.

## Prepare a batch

1. Start from the latest `origin/main` in a clean checkout. Confirm that no batch is pending in [repository variables](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/settings/variables/actions).
2. Commit each approved file separately. Use a linear history of 1–50 commits. The workflow rejects merges and changes under `.github/`. Run the relevant tests before staging.
3. From your prepared branch, review the files and upload the exact tip. These commands work in PowerShell and Bash.

```sh
git fetch origin
git log --reverse --format="%H %s" origin/main..HEAD
git diff --name-status origin/main HEAD
git push origin HEAD:refs/heads/vigil-staging
```

If the push fails or the branch contains unrelated changes, stop and review the branches. Do not force-push. Uploading a branch alone does not authorize publication.

## Set the time

In **Settings → Secrets and variables → Actions → Variables**, create a repository variable named `VIGIL_SCHEDULE`. Use the following format with your own date and the full commit IDs from the log, oldest first. The example uses India Standard Time.

```json
{
  "at": "2027-01-15T10:00:00+05:30",
  "until": "2027-01-15T23:59:00+05:30",
  "commits": ["0123456789abcdef0123456789abcdef01234567"]
}
```

Use an explicit UTC offset or `Z`. The optional `until` is an exclusive deadline. It defaults to 24 hours after `at`. To restrict publication to a specific day, set it to midnight at the start of the following day. There is one pending batch at a time.

## Verify and manage the schedule

- Open [Actions](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/actions/workflows/scheduled-push.yml), select **Run workflow** on **main**, and leave **Validate the schedule without publishing** selected. Check the run summary for a successful preview.
- The workflow requests checks at minutes 03, 18, 33 and 48 of each UTC hour. These are target times. Publication starts on the first eligible run that GitHub actually starts. [GitHub may delay or skip scheduled runs](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule). Confirm the workflow is enabled after long periods of inactivity.
- To verify automatic publication, open [scheduled runs](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/actions/workflows/scheduled-push.yml?query=event%3Aschedule). Select the run and match the final commit ID in the job summary to `main`. A skipped job or a successful preview does not confirm publication.
- To check a due batch immediately, run the workflow on **main** with preview unchecked. The time window and commit checks still apply.
- To cancel, remove `VIGIL_SCHEDULE` and cancel any queued or running jobs in Actions. Commits already published remain on `main`.
- After success, verify the final commit on [main](https://github.com/AmritRajGarg/Endpoint-Detection-and-Response-System/commits/main/) and remove `VIGIL_SCHEDULE`. The staging branch can stay at the published commit.

## Recovery

The workflow checks the entire batch before publishing. It advances `main` one commit at a time and verifies each change. A later run can resume after an interruption. If either branch changes unexpectedly, review the failure in Actions and prepare a fresh batch on the current `main`. An expired batch needs a new schedule.

The runner never executes staged code. It uses GitHub's temporary repository token to update only `main`. Tags and release downloads are outside the workflow. No personal access token is needed.
