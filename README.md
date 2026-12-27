# Sellora Frontend

Use the Node.js version declared in `.nvmrc` and run `npm ci` to install dependencies.

- `npm run dev` starts the Vite development server.
- `npm run lint` runs ESLint.
- `npm run typecheck` checks the application and Vite configuration.
- `npm run build` writes a production build to `dist/`.
- `npm run preview` serves the production build locally.

## Gemini PR review

The GitHub Actions reviewer runs on `pull_request_target` when a PR is opened, reopened, synchronized, marked ready for review, or edited, including a retarget. Eligible targets are explicitly trusted protected branches. The workflow checks out the event's base commit, verifies the merge preview's parents, and reviews the base-to-preview comparison through the GitHub API. It checks PR and target branch freshness before publishing. It never checks out or executes the PR revision.

The reviewer updates one bot comment per PR with the base, head, merge preview, coverage, findings, and severity. Confirmed CRITICAL or HIGH findings produce `FAIL`. Sensitive input that must be withheld, missing coverage, provider failures, and invalid responses produce `INCOMPLETE`. MEDIUM, LOW, and INFO findings allow `PASS` when review is complete. Every run evaluates the current snapshot using the trusted prompt. Previous comments provide finding history only. Binary, unsupported, or truncated tracked changes and comparisons at the GitHub file limit require manual inspection.

### GitHub configuration and rollout

1. Protect `main` and any other trusted review targets. Require changes to go through pull requests, prohibit force pushes and unauthorized bypasses, and have maintainers review changes to workflows, the reviewer, and its prompt before they reach a trusted branch. Deploy the workflow, reviewer, and prompt to the default branch and each trusted target.
2. Open **Settings → Environments**, create **gemini-review**, and select **Selected branches and tags**. Add exact **Branch** entries for trusted protected branches such as `main`. Keep tags, PR merge refs, merge-queue refs, and arbitrary branch patterns outside this environment. Under **Environment secrets**, add `GEMINI_API`. Keep this key exclusively in the protected environment. Remove any copy scoped to the repository or organization that is available to Sellora-Frontend workflows.
3. If reviewing additional protected targets, open **Settings → Secrets and variables → Actions → Variables** and set `GEMINI_TRUSTED_BASES` to a JSON array of exact branch names, for example `["main","release"]`. The default is `["main"]`. Keep the array and the environment rules aligned. Optional variables are `GEMINI_MODEL` (default `gemini-3.1-flash-lite`), `REVIEW_MAX_FILES`, `REVIEW_MAX_REQUESTS`, `REVIEW_INPUT_CHARS`, `REVIEW_OUTPUT_TOKENS`, and `REVIEW_TIMEOUT`.
4. In **Settings → Actions → Policies**, verify that an applicable event policy allows `pull_request_target`. GitHub blocks it by default for public repositories without an applicable override. If an organization policy blocks the event, ask the organization owner to authorize it for this repository after reviewing the workflow. Keep default workflow permissions read-only and keep write tokens and secrets unavailable to untrusted fork workflows.
5. Keep the existing **Protect_main** ruleset. It requires the commit status **Gemini Code Review** and the Actions jobs **ESLint**, **TypeScript Check**, and **Build Validation**. Confirm that the Gemini entry accepts **GitHub Actions** as its source if the ruleset pins an integration. The workflow job named **Run Gemini PR reviewer** is separate from the required commit status. Keep the up-to-date and conversation-resolution requirements active, with zero required approvals and Merge Queue disabled.

See [environment branch rules](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments) and [GitHub Actions event policies](https://docs.github.com/en/actions/how-tos/administer/control-workflow-execution).

### Rollout and live acceptance

1. First get the reviewer onto trusted `main` using the team's authorized deployment process. If `Protect_main` already requires `Gemini Code Review` and no trusted publisher can currently satisfy it, the migration PR cannot bootstrap its own check. Have a repository administrator arrange an authorized one-time rollout before testing. A PR's proposed workflow and scripts cannot publish the trusted migration result.
2. Open a benign PR with a distinct head commit that contains current `main`. In Actions, verify the run checked out the base SHA. Compare the preview SHA in the bot comment with the PR's current test merge SHA, then query `gh api repos/Sellora-Web/Sellora-Frontend/commits/<preview-sha>/status`. Confirm the exact `Gemini Code Review` context, the GitHub Actions source if pinned, and `success` on that SHA. Once the three frontend checks pass and all conversations are resolved, confirm the merge control is enabled.
3. On a protected staging branch with equivalent rules, use an operator-reviewed, staging-only Gemini response fixture that returns a confirmed HIGH finding. With lint, typecheck, and build green and no unresolved conversations, confirm `pending` followed by `failure` on the current preview and a disabled merge control. Repeat with a complete MEDIUM result and then an unavailable staging key. The first should allow the Gemini requirement to pass, and the second should publish `error` and block merging. Keep test fixtures and fault injection outside the production workflow.
4. Update the PR with a new commit and verify that the earlier status does not satisfy the new preview. Advance the target from a separate PR and confirm the old feature branch is blocked by the up-to-date rule. Update that branch and confirm a new review starts. If testing retargeting, use a second trusted protected staging target and confirm the report and new status correspond to the new base. Observe the merge control without merging the test PR.

### Merge-gate limits

`Gemini Code Review` is a GitHub commit status on the verified test merge SHA. The reviewer verifies that the PR head contains the current base before calling Gemini. The check is initially pending, and a complete result is evaluated afresh. Before passing, the reviewer checks the repository's open PR inventory for another PR with the same preview or the same base and head parents. Detected overlap yields `INCOMPLETE`. This scan cannot make publication atomic or remove GitHub's SHA-based status semantics. Previously published statuses remain attached to their commits.

A push to `main` alone does not trigger this reviewer. The ruleset requires the developer to update the feature branch, which triggers review of the new preview. A retarget to another trusted branch triggers a new review and stale runs check both the PR and the live target ref before publishing. If a preview cannot be verified or a workflow cannot start, a new required result may stay missing or pending. Use a fresh synchronization event after resolving the cause.

See [required status check behavior](https://docs.github.com/en/pull-requests/how-tos/merge-and-close-pull-requests/troubleshooting-required-status-checks) and [commit status semantics](https://docs.github.com/en/rest/commits/statuses).

### Local validation

Run `npm ci`, `npm run lint`, `npm run typecheck`, `npm run build`, `python -m unittest discover -s .github/scripts -p "test_*.py"`, `actionlint`, and `git diff --check`. The reviewer tests mock GitHub and Gemini. Verify live delivery, environment access, and status publication during staging rollout.
