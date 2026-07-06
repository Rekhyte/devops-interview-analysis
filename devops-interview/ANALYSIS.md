# Infrastructure analysis

## Security

* **Root DB credentials in remote state.** Infra repo exports `rds_cluster_root_username/password` as outputs; anyone with Developer role can read GitLab-managed TF state, so every developer has root on the shared cluster — all apps affected. — **Fix:** stop exporting root creds, share a Secrets Manager ARN instead; move state to S3+KMS with IAM scoped to pipeline roles (or GitLab Ultimate custom role without `admin_terraform_state`).
* **Generated passwords also land in this repo's state.** Same Developer-level exposure. — **Fix:** same state hardening; Terraform writes passwords straight to AWS Secrets Manager, never to outputs.
* **Plan artifacts are unencrypted and visible to Guests.** `plan.json` can contain passwords. — **Fix:** `public: false` / `access: 'developer'` on artifacts, private projects, disable public pipelines.
* **`terraform plan` auto-runs on feature branches = code execution with pipeline creds.** A malicious branch can exfiltrate whatever the job holds. — **Fix:** plan on MRs with a dev-scoped read-only role; prod credentials only on protected refs.
* **Static IAM user with AdministratorAccess in CI variables.** Masked ≠ safe (`echo $KEY | rev`); one leak = full account takeover; no rotation. — **Fix:** GitLab OIDC (`id_tokens`) assuming a per-repo, per-env least-privilege IAM role (this repo needs little more than `rds:DescribeDBClusters`); trust policy limited to project + protected refs.
* **Too many org-wide Owners.** Each can read CI variables (the AWS keys) and change protections; one phished senior dev = AWS admin. — **Fix:** Owner as break-glass for 2 people; permission management via Maintainer on groups.
* **Manual password handling.** DevOps copies passwords from state to Bitwarden and `secrets.yaml` — clipboard/history exposure, zero rotation. — **Fix:** Terraform → Secrets Manager → External Secrets Operator → k8s Secret; deletes all manual steps.
* **`secrets.yaml` in the app repo.** If "encrypted" = base64, the prod password is plaintext in git history forever. — **Fix:** removed entirely by the ESO flow above.
* **`sslmode = "require"`** encrypts but doesn't verify the server. — **Fix:** `verify-full` + RDS CA bundle.
* **Personal user walter.white: static TF-managed password, full DML + TRIGGER/REFERENCES.** Too broad for a human, creds in state. — **Fix:** IAM database authentication (15-min tokens, instant revocation); no passwords to distribute.

## Process

* **"Small changes merged immediately."** A one-line infra diff can drop a prod DB. — **Fix:** every change via MR + review, protected `main`, apply only from `main`.
* **Prod apply is just a manual click.** — **Fix:** GitLab protected environments with required approvals.
* **No static checks in CI.** Several bugs below would've been caught. — **Fix:** `fmt -check`, `validate`, tflint, checkov.
* **Two envs are enough at this scale** — but dev and prod must sit in **separate AWS accounts** (account boundary is the isolation IAM can't misconfigure away), and risky changes (Aurora upgrades) deserve a short-lived staging from the same code.

## Bugs — the code doesn't apply as written

* **Root module has no `required_providers`** → init resolves `hashicorp/postgresql`, which doesn't exist, and fails. — **Fix:** `versions.tf` (+ `backend "http" {}`) in root.
* **Grant role mismatch.** Role is created as `middlewares-dev_walter.white`, grants reference hardcoded `mdw-shoptet-walter.white` → "role does not exist". — **Fix:** reference `postgresql_role.walterwhite.name` (also restores the dependency ordering).
* **Copy-paste bug:** `sequences_read_write` default privileges target the **read-only** role — RO gets UPDATE on sequences, RW gets nothing, and both resources fight over the same default-privileges entry (perpetual drift). — **Fix:** point it at the RW role.
* **RO/RW roles are granted but never created** anywhere in the repo. — **Fix:** create them in the module, or import from infra via data source and document it.
* **`database_password` output isn't `sensitive = true`** → hard error on plan. — **Fix:** mark sensitive — or better, delete the output (Secrets Manager flow).

## Code smells / bloat to cut

* **Whole walter.white block duplicates the RW role** (~35 lines, and it's where the mismatch bug came from). — **Fix:** one `postgresql_grant_role` making walter a member of the RW role.
* **Seven privilege-list variables nothing overrides.** — **Fix:** hardcode defaults in the module; add a variable when a second consumer needs it.
* **`allow_read_only_access` has inverted meaning** (`true` *removes* RW grants). — **Fix:** rename to `create_read_write_grants` or drop.
* **Duplicate table grants** — `postgresql_grant` on tables (none exist at creation) next to `postgresql_default_privileges`. — **Fix:** keep default privileges only.
* **Dead code:** unused `data "aws_region" "current"`. — **Fix:** delete.
* **Tag typo** `Team = "midw"` vs stated `mdw`. — **Fix:** correct it.
* **Naming inconsistency:** `_walter.white` vs `-shoptet`, resource names `developer/superdeveloper` vs ro/rw, DB name == service-account name. — **Fix:** one convention.
* **`environment` defaults to `"dev"`**, project ID defaults to placeholder — a misconfigured pipeline silently applies wrong env. — **Fix:** no defaults + `validation` block (`dev|prod`).
* **Open-ended `>=` provider constraints** — a major bump lands unreviewed. — **Fix:** `~>` pinning + committed `.terraform.lock.hcl`.
* **`schema = "public"` hardcoded** — PG 15+ (newer Aurora) revokes CREATE on public by default. — **Fix:** dedicated schema per app owned by the service account.

*Note: the EN and CS assignments differ — the AdministratorAccess bullet exists only in the Czech version.*

*Side note: I scanned the .rar archive before extracting it — unsolicited archives via LinkedIn are a known malware vector (fake-recruiter campaigns, e.g. WinRAR CVE-2023-38831), so verify the sender and inspect contents before opening; a Terraform task should contain only text files. A link to a git repository would be a safer delivery channel.*
