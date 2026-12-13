# Usage

## CLI reference

```
asde8 scan [OPTIONS]
asde8 list-rules [--cloud aws|azure|all]
asde8 --version
```

### `asde8 scan`

| Option | Values | Description |
|---|---|---|
| `--engine` | `static`, `live` | Scan engine (default `static`) |
| `--cloud` | `aws`, `azure`, `all` | Cloud(s) to scan (default `all`) |
| `--input PATH` | file/dir | Terraform plan/state JSON, `.tf` file, or directory (static) |
| `--profile NAME` | | AWS profile (live) |
| `--region NAME` | | AWS region (live) |
| `--subscription-id ID` | | Azure subscription id (live) |
| `--format` | `console`, `json`, `sarif`, `markdown` | Output format (default `console`) |
| `--output FILE` | | Write report to a file |
| `--min-severity` | `critical`..`info` | Only show findings at or above this severity |
| `--rule ID` | repeatable | Run only these rules |
| `--skip ID` | repeatable | Skip these rules |
| `--fail-on` | `critical`..`low` | Exit code 1 if a failure at this severity or higher exists |

## Static scanning

```bash
# A single .tf file
asde8 scan --input main.tf

# A whole directory tree of .tf files
asde8 scan --input ./terraform

# A Terraform plan or state (recommended for full fidelity)
terraform show -json tfplan > plan.json
asde8 scan --input plan.json
```

## Live scanning

```bash
pip install '.[live]'

# AWS (uses standard boto3 credential discovery)
asde8 scan --engine live --cloud aws --profile default --region ap-southeast-2

# Azure (uses DefaultAzureCredential: az login / env / managed identity)
asde8 scan --engine live --cloud azure --subscription-id 00000000-0000-0000-0000-000000000000
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed (or no failures above `--fail-on`) |
| 1 | Failures at or above `--fail-on` were found |
| 2 | Scan could not run (bad input / provider error) |

## In CI (GitHub Actions)

```yaml
- name: Scan Terraform
  run: |
    pip install .
    terraform -chdir=infra show -json > plan.json
    asde8 scan --input plan.json --format sarif --output results.sarif --fail-on high
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

