//! The Terraform provider "aws" with `endpoints.secretsmanager`.
use super::Bench;

const DOCKERFILE: &str = r#"
FROM hashicorp/terraform:1.17.3@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f
WORKDIR /tf
COPY main.tf .
RUN terraform init -no-color -input=false
COPY run.sh /run.sh
COPY ca.pem /ca.pem
ENTRYPOINT ["sh", "/run.sh"]
"#;

const MAIN: &str = r#"
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.75.0" }
  }
}

variable "address" { type = string }
variable "machine" { type = string }
variable "prefix" { type = string }

# The key pair comes from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, the authority from AWS_CA_BUNDLE.
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  endpoints { secretsmanager = var.address }
}

resource "aws_secretsmanager_secret" "one" {
  name                    = "${var.prefix}db"
  description             = "made up"
  recovery_window_in_days = 7
  tags                    = { env = "test" }
}

resource "aws_secretsmanager_secret_version" "one" {
  secret_id     = aws_secretsmanager_secret.one.id
  secret_string = "made up value"
}

resource "aws_secretsmanager_secret_policy" "one" {
  secret_arn = aws_secretsmanager_secret.one.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = { AWS = "arn:aws:iam::000000000000:user/${var.machine}" }
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
    }]
  })
}

data "aws_secretsmanager_secret_version" "one" {
  secret_id  = aws_secretsmanager_secret.one.id
  depends_on = [aws_secretsmanager_secret_version.one]
}

output "read" {
  value     = nonsensitive(data.aws_secretsmanager_secret_version.one.secret_string) == "made up value"
  sensitive = false
}
"#;

const RUN: &str = r#"
cd /tf
export TF_VAR_address="$AWS_ENDPOINT_URL_SECRETS_MANAGER" TF_VAR_machine=app TF_VAR_prefix="$PREFIX"
unset AWS_ENDPOINT_URL_SECRETS_MANAGER
echo "@version $(terraform version | head -1), hashicorp/aws 6.75.0"
step() { name=$1; shift; if "$@" -no-color -input=false > /tmp/$name.log 2>&1; then echo "@ok $name"; else echo "@no $name exit $?"; cat /tmp/$name.log; fi; }
step terraform_apply terraform apply -auto-approve
[ "$(terraform output -raw read)" = true ] && echo "@ok terraform_data_source" || echo "@no terraform_data_source"
step terraform_second_plan_empty terraform plan -detailed-exitcode
step terraform_destroy terraform destroy -auto-approve
"#;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "real run in a container, see docs/manual/aws-clients.md"]
async fn terraform() {
    let files = [
        ("Dockerfile", DOCKERFILE),
        ("main.tf", MAIN),
        ("run.sh", RUN),
    ];
    let expect = [
        "terraform_apply",
        "terraform_data_source",
        "terraform_second_plan_empty",
        "terraform_destroy",
    ];
    Bench::new().await.check("terraform", &files, &expect).await;
}
