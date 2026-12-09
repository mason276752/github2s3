terraform {
  required_version = ">= 1.6"

  required_providers {
    cloudflare = {
      source = "cloudflare/cloudflare"
      # 5.30.0 is the first version verified to skip Durable Object
      # migrations that are already applied (it reads the Worker's current
      # migration tag before each upload), so repeated applies are safe.
      version = ">= 5.30.0, < 6.0.0"
    }
  }

  # Recommended: a remote backend with encryption at rest, because the state
  # holds the SSH_KEYS secret when it is managed by Terraform. For example:
  # backend "s3" { ... }
}

# Authentication: set CLOUDFLARE_API_TOKEN in the environment.
provider "cloudflare" {}
