variable "vpc_id" {
  description = "The VPC to connect."
  type        = string
}

variable "subnet_ids" {
  description = "Subnets for the routers, used in turn: router 1 in the first, router 2 in the second, and so on. Each needs outbound internet access, through a NAT gateway or a public IP address."
  type        = list(string)

  validation {
    condition     = length(var.subnet_ids) > 0
    error_message = "Give at least one subnet in subnet_ids."
  }
}

variable "join_key_secret_arn" {
  description = "ARN of the AWS Secrets Manager secret that holds the Latchet join key as plain text. The routers can read this one secret and nothing else."
  type        = string

  validation {
    condition     = can(regex("^arn:[a-z-]+:secretsmanager:", var.join_key_secret_arn))
    error_message = "join_key_secret_arn must be the ARN of a Secrets Manager secret."
  }
}

variable "join_key_kms_key_arn" {
  description = "ARN of the customer-managed KMS key that encrypts the secret. Leave empty when the secret uses the default aws/secretsmanager key."
  type        = string
  default     = ""
}

variable "name" {
  description = "Node name. With more than one router the names are <name>-1, <name>-2 and so on."
  type        = string
  default     = "vpc-router"

  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$", var.name))
    error_message = "Use lowercase letters, digits and inner hyphens in name, at most 42 characters."
  }
}

variable "router_count" {
  description = "How many routers to run. Name them all in the via list of the route: new connections move to the next one when a router goes down."
  type        = number
  default     = 1

  validation {
    condition     = var.router_count >= 1 && var.router_count <= 10
    error_message = "router_count must be between 1 and 10."
  }
}

variable "instance_type" {
  description = "EC2 instance type. The default is Arm; an x86 type such as t3.nano also works."
  type        = string
  default     = "t4g.nano"
}

variable "assign_public_ip" {
  description = "Give each router a public IP address. Set it to true for a public subnet. Leave it false for a private subnet with a NAT gateway."
  type        = bool
  default     = false
}

variable "root_volume_gb" {
  description = "Size of the encrypted root volume in GiB."
  type        = number
  default     = 8
}

variable "latchet_version" {
  description = "Latchet version to install, for example 0.2.5. Empty installs the latest release."
  type        = string
  default     = ""

  validation {
    condition     = can(regex("^[A-Za-z0-9._-]*$", var.latchet_version))
    error_message = "latchet_version may contain only letters, digits, dots, hyphens and underscores."
  }
}

variable "tags" {
  description = "Extra tags for every resource."
  type        = map(string)
  default     = {}
}
