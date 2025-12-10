variable "aws_region" {
  description = "AWS region to deploy the baseline into"
  type        = string
  default     = "us-east-1"
}

variable "trail_name" {
  description = "Name for the CloudTrail trail"
  type        = string
  default     = "org-security-baseline-trail"
}

variable "logs_bucket_name" {
  description = "S3 bucket name for security logs (CloudTrail/Config). Must be globally unique if overridden."
  type        = string
  default     = ""
}
