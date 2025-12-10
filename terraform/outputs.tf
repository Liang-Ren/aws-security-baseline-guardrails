output "logs_bucket_name" {
  description = "Name of the S3 bucket that stores security logs"
  value       = aws_s3_bucket.logs.id
}

output "cloudtrail_trail_arn" {
  description = "ARN of the CloudTrail trail"
  value       = aws_cloudtrail.baseline.arn
}

output "guardduty_detector_id" {
  description = "GuardDuty detector ID"
  value       = aws_guardduty_detector.baseline.id
}
