resource "aws_db_instance" "no_recovery" {
  skip_final_snapshot     = true
  backup_retention_period = 0
}

resource "aws_db_instance" "snapshot" {
  skip_final_snapshot     = false
  backup_retention_period = 0
}

resource "aws_db_instance" "backup" {
  skip_final_snapshot     = true
  backup_retention_period = 7
}

resource "aws_s3_bucket" "destructive" {
  force_destroy = true
}

resource "aws_s3_bucket" "preserved" {
  force_destroy = false
}

resource "google_storage_bucket" "destructive" {
  force_destroy = true
}

resource "google_storage_bucket" "unspecified" {
  name = "example"
}

resource "aws_secretsmanager_secret" "immediate" {
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret" "recoverable" {
  recovery_window_in_days = 7
}
