# Non-compliant AWS example.
# Demonstrates several failing checks: open security groups, unencrypted S3,
# a wildcard admin policy, an unencrypted public database, and missing
# CloudTrail / backup resources.

resource "aws_security_group" "bad" {
  name = "bad-sg"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "open" {
  bucket = "open-bucket"
}

resource "aws_iam_policy" "admin" {
  name   = "overly-broad"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }
    ]
  }
  EOF
}

resource "aws_db_instance" "bad" {
  identifier          = "bad-db"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "root"
  storage_encrypted   = false
  publicly_accessible = true
}

