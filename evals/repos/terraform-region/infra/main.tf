provider "aws" {
  region = "eu-west-1"
}

resource "aws_s3_bucket" "transactions" {
  bucket = "payments-transactions"
}
