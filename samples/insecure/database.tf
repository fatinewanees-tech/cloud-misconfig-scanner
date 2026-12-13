resource "aws_db_instance" "orders" {
  identifier          = "orders-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "app"
  password            = "Summer2026!"
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}
