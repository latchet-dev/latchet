output "security_group_id" {
  description = "Security group of the routers. Allow it as a source on the security groups of the services the routers should reach."
  value       = aws_security_group.router.id
}

output "node_names" {
  description = "Latchet node names of the routers. Use them as node:<name> in the route."
  value       = local.names
}

output "instance_ids" {
  description = "EC2 instance ids of the routers."
  value       = aws_instance.router[*].id
}
