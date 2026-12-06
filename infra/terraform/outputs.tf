output "staging_url" {
  description = "URL locale de l'application en staging"
  value       = "http://127.0.0.1:${var.host_port}"
}

output "container_id" {
  description = "Identifiant du conteneur déployé"
  value       = docker_container.staging_app.id
}
