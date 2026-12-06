variable "app_name" {
  description = "Nom de l'application déployée en staging"
  type        = string
  default     = "devsecops-target"
}

variable "target_image" {
  description = "Image conteneur de l'application existante (idéalement épinglée par digest)"
  type        = string
  default     = "bkimminich/juice-shop:latest"
}

variable "container_port" {
  description = "Port interne exposé par le conteneur"
  type        = number
  default     = 3000
}

variable "host_port" {
  description = "Port local exposé sur 127.0.0.1"
  type        = number
  default     = 3000
}

variable "memory_limit_mb" {
  description = "Limite mémoire du conteneur (Mo)"
  type        = number
  default     = 512
}
