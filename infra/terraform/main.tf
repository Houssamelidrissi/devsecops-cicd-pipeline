terraform {
  required_version = ">= 1.6.0"
  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "~> 3.0.2"
    }
  }
}

provider "docker" {}

resource "docker_network" "staging_net" {
  name     = "${var.app_name}-net"
  internal = false
}

resource "docker_image" "target_app" {
  name         = var.target_image
  keep_locally = true
}

resource "docker_container" "staging_app" {
  name  = "${var.app_name}-staging"
  image = docker_image.target_app.image_id

  restart      = "unless-stopped"
  read_only    = true
  memory       = var.memory_limit_mb
  cpu_shares   = 512
  network_mode = docker_network.staging_net.name

  security_opts = ["no-new-privileges:true"]

  capabilities {
    drop = ["ALL"]
  }

  ports {
    internal = var.container_port
    external = var.host_port
    ip       = "127.0.0.1"
  }

  tmpfs = {
    "/tmp" = "rw,noexec,nosuid,size=64m"
  }
}
