package kubernetes.admission

deny[msg] {
  input.request.kind.kind == "Pod"
  container := input.request.object.spec.containers[_]
  endswith(container.image, ":latest")
  msg := sprintf("Image non conforme '%v' : le tag :latest est interdit.", [container.image])
}

deny[msg] {
  input.request.kind.kind == "Pod"
  container := input.request.object.spec.containers[_]
  not contains(container.image, "@sha256:")
  msg := sprintf("Image '%v' non épinglée par digest @sha256.", [container.image])
}
