package main

import rego.v1

# Aturan organisasi untuk workload. Trivy misconfig tetap berjalan sebagai baseline komunitas.
# Conftest yang memutuskan apakah manifest boleh menyertai rilis.

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	object.get(object.get(container, "securityContext", {}), "privileged", false) == true
	msg := sprintf("container %q tidak boleh privileged", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	pod.hostNetwork == true
	msg := "hostNetwork dilarang"
}

deny contains msg if {
	input.kind == "Deployment"
	pod.hostPID == true
	msg := "hostPID dilarang"
}

deny contains msg if {
	input.kind == "Deployment"
	pod.hostIPC == true
	msg := "hostIPC dilarang"
}

deny contains msg if {
	input.kind == "Deployment"
	object.get(pod, "automountServiceAccountToken", true) != false
	msg := "automountServiceAccountToken wajib false"
}

deny contains msg if {
	input.kind == "Deployment"
	object.get(object.get(object.get(pod, "securityContext", {}), "seccompProfile", {}), "type", "") != "RuntimeDefault"
	msg := "securityContext.seccompProfile.type wajib RuntimeDefault"
}

deny contains msg if {
	input.kind == "Deployment"
	object.get(object.get(pod, "securityContext", {}), "runAsUser", -1) == 0
	msg := "pod tidak boleh runAsUser 0"
}

deny contains msg if {
	input.kind == "Deployment"
	some volume in object.get(pod, "volumes", [])
	volume.hostPath
	msg := sprintf("volume %q memakai hostPath, itu dilarang", [object.get(volume, "name", "?")])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	not pinned_digest(object.get(container, "image", ""))
	msg := sprintf("container %q wajib di-pin @sha256:<64 hex>, sekarang %q", [container_name(container), object.get(container, "image", "")])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	regex.match(`(?i):latest($|@)`, object.get(container, "image", ""))
	msg := sprintf("container %q tidak boleh memakai tag latest", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	not runs_unprivileged(container)
	msg := sprintf("container %q wajib runAsNonRoot true pada container atau pod", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	object.get(object.get(container, "securityContext", {}), "runAsUser", -1) == 0
	msg := sprintf("container %q tidak boleh UID 0", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	object.get(object.get(container, "securityContext", {}), "allowPrivilegeEscalation", true) != false
	msg := sprintf("container %q wajib allowPrivilegeEscalation false", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	object.get(object.get(container, "securityContext", {}), "readOnlyRootFilesystem", false) != true
	msg := sprintf("container %q wajib readOnlyRootFilesystem true", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	not drops_all(container)
	msg := sprintf("container %q wajib drop capability ALL", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	caps := object.get(object.get(object.get(container, "securityContext", {}), "capabilities", {}), "add", [])
	is_array(caps)
	count(caps) > 0
	msg := sprintf("container %q tidak boleh menambah capability %v", [container_name(container), caps])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	limits := object.get(object.get(container, "resources", {}), "limits", {})
	not limits.memory
	msg := sprintf("container %q wajib limits.memory", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	limits := object.get(object.get(container, "resources", {}), "limits", {})
	not limits.cpu
	msg := sprintf("container %q wajib limits.cpu", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	not container.readinessProbe
	msg := sprintf("container %q wajib readinessProbe", [container_name(container)])
}

deny contains msg if {
	input.kind == "Deployment"
	some container in containers
	not container.livenessProbe
	msg := sprintf("container %q wajib livenessProbe", [container_name(container)])
}

containers contains container if {
	input.kind == "Deployment"
	some container in input.spec.template.spec.containers
}

containers contains container if {
	input.kind == "Deployment"
	is_array(input.spec.template.spec.initContainers)
	some container in input.spec.template.spec.initContainers
}

pod := input.spec.template.spec if {
	input.kind == "Deployment"
}

container_name(container) := object.get(container, "name", "?")

pinned_digest(image) if {
	regex.match(`@sha256:[a-f0-9]{64}$`, image)
}

runs_unprivileged(container) if {
	object.get(object.get(container, "securityContext", {}), "runAsNonRoot", false) == true
}

runs_unprivileged(container) if {
	object.get(object.get(pod, "securityContext", {}), "runAsNonRoot", false) == true
}

drops_all(container) if {
	dropped := object.get(object.get(object.get(container, "securityContext", {}), "capabilities", {}), "drop", [])
	some cap in dropped
	cap == "ALL"
}
