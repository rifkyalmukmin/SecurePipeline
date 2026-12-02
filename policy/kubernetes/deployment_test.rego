package main_test

import rego.v1

import data.main

good_container := {
	"name": "app",
	"image": "ghcr.io/acme/secure-pipeline-demo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	"securityContext": {
		"privileged": false,
		"allowPrivilegeEscalation": false,
		"readOnlyRootFilesystem": true,
		"runAsNonRoot": true,
		"runAsUser": 65532,
		"capabilities": {"drop": ["ALL"]},
	},
	"resources": {"limits": {"cpu": "200m", "memory": "128Mi"}},
	"readinessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
	"livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
}

pod_spec := {
	"automountServiceAccountToken": false,
	"securityContext": {
		"runAsNonRoot": true,
		"runAsUser": 65532,
		"seccompProfile": {"type": "RuntimeDefault"},
	},
	"containers": [good_container],
}

good_input := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"spec": {"template": {"spec": pod_spec}},
}

with_container(container) := json.patch(good_input, [{
	"op": "replace",
	"path": "/spec/template/spec/containers/0",
	"value": container,
}])

workload(kind, spec) := {
	"apiVersion": "v1",
	"kind": kind,
	"spec": spec,
} if {
	kind == "Pod"
}

workload(kind, spec) := {
	"apiVersion": "batch/v1",
	"kind": kind,
	"spec": {"jobTemplate": {"spec": {"template": {"spec": spec}}}},
} if {
	kind == "CronJob"
}

workload(kind, spec) := {
	"apiVersion": "apps/v1",
	"kind": kind,
	"spec": {"template": {"spec": spec}},
} if {
	kind != "Pod"
	kind != "CronJob"
}

denies(document, needle) if {
	some msg in main.deny with input as document
	contains(msg, needle)
}

test_allows_hardened_deployment if {
	count(main.deny) == 0 with input as good_input
}

test_ignores_service if {
	count(main.deny) == 0 with input as {"kind": "Service", "apiVersion": "v1", "spec": {}}
}

test_denies_privileged if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/securityContext/privileged", "value": true}])
	denies(with_container(bad), "privileged")
}

test_denies_latest_tag if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/example/secure-pipeline-demo:latest"}])
	denies(with_container(bad), "latest")
}

test_denies_example_registry if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/example/secure-pipeline-demo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}])
	denies(with_container(bad), "digest contoh")
}

test_denies_repeated_placeholder_digest if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/acme/secure-pipeline-demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}])
	denies(with_container(bad), "digest contoh")
}

test_denies_unpinned_digest if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/example/secure-pipeline-demo:1.2.3"}])
	denies(with_container(bad), "sha256")
}

test_denies_host_path if {
	bad := json.patch(good_input, [{"op": "add", "path": "/spec/template/spec/volumes", "value": [{
		"name": "docker",
		"hostPath": {"path": "/var/run/docker.sock"},
	}]}])
	denies(bad, "hostPath")
}

test_denies_host_network if {
	bad := json.patch(good_input, [{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}])
	denies(bad, "hostNetwork")
}

test_denies_container_run_as_non_root_false_when_pod_is_true if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/securityContext/runAsNonRoot", "value": false}])
	denies(with_container(bad), "runAsNonRoot")
}

test_denies_omitted_container_run_as_non_root if {
	bad := json.patch(good_container, [{"op": "remove", "path": "/securityContext/runAsNonRoot"}])
	denies(with_container(bad), "runAsNonRoot")
}

test_allows_hardened_pod if {
	count(main.deny) == 0 with input as workload("Pod", pod_spec)
}

test_denies_pod_host_network if {
	bad := json.patch(workload("Pod", pod_spec), [{"op": "add", "path": "/spec/hostNetwork", "value": true}])
	denies(bad, "hostNetwork")
}

test_denies_workload_without_pod_spec if {
	denies({"apiVersion": "apps/v1", "kind": "Deployment", "spec": {}}, "pod spec")
}

test_denies_privileged_ephemeral_container if {
	ephemeral := json.patch(good_container, [
		{"op": "replace", "path": "/name", "value": "debug"},
		{"op": "replace", "path": "/securityContext/privileged", "value": true},
	])
	bad := json.patch(good_input, [{
		"op": "add",
		"path": "/spec/template/spec/ephemeralContainers",
		"value": [ephemeral],
	}])
	denies(bad, "privileged")
}

test_denies_privileged_init_container if {
	init := json.patch(good_container, [
		{"op": "replace", "path": "/name", "value": "init"},
		{"op": "replace", "path": "/securityContext/privileged", "value": true},
	])
	bad := json.patch(good_input, [{
		"op": "add",
		"path": "/spec/template/spec/initContainers",
		"value": [init],
	}])
	denies(bad, "privileged")
}

test_allows_hardened_cronjob if {
	count(main.deny) == 0 with input as workload("CronJob", pod_spec)
}

test_denies_cronjob_host_path if {
	bad := json.patch(workload("CronJob", pod_spec), [{
		"op": "add",
		"path": "/spec/jobTemplate/spec/template/spec/volumes",
		"value": [{"name": "docker", "hostPath": {"path": "/var/run/docker.sock"}}],
	}])
	denies(bad, "hostPath")
}

test_denies_daemonset_host_network if {
	bad := json.patch(workload("DaemonSet", pod_spec), [{
		"op": "add",
		"path": "/spec/template/spec/hostNetwork",
		"value": true,
	}])
	denies(bad, "hostNetwork")
}
