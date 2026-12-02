package main_test

import rego.v1

import data.main

good_container := {
	"name": "app",
	"image": "ghcr.io/example/secure-pipeline-demo@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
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

good_input := {
	"apiVersion": "apps/v1",
	"kind": "Deployment",
	"spec": {"template": {"spec": {
		"automountServiceAccountToken": false,
		"securityContext": {
			"runAsNonRoot": true,
			"runAsUser": 65532,
			"seccompProfile": {"type": "RuntimeDefault"},
		},
		"containers": [good_container],
	}}},
}

with_container(container) := json.patch(good_input, [{
	"op": "replace",
	"path": "/spec/template/spec/containers/0",
	"value": container,
}])

test_allows_hardened_deployment if {
	count(main.deny) == 0 with input as good_input
}

test_ignores_service if {
	count(main.deny) == 0 with input as {"kind": "Service", "apiVersion": "v1", "spec": {}}
}

test_denies_privileged if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/securityContext/privileged", "value": true}])
	count(main.deny) > 0 with input as with_container(bad)
}

test_denies_latest_tag if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/example/secure-pipeline-demo:latest"}])
	count(main.deny) > 0 with input as with_container(bad)
}

test_denies_unpinned_digest if {
	bad := json.patch(good_container, [{"op": "replace", "path": "/image", "value": "ghcr.io/example/secure-pipeline-demo:1.2.3"}])
	count(main.deny) > 0 with input as with_container(bad)
}

test_denies_host_path if {
	bad := json.patch(good_input, [{"op": "add", "path": "/spec/template/spec/volumes", "value": [{
		"name": "docker",
		"hostPath": {"path": "/var/run/docker.sock"},
	}]}])
	count(main.deny) > 0 with input as bad
}

test_denies_host_network if {
	bad := json.patch(good_input, [{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true}])
	count(main.deny) > 0 with input as bad
}
