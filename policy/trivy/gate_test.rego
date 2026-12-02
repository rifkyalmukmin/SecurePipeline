package trivy_test

import rego.v1

import data.trivy

sample(severity, fixed) := {
	"Results": [{"Target": "fixture", "Vulnerabilities": [{
		"VulnerabilityID": "CVE-2024-0001",
		"PkgName": "PyYAML",
		"InstalledVersion": "5.3.1",
		"FixedVersion": fixed,
		"Severity": severity,
	}]}],
}

active := [{
	"id": "CVE-2024-0001",
	"expires": "2026-12-20T00:00:00Z",
	"reason": "Tidak terjangkau dari proses aplikasi pada sprint ini.",
	"owner": "platform",
}]

expired := [{
	"id": "CVE-2024-0001",
	"expires": "2026-01-01T00:00:00Z",
	"reason": "Pengecualian sementara saat menunggu rilis base image.",
	"owner": "platform",
}]

too_long := [{
	"id": "CVE-2024-0001",
	"expires": "2099-01-01T00:00:00Z",
	"reason": "Alasan ini terlalu panjang masa berlakunya untuk diterima.",
	"owner": "platform",
}]

no_expiry := [{
	"id": "CVE-2024-0001",
	"reason": "Tidak ada tanggal akhir sehingga tidak boleh diterima.",
	"owner": "platform",
}]

test_allows_clean_report if {
	count(trivy.deny) == 0 with input as {"Results": []}
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_allows_null_results if {
	count(trivy.deny) == 0 with input as {"Results": null}
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_blocks_critical_with_fix if {
	count(trivy.deny) > 0 with input as sample("CRITICAL", "5.4")
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_allows_active_exception if {
	count(trivy.deny) == 0 with input as sample("CRITICAL", "5.4")
		with data.exceptions.ignore as active
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_blocks_expired_exception if {
	count(trivy.deny) > 0 with input as sample("CRITICAL", "5.4")
		with data.exceptions.ignore as expired
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_rejects_exception_without_expiry if {
	count(trivy.deny) > 0 with input as sample("CRITICAL", "5.4")
		with data.exceptions.ignore as no_expiry
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_rejects_exception_longer_than_90_days if {
	count(trivy.deny) > 0 with input as sample("CRITICAL", "5.4")
		with data.exceptions.ignore as too_long
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_does_not_block_high if {
	count(trivy.deny) == 0 with input as sample("HIGH", "1.2.3")
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
}

test_warns_unfixed_critical_without_blocking if {
	count(trivy.deny) == 0 with input as sample("CRITICAL", "")
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
	count(trivy.warn) > 0 with input as sample("CRITICAL", "")
		with data.exceptions.ignore as []
		with data.ci.now as "2026-11-25T00:00:00Z"
}
