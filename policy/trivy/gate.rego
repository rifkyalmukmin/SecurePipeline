package trivy

import rego.v1

# Scanner menghasilkan sinyal. Policy ini yang memutuskan rilis diblokir atau tidak.
# Diblokir: CRITICAL yang sudah punya versi perbaikan, tanpa pengecualian yang masih berlaku.
# Tidak diblokir: HIGH, dan CRITICAL yang belum ada perbaikannya (tetap muncul sebagai warn).

max_exception_ns := 90 * 24 * 60 * 60 * 1000000000

now_ns := time.parse_rfc3339_ns(data.ci.now) if {
	is_string(data.ci.now)
	data.ci.now != ""
} else := time.now_ns()

exception_list := data.exceptions.ignore if {
	is_array(data.exceptions.ignore)
} else := []

vulnerabilities contains vuln if {
	is_array(input.Results)
	some result in input.Results
	is_array(result.Vulnerabilities)
	some vuln in result.Vulnerabilities
}

blocking(vuln) if {
	vuln.Severity == "CRITICAL"
	is_string(vuln.FixedVersion)
	vuln.FixedVersion != ""
}

exception_is_active(id) if {
	some exc in exception_list
	exc.id == id
	exception_fields_valid(exc)
	expires_ns := time.parse_rfc3339_ns(exc.expires)
	now_ns < expires_ns
	expires_ns - now_ns <= max_exception_ns
}

exception_fields_valid(exc) if {
	is_string(exc.expires)
	exc.expires != ""
	is_string(exc.reason)
	count(exc.reason) >= 20
	is_string(exc.owner)
	exc.owner != ""
}

deny contains msg if {
	some vuln in vulnerabilities
	blocking(vuln)
	not exception_is_active(vuln.VulnerabilityID)
	msg := sprintf(
		"CRITICAL %s pada %s %s punya perbaikan %s dan tidak punya pengecualian yang masih berlaku",
		[vuln.VulnerabilityID, object.get(vuln, "PkgName", "?"), object.get(vuln, "InstalledVersion", "?"), vuln.FixedVersion],
	)
}

deny contains msg if {
	some vuln in vulnerabilities
	blocking(vuln)
	some exc in exception_list
	exc.id == vuln.VulnerabilityID
	missing_expiry(exc)
	msg := sprintf("pengecualian %s ditolak karena tidak punya expires", [exc.id])
}

deny contains msg if {
	some vuln in vulnerabilities
	blocking(vuln)
	some exc in exception_list
	exc.id == vuln.VulnerabilityID
	is_string(exc.expires)
	exc.expires != ""
	expires_ns := time.parse_rfc3339_ns(exc.expires)
	expires_ns - now_ns > max_exception_ns
	msg := sprintf("pengecualian %s melebihi 90 hari (%s)", [exc.id, exc.expires])
}

warn contains msg if {
	some vuln in vulnerabilities
	vuln.Severity == "CRITICAL"
	not blocking(vuln)
	msg := sprintf(
		"CRITICAL %s pada %s belum punya perbaikan; tidak memblokir, wajib ditriase",
		[vuln.VulnerabilityID, object.get(vuln, "PkgName", "?")],
	)
}

missing_expiry(exc) if not is_string(object.get(exc, "expires", ""))

missing_expiry(exc) if object.get(exc, "expires", "") == ""
