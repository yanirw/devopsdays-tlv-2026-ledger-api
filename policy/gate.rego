package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

ev(kind) := [e | some e in input.evidence; e.kind == kind; e.verified == true]

# 1 - no verified build-identity
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# 2 - signature not verified
deny contains "build-identity: signatureVerified is false" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# 3 - tree mismatch
deny contains "build-identity: tree does not match expected_tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# 4a - no verified unit-test
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# 4b - unit tests failed
deny contains "unit-test: failed > 0" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# 5a - STAGING: no verified security-scan
deny contains "no verified security-scan evidence (required for STAGING)" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# 5b - STAGING: critical vulnerabilities
deny contains "security-scan: critical > 0 (required for STAGING)" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}
