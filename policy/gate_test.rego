package lab.gate

import rego.v1

# -- helpers ------------------------------------------------------------------

good_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "ci",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "ci",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "ci",
	"predicate": {"critical": 0, "high": 1},
}

base_input_dev := {
	"stage": "DEV",
	"expected_tree": "abc123",
	"evidence": [good_identity, good_unit_test],
}

base_input_staging := {
	"stage": "STAGING",
	"expected_tree": "abc123",
	"evidence": [good_identity, good_unit_test, good_security_scan],
}

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "ci",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

base_input_prod := {
	"stage": "PROD",
	"expected_tree": "abc123",
	"evidence": [good_identity, good_unit_test, good_security_scan, good_release_approval],
}

# -- allow --------------------------------------------------------------------

test_allow_dev if {
	allow with input as base_input_dev
}

test_allow_staging if {
	allow with input as base_input_staging
}

test_allow_prod if {
	allow with input as base_input_prod
}

# -- rule 1: no build-identity ------------------------------------------------

test_deny_no_build_identity if {
	not allow with input as object.union(base_input_dev, {"evidence": [good_unit_test]})
	deny["no verified build-identity evidence"] with input as object.union(base_input_dev, {"evidence": [good_unit_test]})
}

# -- rule 2: signatureVerified false ------------------------------------------

test_deny_signature_not_verified if {
	bad := object.union(good_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}})
	inp := object.union(base_input_dev, {"evidence": [bad, good_unit_test]})
	not allow with input as inp
	deny["build-identity: signatureVerified is false"] with input as inp
}

# -- rule 3: tree mismatch ----------------------------------------------------

test_deny_tree_mismatch if {
	bad := object.union(good_identity, {"predicate": {"signatureVerified": true, "tree": "wrong"}})
	inp := object.union(base_input_dev, {"evidence": [bad, good_unit_test]})
	not allow with input as inp
	deny["build-identity: tree does not match expected_tree"] with input as inp
}

# -- rule 4a: no unit-test ----------------------------------------------------

test_deny_no_unit_test if {
	inp := object.union(base_input_dev, {"evidence": [good_identity]})
	not allow with input as inp
	deny["no verified unit-test evidence"] with input as inp
}

# -- rule 4b: unit tests failed -----------------------------------------------

test_deny_unit_test_failed if {
	bad := object.union(good_unit_test, {"predicate": {"failed": 2, "passed": 8}})
	inp := object.union(base_input_dev, {"evidence": [good_identity, bad]})
	not allow with input as inp
	deny["unit-test: failed > 0"] with input as inp
}

# -- rule 5a: STAGING no security-scan ----------------------------------------

test_deny_staging_no_security_scan if {
	inp := object.union(base_input_staging, {"evidence": [good_identity, good_unit_test]})
	not allow with input as inp
	deny["no verified security-scan evidence (required for STAGING)"] with input as inp
}

# -- rule 5b: STAGING critical > 0 --------------------------------------------

test_deny_staging_critical if {
	bad := object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}})
	inp := object.union(base_input_staging, {"evidence": [good_identity, good_unit_test, bad]})
	not allow with input as inp
	deny["security-scan: critical > 0 (required for STAGING)"] with input as inp
}

# -- rule 6a: PROD no release-approval ----------------------------------------

test_deny_prod_no_approval if {
	inp := object.union(base_input_prod, {"evidence": [good_identity, good_unit_test, good_security_scan]})
	not allow with input as inp
	deny["no verified release-approval evidence (required for PROD)"] with input as inp
}

# -- rule 6b: PROD wrong role --------------------------------------------------

test_deny_prod_wrong_role if {
	bad_approval := object.union(good_release_approval, {"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0012345"}})
	inp := object.union(base_input_prod, {"evidence": [good_identity, good_unit_test, good_security_scan, bad_approval]})
	not allow with input as inp
	deny["release-approval: no approval from a Release Manager (required for PROD)"] with input as inp
}
